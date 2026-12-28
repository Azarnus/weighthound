# Mission 10 — pre-release bug bounty (security self-audit)

**Date:** 2026-12-28 · **Status:** DONE · **Owner request:** *"Before going
public, please do a bug bounty on our app to make sure it is ready."*

weighthound's whole job is reading hostile bytes, so the target of this
audit is weighthound itself: every parser, the report renderers, and the
directory walk are the attack surface. Core law held throughout: **no model
was ever loaded, unpickled, or executed** — all hostile fixtures were
created and *scanned*, never run. The owner's stores were not touched.

## Threat model & scope

| Surface | Why it's hostile | Probed by |
|---|---|---|
| GGUF / safetensors / ONNX / HDF5 parsers | absurd counts, impossible sizes, truncated structures | harness A (mutation fuzz), B1, B2 |
| pickle scanner (incl. zip container) | zip bombs, deep nesting, concatenated streams, dangerous globals | harness B3, B4 |
| `identify` / directory walk | planted FIFOs, unreadable files, mislabelled containers | harness D |
| HTML/console reports | untrusted filenames **and** zip entry names → markup injection | harness C |
| `hf_repo` | hostile repo listings (path traversal), absolute/drive-letter names | harness E (offline) |
| CLI contract | exit codes ∈ {0,1,2}, no tracebacks, no hangs (a hang is never a pass) | every probe (subprocess + hard timeout) |

**Method:** (1) manual review of every resource cap and guard an attacker
would target; (2) `scripts/fuzz_bounty.py` — a deterministic adversarial
harness (fixed mutation seed `0xDEADBEEF`, so any FAIL is reproducible):
189-file mutation fuzz (truncations, byte flips, magic+garbage, pure
random) through `scan` in subprocesses with a 10 s timeout, plus targeted
hostile structures, XSS report verification, FIFO probe, `_safe_dest`
probe.

## Defects found (3) and fixed (3)

### B1 — planted FIFO hung the entire directory scan (HIGH availability)

`collect_targets` accepted anything with a model extension from `os.walk`;
a FIFO named `planted.gguf` was then `open()`ed by `_read_head` — with no
writer, that **blocks forever**. One planted pipe = total scan DoS.

**Fix:** `collect_targets` now requires `os.path.isfile()` (regular files
and symlinks to them; FIFOs/devices/sockets excluded). Regression:
`test_fifo_named_like_model_is_skipped` + harness probe D.

### B2 — depth-cap hit silently truncated coverage (honesty violation)

`pickle_scan` recursed into nested pickles up to `MAX_NESTED_DEPTH = 3`,
but when the cap was reached the condition simply became false — a pickle
nested at depth 4+ was **invisible with no report**. That is precisely the
silent coverage gap the tool's honesty contract (REPORT_LIMITS, severity
legend) promises to make explicit.

**Fix:** cap hits now emit an INFO finding — *"nested pickle at depth cap —
not inspected further … pickles nested deeper than this are NOT scanned"*
(PICKLE-002; registry `limits` text updated to match). Regressions:
`test_depth_cap_is_reported_not_silent` + harness probe B4.

### B3 — unknown zip extract version aborted the WHOLE scan (HIGH availability)

Root cause, found by reproducing the failing corpus file
(`benign_model_flip6.bin`, one byte-flipped version field):

```
Traceback (most recent call last):
  File "<stdin>", line 14, in <module>
  File "/home/me/AI/weighthound/src/weighthound/identify.py", line 165, in build_identity
    fmt, detail = detect_format(path)
                  ~~~~~~~~~~~~~^^^^^^
  File "/home/me/AI/weighthound/src/weighthound/identify.py", line 125, in detect_format
    ok, detail, has_pickle = _peek_zip(path)
                             ~~~~~~~~~~~~~^^^^^^
  File "/home/me/AI/weighthound/src/weighthound/identify.py", line 99, in _peek_zip
    with zipfile.ZipFile(path) as zf:
         ~~~~~~~~~~~~~~~^^^^^^
  File "/usr/lib/python3.14/zipfile/__init__.py", line 1505, in __init__
    self._RealGetContents()
    ~~~~~~~~~~~~~~~~~~~~~^^
  File "/usr/lib/python3.14/zipfile/__init__.py", line 1616, in _RealGetContents
    raise NotImplementedError("zip file version %.1f" %
                              (x.extract_version / 10))
NotImplementedError: zip file version 14.8
LEAK in benign_model_flip6.bin: NotImplementedError: zip file version 14.8
```

Python's zipfile refuses unknown extract versions with
`NotImplementedError` — an exception that is **neither `BadZipFile` nor
`OSError`**, so it escaped `_peek_zip`'s `(BadZipFile, OSError)` and
`_scan_file`'s `except OSError`, punching through `cmd_scan` to the
top-level handler: `weighthound error: zip file version 14.8`, exit 2, and
**the remaining 193 corpus files were never audited**. One corrupted byte
in one file's version field disabled the audit of an entire directory.

**Fix (three layers):**
1. `_peek_zip` catches broadly — any failure to parse a hostile zip's
   central directory means "not readable as a zip"; the scan continues.
2. `pickle_scan._scan_zip` treats `NotImplementedError` like `BadZipFile`
   → PICKLE-004 HIGH finding, never an aborted scan.
3. Defense in depth: `_scan_file` and `cmd_identify` record a per-file
   `error` instead of propagating (exit code still 2 per the contract —
   but only *after* every file was covered).

Regressions: `test_weird_zip_version_does_not_escape_identify`,
`test_scan_covers_every_file_past_a_hostile_zip` + harness probes B3/C.

## Harness defect (disclosed) + accidental confirmation

The first harness revision patched the zip-bomb's uncompressed size at
offset +22 in **both** headers — but the central directory stores it at
**+24** (which is what zipfile trusts), so the "4 GiB" never landed and
the cap was never exercised (`FAIL … cap reported: False`). Fixed:
local header +22, central +24.

Silver lining: the *accidental* corruption it caused proved the tool's
**second** bomb defense works — zipfile's overlap guard fired:

```
=== weighthound on the zipbomb ===
/tmp/opencode/bounty-debug/zipbomb_model.bin  [pytorch-zip, 156 B]
    zip with pickle entries: data.pkl (1 entries)
    [!] MEDIUM   PICKLE-004: pickle entry unreadable
        data.pkl: Overlapped entries: 'data.pkl' (possible zip bomb)
summary: MEDIUM=1  →  FINDINGS
exit: 1
```

With the corrected patch, the primary defense fires instead: declared
4 GiB > 256 MiB `MAX_PICKLE_ENTRY` → LOW "zip-bomb guard" finding **before
any read** (exit 0 by contract — a coverage advisory, not a detection;
FAIL_AT = MEDIUM).

## Reviewed, found sound (no change)

- safetensors: `MAX_HEADER` 64 MiB cap checked **before** reading the
  header (`impossible_hlen` 2^60 probe → ST-001 HIGH, fast).
- pickle: zip-bomb cap pre-read; nested depth cap (now reported, B2);
  `MAX_STREAMS = 64` concatenated-stream cap; entry read guarded
  (BadZipFile/RuntimeError/MemoryError → PICKLE-004).
- ONNX walker: varints ≤ 10 bytes (spec), message depth ≤ 3, byte ranges
  only (never copies payloads), `_WireError` → finding.
- HDF5: sweep capped (64 MB) with an explicit cap notification.
- GGUF: iteration is EOF-bounded — `2^63` tensor/KV counts probe exits
  cleanly in 0.06 s (B1 probe).
- `hf_repo`: `_safe_dest` is realpath-based, rejects absolute,
  drive-letter, and escaping names (probe E: 6/6 hostile names rejected);
  temp dir always removed in `finally`; token sent only as a Bearer header
  to HF endpoints.
- Reports: every untrusted string is `html.escape`d — hostile **filename**
  and hostile **zip entry name** (`<img src=x onerror=alert(1)>.pkl`,
  carrying a real `os.system` GLOBAL payload so the name reaches the
  report) produced zero live markup (probe C).
- Exit-code contract: every probe's rc ∈ {0,1,2}; no Python traceback on
  stderr anywhere in the 189-file fuzz corpus.

## Evidence (actual output)

**First harness run — against the UNFIXED code (3/7):**

```
weighthound bounty harness — corpus: /tmp/weighthound-bounty-6f8ovrvk
  PASS  A. mutation fuzz (189 files)  [max 0.07s]
  PASS  B1. hostile GGUF counts (2^63)  [rc=1 in 0.06s]
  PASS  B2. impossible safetensors header (2^60)  [rc=1 in 0.07s]
  FAIL  B3. zip-bomb (declared 4 GiB over .pkl)  [rc=1 in 0.06s; cap reported: False]
  FAIL  B4. 6-level nested pickles (depth-cap note reported)  [PICKLE-002 x3; cap note present: False]
  FAIL  C. XSS report over hostile corpus  [rc=2]
  FAIL  D. planted FIFO skipped (B1)  [HANG — FIFO was opened (defect B1)]

============================================================
3/7 probe groups passed
FAILED: B3. zip-bomb (declared 4 GiB over .pkl), B4. 6-level nested pickles (depth-cap note reported), C. XSS report over hostile corpus, D. planted FIFO skipped (B1)
```

(Triage: B3's FAIL was the harness's own off-by-2 — see above; C's rc=2
was defect B3 aborting the scan: `weighthound error: zip file version
14.8` with 194 files in the corpus.)

**After fixes — harness (8/8):**

```
weighthound bounty harness — corpus: /tmp/weighthound-bounty-6h165z86
  PASS  A. mutation fuzz (189 files)  [max 0.07s]
  PASS  B1. hostile GGUF counts (2^63)  [rc=1 in 0.06s]
  PASS  B2. impossible safetensors header (2^60)  [rc=1 in 0.06s]
  PASS  B3. zip-bomb (declared 4 GiB over .pkl)  [rc=0 in 0.07s; cap reported: True]
  PASS  B4. 6-level nested pickles (depth-cap note reported)  [PICKLE-002 x4; cap note present: True]
  PASS  C. XSS report over hostile corpus  [parses=True live_script=False live_img=False dangling_anchors=none]
  PASS  D. planted FIFO skipped (B1)  [rc=0 in 0.07s; planted file absent from scan: True]
  PASS  E. _safe_dest rejects hostile repo paths  [rejected 6/6; good path stays under base: True]

============================================================
8/8 probe groups passed
ALL PROBES PASSED
```

**Full test suite (134 → 139, five new regressions):**

```
$ .venv/bin/python -m pytest tests/ -q
........................................................................ [ 51%]
...................................................................      [100%]
139 passed in 0.21s
```

## Files changed

- `src/weighthound/identify.py` — B1 (regular-files-only walk), B3
  (broad catch in `_peek_zip`).
- `src/weighthound/pickle_scan.py` — B2 (depth-cap INFO finding), B3
  (`NotImplementedError` → PICKLE-004).
- `src/weighthound/cli.py` — B3 defense-in-depth (`_scan_file`,
  `cmd_identify` per-file errors).
- `src/weighthound/checks_meta.py` — PICKLE-002 `limits` now states the
  depth-cap coverage boundary.
- `scripts/fuzz_bounty.py` — new: the bounty harness (dev tool, stdlib
  only, deterministic).
- `tests/test_bounty_regressions.py` — new: 5 regression tests (B1, B2,
  B3 ×2, E).

## Honest limits of this bounty

- Mutation fuzzing uses **one fixed seed** (reproducible, not exhaustive);
  a second seed may find more.
- `hf_repo`'s **network layer** was not fuzzed (no network in the
  harness); probe E covers the path-safety logic offline, and M07's live
  run covered the happy path.
- The zip-bomb cap finding is **LOW by design** (coverage advisory →
  exit 0 under FAIL_AT=MEDIUM): a file whose scan was truncated by a cap
  is not itself a detection.
- `ollama-verify` manifest parsing was reviewed but not fuzzed (it reads
  the owner's own store, a different trust domain).
- This is a self-audit, not an independent penetration test — the
  SECURITY.md disclosure policy still applies for external reports.