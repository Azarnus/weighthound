# Mission 13 — Range-lite scan-repo (v0.3.0 roadmap item 2)

Status: **COMPLETE** — design, implementation, tests, live verification,
docs. Second v0.3.0 feature (after mission 12's carving/entropy).

## The blind spot

`scan-repo` skips any file over `--max-download-mb` (default 64 MB).
A 40 GB model repo is therefore a blind spot: the file is listed,
counted, and never inspected. Range-lite closes it without pretending
to be a full download.

## Design (original — our own module, IDs, calibration)

New module `src/weighthound/range_scan.py`, wired into `hf_repo.scan_repo`:

1. **Windows**: first 4 MiB (magic + header + declared tensor infos) and
   last 4 MiB (the post-last-tensor region where mission 12's carving
   leftovers live) are fetched via HTTP `Range: bytes=start-end`.
2. **Sparse proxy**: head at offset 0, tail at the end, zeros between —
   written to disk sparsely (`write_proxy`: seek + truncate; the middle
   is a file hole — no RAM, no disk beyond the ~8 MiB of real bytes).
   In-memory `build_proxy` is the reference implementation (tests).
   The proxy has the DECLARED size, so every audit runs unchanged — no
   audit duplication, no new detection logic.
3. **Scope**: GGUF + safetensors ONLY (small self-describing headers,
   explicit tensor layouts). Pickle/PyTorch excluded (stream formats —
   head/tail windows are semantically unsound; RCE opcodes hide in the
   stream, not the margins). ONNX/HDF5 excluded for now (whole-structure
   audits — a partial protobuf/object-header graph cannot be parsed
   faithfully; fast-follow candidate). Non-applicable formats keep the
   plain skip, and the skip detail now SAYS so.
4. **Honesty**: LFS sha256 can NEVER be verified from partial bytes →
   proxied files are counted separately (`files_range_proxied`), each
   gets an INFO finding (`REPO-005`) and a `range_scan` identity meta
   block (declared_size, head_bytes, tail_bytes,
   server_supported_range, lfs_verified=false). Server ignoring Range
   (200 answer to a range request) → head-only proxy, meta records
   `server_supported_range=false`, tail carving skipped, report says so.
   Window-fetch failure → degrade to the plain skip, never abort the
   repo scan (same one-bad-file discipline as the download path).
   REPORT_LIMITS gained a range-lite bullet → appears in every report.
5. **CLI**: `--no-range-scan` restores the old skip-everything behavior
   (default ON — the whole point is closing the blind spot). Console
   summary + Markdown extra gained `range-proxied` /
   `files_range_proxied`; the "nothing was downloaded" WARNING became a
   NOTE when files were range-proxied.

Registry: 41 → 42 checks (REPO-005 + REPORT_LIMITS bullet).

## Verification (actual output, 2026-12-30)

Suite:

```
185 passed in 2.63s        # 169 + 16 new in tests/test_range_scan.py
```

16 new tests: build_proxy layout (head/tail/zeros/exact size, overlap,
degenerate), write_proxy ≡ build_proxy equivalence + sparse-file
degenerates, fetch_window transport semantics (Range header sent, 206
honoured, 200-on-head accepted, 200-on-tail refused, HTTPError/URLError
→ None), range_applicable formats, and end-to-end `scan_repo` with a
fake listing + fake range transport serving slices of a synthetic
~10 MiB GGUF through the REAL audit pipeline (`cli._scan_file`):
tail-PE detected (GGUF-010 HIGH) through the range path; proxy
byte-identical to the whole file when the middle is zeros (fidelity
test); benign large file stays CLEAN; pickle over cap NOT proxied (and
the skip detail says why); `range_scan_enabled=False` → plain skip;
head-only when server ignores Range (meta honest); window failure →
skip; CLI flag wiring both ways.

Examples regen-diff caught the expected doc drift (new REPORT_LIMITS
bullet) → examples regenerated (13 files, pure additions: the counter
line + the limits bullet; benign content unchanged, pinned commit
still valid) → regen-diff green.

LIVE verification (real network, real HF CDN — the unit tests use a
fake opener; this proves real HTTP 206 handling):

```
$ weighthound scan-repo microsoft/Phi-3-mini-4k-instruct-gguf \
    --include "Phi-3-mini-4k-instruct-q4.gguf" --out ... --md ...

Phi-3-mini-4k-instruct-q4.gguf  [gguf, 2.2 GiB]
    GGUF v3
    [ ] INFO     REPO-005: range-proxied inspection — partial bytes, hash NOT verifiable
        fetched head 4194304 B + tail 4194304 B of the declared 2393231072 B via HTTP Range
        and audited the reconstruction; ... this file was NOT hash-verified.
summary: INFO=11  →  CLEAN
repo: microsoft/Phi-3-mini-4k-instruct-gguf@main — files: 11, downloaded: 0,
      range-proxied: 1, hashes verified: 0, skipped: 10, unverifiable: 0
exit=0
```

JSON report: `files_range_proxied: 1`, identity meta
`{declared_size: 2393231072, head_bytes: 4194304, tail_bytes: 4194304,
server_supported_range: True, lfs_verified: False}`. Markdown carries
the counter (2 occurrences).

Honesty probe (did the checks RUN on the proxy?):

```
head window fetched: 4194304 B
Phi-3 q4: tensors=195 data_offset=737504 leftover_spans=0 leftover_bytes=0
```

195 tensors parsed from the 4 MiB head window ALONE; leftover = 0 B —
well-formed llama.cpp output, same pattern as the owner's shards in
mission 12. CLEAN means "ran and found nothing to inspect".

Cost check (the sparse-write fix found during this mission): the first
draft built the proxy in RAM (`bytearray(declared_size)`) — a 40 GB
file would have needed 40 GB RAM + 40 GB temp disk, defeating the
purpose. Fixed to on-disk sparse write before the live run: 8 MiB of
real bytes for a file of any declared size.

## Synced artifacts

- Registry 41 → 42 (REPO-005) + count test; REPORT_LIMITS bullet.
- README: scan-repo feature row (range-lite + REPO-005 + flag); also
  FIXED a transparency gap found while editing — the feature table was
  missing GGUF-009/010, ST-006/007, ONNX-006 (missions 11/12 updated
  the count but not the rows); explain count 41 → 42.
- CHANGELOG [Unreleased]; AGENTS.md (42 checks, 185 tests, mission 13,
  scan-repo command line); examples regenerated (limits bullet).

## Next (v0.3.0 roadmap, unchanged order)

3. Tier 2: `trust_remote_code` .py lexical audit (stdlib `tokenize`);
   Ollama `.template`/`.system` layer audit.
Then: release v0.3.0 (owner decision: bundle with the rest).