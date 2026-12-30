# Mission 11 — user-facing evidence: demo, examples, stego check

Status: **COMPLETE** — phase C (demo), phase D (stego check), and
phase A (examples/) all done and verified. This file is the record;
finished sections are never rewritten.

## Scope

Three owner-approved workstreams (A+C confirmed 2026-12-30; Tier-1 check
chosen by the agent under the owner's delegation "I will let you choose.
But explain your choice(s) so I can understand"):

- **C — `weighthound demo`** — 60-second self-demo subcommand. DONE.
- **D — invisible-Unicode steganography check** (Tier-1 selection). DONE.
- **A — `examples/`** — committed, physically generated reports
  (benign real repos + one report per detection class) + regen-diff
  test. PENDING.

## Tier decision (agent chose, owner asked for plain-language rationale)

WeightScan-inspired capabilities were surveyed (see STATE.md Next
item 2). The agent's ranking and decision:

1. **Unicode steganography — IMPLEMENTED NOW (this mission).** Only
   Tier-1 item deliverable at full verification quality in one session:
   own fixtures, false-positive discipline, rationale registry entries,
   tests. Published attack class (BiDi-override "Trojan-Source", Unicode
   tag squattering): text invisible to a human reviewer but fully
   visible to the AI consuming the file — directly relevant now that
   models are wired into agents.
2. **EOF-tail / inter-tensor-gap carving + entropy — v0.3.0, first.**
   Closes the most severe blind spot (smuggled executables in leftover
   bytes) but needs its own mission: new parsers (PE/ELF/Mach-O/ZIP
   magic sniffing), entropy calibration, false-positive analysis on
   padded/quantized data.
3. **Range-lite inspection of over-cap scan-repo files — v0.3.0.**
   Bandwidth/speed value (audit a 40 GB model without downloading it);
   HTTP Range header work + HF API quirks; less new detection.
4. **Tier 2 (`trust_remote_code` .py lexical audit via stdlib
   `tokenize`; Ollama `.template`/`.system` layer audit) — v0.3.0
   after 2+3.**
5. **Tier 3 (README injection scan, commit-history drift, SARIF,
   verdict layer) — later, by demand.**

Anti-plagiarism line (owner decision, recorded): detection *capabilities*
are published research and not ownable; we never read WeightScan's
source and wrote 100% of our own design (check IDs, registry, severity
calibration, exclusions). WeightScan naming stays out of the README
(owner has not confirmed it).

## Phase C — `weighthound demo` (committed 6e6ab8f)

- Fixture builders moved from `scripts/make_fixtures.py` into the
  package (`src/weighthound/demo.py`): `scripts/` is not in the wheel
  (verified against `dist/weighthound-0.2.0-py3-none-any.whl`), so pip
  users could not run the dev script — the demo had to be a subcommand.
  One source of truth: demo subcommand + dev script + test suite.
- `cmd_demo` in `cli.py`: builds the full fixture set in a temp dir,
  scans `DEMO_PICKS` (drift-guarded by test), prints per-file verdicts,
  rmtree's the temp dir (tested). Exit 0 whenever the demo ran — the
  detections ARE the demonstration.
- `scripts/make_fixtures.py` + conftest `fx` = thin wrappers.

Verification (actual output, 2026-12-30):

```
145 passed in 0.47s          # 140 + 5 new in tests/test_demo.py
diff -r fx_old fx_new        # old script (git e791924) vs packaged builders
differing files (excluding README.txt): 0   # byte-identity of the move
```

New tests: determinism (byte-hash of double build), DEMO_PICKS drift,
demo output + exit code, temp-dir cleanup, script wrapper end-to-end.

## Phase D — invisible-Unicode steganography (GGUF-009 / ST-006 / ONNX-006)

New shared module `src/weighthound/unicode_stego.py`, wired into the
three text-bearing auditors:

- **GGUF-009** — `tokenizer.chat_template` + string metadata KVs
  (all other `tokenizer.*` data tables excluded — same rule as GGUF-008).
- **ST-006** — `__metadata__` strings, swept recursively.
- **ONNX-006** — the same four proto string fields ONNX-004 covers.

Character classes and severity (registry entries carry the full
rationale; `weighthound explain` prints them):

| class | codepoints | severity | note |
|---|---|---|---|
| tag | U+E0000..E007F | HIGH | decodable to ASCII → decoded into evidence; division-flag (after U+1F3F4) exempt |
| override | U+202A/202B/202D/202E | HIGH | LRE/RLE/LRO/RLO — Trojan-Source class |
| bidi | U+2066..U+2069, U+200E, U+200F | MEDIUM | isolates/marks — possible legitimate RTL, review not proof |
| pdf | U+202C | LOW | lone pop-directional = rendering artifact |

Deliberately NOT flagged (false-positive discipline, in every registry
`limits`): ZWSP/ZWNJ/ZWJ (emoji, Persian half-space), BOM, variation
selectors, soft hyphen. Reports escape flagged chars as ‹U+XXXX› so the
hidden text becomes visible. ASCII fast-path (`text.isascii()`) keeps
the sweep O(1) on the common case.

Fixtures: `stego_bidi.gguf`, `stego_tags.gguf` (tag run spelling
"exfil data"), `stego_meta.safetensors` (isolates), `stego_doc.onnx`;
all four added to DEMO_PICKS. Registry: 36 → 39 checks; count test
updated; 8 new tests in `tests/test_unicode_stego.py` (classifier,
clean-text FP discipline incl. family emoji + division flag + Persian,
severity calibration, tag decoding, double-sweep regression,
end-to-end × 3 containers, benign fixtures stay clean).

**Defect caught during verification (fixed pre-commit, never shipped):**
the GGUF sweep double-collected `chat_template` (inverted exclusion
condition) → demo showed HIGH×2 LOW×2 for stego_bidi.gguf instead of
HIGH×1 LOW×1. Caught by reading the demo output, fixed, regression
assertion added (`len(g) == 2`).

Verification (actual output, 2026-12-30):

```
153 passed in 0.41s
153 passed in 0.39s          # LC_ALL=C PYTHONUTF8=0

weighthound demo (excerpt):
  stego_bidi.gguf            gguf          HIGH×1 LOW×1
  stego_tags.gguf            gguf          HIGH×1
  stego_meta.safetensors     safetensors   MEDIUM×1
  stego_doc.onnx             onnx          HIGH×1 LOW×1
```

README "Try it in 60 seconds" block refreshed with the real 36-fixture /
14-pick output; check count 36 → 39 in README + AGENTS.md; CHANGELOG
[Unreleased] entry added.

## Phase A — examples/ (DONE 2026-12-30)

- `scripts/make_examples.py`: dev-side generator. `generate_detections()`
  is a pure function (fixtures → normalized report texts) so the test
  suite can import and diff it; `generate_benign()` scans the curated
  real repo at a **commit-sha-pinned revision** (HF API at generation
  time) and **refuses to produce output unless the verdict is CLEAN**.
  Normalization: `generated_at`/Date → placeholder, temp paths → stable
  labels. Benign reports need no path normalization — `scan_repo`
  already reports repo-relative paths (`r.path = f.path`).
- `examples/` (23 committed files): `benign/` (real repo, CLEAN,
  pinned `33a976c7ab7d…`, 7 files 0.75 MiB), `detections/` (10 report
  pairs, one per detection class incl. both stego classes),
  `MANIFEST.json` (provenance: repo, full commit sha, per-file LFS
  sha256, exit codes + fired check ids per example), `README.md`.
- `tests/test_examples.py` (4 tests): byte-identical regen-diff of all
  20 detection reports; MANIFEST ↔ disk consistency; benign clean +
  pinned-revision + file-list checks; detection ↔ manifest exit-code /
  check-id contract.
- Defect caught during generation (pre-commit): the benign path
  normalization computed an empty prefix → `str.replace("", "repo/")`
  interleaved "repo/" between every character of the JSON. Fixed
  (empty-prefix guard + removed unnecessary path logic — report paths
  are repo-relative already).

Verification (actual output, 2026-12-30):

```
157 passed in 0.79s          # 153 + 4 in tests/test_examples.py
benign: sshleifer/tiny-distilbert-base-cased-distilled-squad
        @ 33a976c7ab7d — CLEAN, 7 files
grep -rl "repo/repo/" examples/   → (empty — corruption fixed)
stego_tags.report.json: "decoded": "exfil data"   # stego evidence present
```

## Postscript — defect C4 (2026-12-30, CI-found, fixed)

The `eeafd0b` push turned CI red: ubuntu 4/4 + windows 4/4 + macos
py3.11 failed `test_scan_over_fixture_dir` (`assert 35 == 31`) —
this mission's 4 new stego fixtures changed the model-like fixture
count, and the assertion hardcodes it. Local runs said 157 passed
because conftest cached `tests/fixtures/generated/` (regenerated
only when missing) and my cache predated the stego fixtures. Fixed:
assertion → 35 (provenance comment), conftest regenerates
unconditionally via `weighthound.demo.build_all` every session.
Verified: `rm -rf tests/fixtures/generated` → 157 passed (also
`LC_ALL=C PYTHONUTF8=0`). Register entry: STATE.md C4.

## Postscript 2 — defects C4 + C5 (2026-12-30, both CI-found, fixed)

- **C4:** mission 11's 4 stego fixtures changed the model-like fixture
  count; `test_scan_over_fixture_dir` hardcoded 31. CI (fresh checkout)
  failed ubuntu+windows 4/4; local passed only because conftest cached
  the pre-stego fixture dir. Fixed: assertion → 35 + conftest
  regenerates unconditionally every session.
- **C5:** this mission's examples regen-diff test failed all 4 windows
  legs — the normalizer stripped temp prefixes from raw JSON text keyed
  on `os.sep`, but Windows stores backslashes JSON-escaped, so the
  pattern never matched. Fixed: parse-first + separator-aware stripping
  + dump_json-exact re-serialization; regression test simulates
  Windows paths on any OS. Bonus: `--skip-benign` erasing the committed
  MANIFEST's benign entries — now preserves them.

Verified: 158 passed (fresh fixtures, both locales); all 20 detection
reports byte-identical on regeneration; MANIFEST round-trip 0 diff.
Register entries: STATE.md C4 + C5.
