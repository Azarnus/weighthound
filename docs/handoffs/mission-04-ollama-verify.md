# M04 — Ollama manifest↔blob verification + Markdown report — DONE

**APPROVAL:** 2026-12-26 · **APPROVED** by Maxence (owner, chat: "You are
allowed to inspect my ollama models & the 92Gb one in READ-ONLY. I insist
but I use these. I need them untouched.").

**OBJECTIVE:**
Give weighthound a store-level integrity check: re-hash Ollama blobs and
compare against manifest digests (tamper/corruption detection for installed
models), plus a Markdown report format for human review.

**CONSTRAINTS:**
- Read-only on `/mnt/storage/Ollama` (owner's active store): blobs opened
  for reading only; never write/move/chmod/delete; no sudo.
- Hashing is I/O-bound (~70 GB across 7 models) — stream in chunks, show
  progress, keep `-q` silent.
- Stdlib only.

**EXECUTION STEPS:**
1. `src/weighthound/ollama_verify.py`: manifest discovery (namespace/model/
   tag tree), per-layer digest+size verification (OV-001..004), orphan-blob
   accounting, `--model NAME:TAG` filter.
2. `report.py`: `render_markdown()`; CLI `scan --md PATH`; new subcommand
   `ollama-verify --store PATH`.
3. Tests with a synthetic fake store in tmp_path (clean / tampered /
   missing / size-mismatch / orphan / broken-manifest cases).
4. Real run: `ollama-verify --store /mnt/storage/Ollama` (read-only) +
   final full fixture scan with JSON+MD outputs; paste actual outputs.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass —
  **actual output (2026-12-26):**
  ```
  74 passed in 0.08s
  ```
  (9 new ollama-verify tests: clean store, tampered blob → CRITICAL OV-003,
  missing blob → HIGH OV-001, size lie → HIGH OV-002, orphan blob counted
  but non-accusing, broken manifest → MEDIUM OV-004, model filter,
  missing store raises, CLI end-to-end with --out.)
- [x] `ollama-verify` on synthetic tampered store — expected: CRITICAL —
  covered by `tests/test_ollama_verify.py::test_tampered_blob_critical`
  (asserts OV-003 CRITICAL + exit code 1) and `test_cli_ollama_verify`
  (rc == 1, JSON report has command=ollama-verify + CRITICAL finding).
- [x] `ollama-verify --store /mnt/storage/Ollama` (read-only, owner store) —
  **actual output (2026-12-26):**
  ```
  embeddinggemma:300m  (manifest: .../library/embeddinggemma/300m)
      no findings
  gemma4:26b  (manifest: .../library/gemma4/26b)
      no findings
  qwen3-vl:8b  (manifest: .../library/qwen3-vl/8b)
      no findings
  glm-ocr:bf16  (manifest: .../library/glm-ocr/bf16)
      no findings
  qwen3.5:35b  (manifest: .../library/qwen3.5/35b)
      no findings
  qwen3.8:27b  (manifest: .../library/qwen3.8/27b)
      no findings
  embeddinggemma-2:740m  (manifest: .../library/embeddinggemma-2/740m)
      no findings
  summary: nothing  →  CLEAN
  store: /mnt/storage/Ollama — models checked: 7, layers hashed: 29,
  orphan blobs: 7
  exit=0
  real 0m52.406s  user 0m31.857s  sys 0m9.191s
  ```
  All 29 layers of all 7 installed models re-hashed; every blob matches
  its manifest digest and declared size. 7 orphan blobs present (blobs not
  referenced by any manifest — normal residue of removed models, reported
  as informational count only). Reports: `reports/ollama-verify.{json,md}`.
- [x] Full fixture scan with JSON+MD outputs — **actual output:**
  ```
  scan tests/fixtures/generated --out reports/fixtures-scan.json
                                --md reports/fixtures-scan.md -q
  exit=1  (findings ≥ MEDIUM present — expected for the fixture set)
  files: 23 | counts: {CRITICAL: 6, HIGH: 7, MEDIUM: 0, LOW: 4, INFO: 2}
  ```
  All 6 CRITICALs are pickle RCE fixtures (posix.system / builtins.eval /
  nested / multi-stream); HIGHs are the hostile GGUF/safetensors fixtures.
  Markdown report verified to render (verdict, severity table, per-file
  tables, scope disclaimer footer).

**REFLECTION:** Two real-run fixes came out of the live store pass:
1. First run spewed `\r` progress into the redirected log file — progress
   is now TTY-gated and throttled to whole-GiB steps, so `-q`-less runs and
   log redirects both stay clean.
2. Console header for manifests showed `[unknown, ?]` (manifests aren't
   model files) — `render_console` now prints `NAME:TAG (manifest: path)`
   when the result carries a model identity.
Also fixed during development: JSON key collision (`summary` from
results_to_json overwrote the store summary → renamed to `store_summary`)
and a test-side `Path / "x" + "y"` precedence bug. The 52s full-store hash
(~70 GiB) confirms the chunked streaming approach keeps memory flat.

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-26
- audit_notes: Empty