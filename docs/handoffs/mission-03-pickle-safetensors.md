# M03 — Pickle static scan + safetensors header audit — DONE

**APPROVAL:** 2026-12-26 · **APPROVED** by Maxence (owner, chat: "If you need
models, you can download small ones inside the project's folder as you
proposed" + scope trust).

**OBJECTIVE:**
Detect the file-level RCE class (pickle deserialization payloads — the
JFrog-2024 ~100-malicious-models vector) without ever unpickling, and audit
safetensors headers for malformed/hidden data.

**CONSTRAINTS:**
- NEVER unpickle/load. Opcode walking uses stdlib `pickletools` (a parser,
  never an executor) + raw-byte heuristics. Zip entries are read into memory
  with pre-read size caps (zip-bomb guard); nothing is extracted to disk.
- Stdlib only. No new dependencies.
- Real-file validation with a downloaded tiny public model in `samples/`
  (gitignored). Owner's models untouched.

**EXECUTION STEPS:**
1. `src/weighthound/pickle_scan.py`: opcode walk (GLOBAL/STACK_GLOBAL/INST/
   OBJ → module.name resolution via string-stack), dangerous-globals table
   (os/posix.system, subprocess.*, builtins.eval/exec/__import__, socket,
   urllib, ctypes, pickle.loads…), torch/numpy allowlist prefixes, string
   sweep (URLs, curl|sh), nested-pickle detection (bytes operands starting
   with a pickle PROTO or PK magic, depth-capped), zip-entry size caps.
2. `src/weighthound/safetensors_audit.py`: header length sanity, JSON parse,
   tensor entry shape, dtype set, data_offsets vs EOF/overlap, shape
   sanity, __metadata__ sweep (URLs, curl|sh, bloat).
3. Register both in `cli.AUDITS`; fixtures + tests; tiny real model in
   `samples/` for validation.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass —
  **actual output (2026-12-26):**
  ```
  65 passed in 0.08s
  ```
- [x] Malicious pickle fixtures → CRITICAL/HIGH, exit 1 — covered by
  test_pickle_scan.py (rce.pkl → CRITICAL posix.system; rce_nested.bin →
  CRITICAL ×2 incl. builtins.eval; nested_pickle.bin → PICKLE-002 + inner
  CRITICAL; multi_stream.pkl → CRITICAL in stream 2) and asserted end-to-end
  in test_cli.py (fixture-dir scan exit_code=1, 23 files).
- [x] scan of downloaded tiny REAL models (owner authorized small downloads
  into `samples/`, gitignored) — **actual output (2026-12-26):**
  ```
  samples/tiny-distilbert-pytorch_model.bin  [pickle, 239.1 KiB]
      raw pickle stream, protocol 2
      no findings
  summary: nothing  →  CLEAN        exit=0
  samples/tiny-mpnet-model.safetensors  [safetensors, 927.6 KiB]
      87 tensors, header 8848 B
      no findings
  summary: nothing  →  CLEAN        exit=0
  ```

**REFLECTION:** The real pickle file was a goldmine — it exposed TWO bugs
that no fixture could:
1. **Concatenated streams:** the file is legacy-torch format =
   [pickle(huge int)][pickle(1001)][torch metadata dict][tensor dict]
   [storage-id list][appended raw float data]. `pickletools.genops` stops at
   the first STOP → naive scan saw only stream 1 (a harmless integer) and
   reported CLEAN without ever examining the payload. A hostile file could
   hide its payload in stream 3 the same way. Fixed: `_scan_all_streams`
   resumes after each STOP when the next byte starts a PROTO stream;
   64-stream cap; trailing raw data ends the scan. Regression fixture
   `multi_stream.pkl`.
2. **GLOBAL operand resolution:** protocol ≤2 GLOBAL carries "module name"
   as ONE whitespace operand (`'collections OrderedDict'`), not two stack
   strings — my resolver produced garbage (`?.distilbert...weight`). Fixed:
   GLOBAL parses its own operand; STACK_GLOBAL (protocol ≥4) keeps the
   stack logic. Regression fixture `rce_proto2.pkl`.
Also fixed during development: safetensors overlap check was order-dependent
(false positives on shuffled layouts) → replaced with a sorted true-overlap
pass + `test_shuffled_layout_no_false_overlap`.
Real-file validation caught 3 bugs vs 0 caught by fixtures alone — the
method earns its keep.

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-26
- audit_notes: Empty