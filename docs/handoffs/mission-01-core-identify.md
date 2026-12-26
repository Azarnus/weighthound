# M01 — Core package: findings, identify, CLI, report — DONE

**APPROVAL:** 2026-12-26 · **APPROVED** by Maxence (owner, in OpenCode chat:
"I confirm and trust your scope… Good Luck :D")

**OBJECTIVE:**
Deliver the runnable skeleton of weighthound: a stdlib-only CLI that
identifies model files (format, size, SHA-256), emits severity-ranked
findings, and writes JSON reports — the foundation every audit module plugs
into.

**CONSTRAINTS:**
- Python stdlib only at runtime; pytest for tests only (in `.venv`).
- NEVER load/execute any model file (AGENTS.md rule 2). Fixtures are
  synthetic and never executed.
- Owner's model stores are read-only (AGENTS.md rule 3).

**EXECUTION STEPS:**
1. `src/weighthound/`: `findings.py` (Finding/Severity/FindingList),
   `identify.py` (magic-byte format detection + sha256 + size sanity),
   `report.py` (JSON writer), `cli.py` (argparse: `identify`, `scan`
   stub, exit codes 0/1/2 ClamAV-style), `__main__.py`.
2. `scripts/make_fixtures.py`: generate benign/malicious fixtures
   (pickles built via `__reduce__` tuples — created, never unpickled;
   synthetic GGUF/safetensors byte streams).
3. `tests/`: pytest for identify + findings + report + fixture scanner
   contract.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass —
  **actual output (2026-12-26):**
  ```
  28 passed in 0.08s
  ```
- [x] `.venv/bin/python -m weighthound identify` on generated fixtures —
  expected: correct format detection — **actual output (2026-12-26):**
  ```
  tests/fixtures/generated/benign.gguf
    format : gguf  (GGUF v3)
    size   : 448 bytes
    sha256 : (not computed)
  tests/fixtures/generated/rce.pkl
    format : pickle  (raw pickle stream, protocol 4)
    size   : 83 bytes
    sha256 : (not computed)
  ```
- [x] `.venv/bin/python -m weighthound scan tests/fixtures/generated --out reports/m01-scan.json -q` —
  expected: exit 0 (no audit modules yet), 13 files, JSON report —
  **actual output (2026-12-26):**
  ```
  exit=0
  files: 13 | exit: 0 | formats: ['gguf', 'hdf5', 'pickle', 'pytorch-zip', 'safetensors']
  ```
- [x] Fixture payload sanity via `pickletools.dis` (static disassembly,
  nothing executed) — expected: `posix.system` GLOBAL + REDUCE visible —
  **actual output (2026-12-26):**
  ```
  40: \x93 STACK_GLOBAL      (after SHORT_BINUNICODE 'posix', 'system')
  79: R    REDUCE
  ```

**REFLECTION:** First run had 2 bugs caught by tests/inspection:
`identify --json` emitted the nested ScanResult shape instead of flat
identity dicts (fixed), and pickle protocol was miscomputed as `head[1]-0x80`
giving "protocol -124" (fixed). `scan --out` didn't create missing parent
directories (fixed). Disassembly revealed `os.system` pickles as
`posix.system` — the M03 dangerous-globals list must cover such aliases.
GGUF fixtures are structurally written but not yet parsed by any audit
module — that validation belongs to M02.

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-26
- audit_notes: Empty