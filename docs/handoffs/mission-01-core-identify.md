# M01 — Core package: findings, identify, CLI, report — ACTIVE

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

- [ ] `.venv/bin/python -m pytest tests/ -q` — expected: all pass —
  **actual output:** (paste)
- [ ] `.venv/bin/python -m weighthound identify` on a generated fixture —
  expected: correct format detection — **actual output:** (paste)

**REFLECTION:** (fill after execution)

**STATUS / AUDIT:**
- status: in_progress
- results logged in STATE.md: pending
- audit_notes: Empty