# M02 — GGUF parser + static audit — ACTIVE

**APPROVAL:** 2026-12-26 · **APPROVED** by Maxence (owner, in OpenCode chat:
"I confirm and trust your scope"; read-only access to owner's models granted:
" You are allowed to inspect my ollama models & the 92Gb one in READ-ONLY").

**OBJECTIVE:**
Parse GGUF headers/tensor tables read-only and raise findings for the
file-level threat classes documented in research: parser-exploit anomalies
(overflow offsets, truncation, absurd counts — CVE-2024-41130 /
CVE-2025-53630 / CVE-2026-7482 class), hostile Jinja2 chat templates
(CVE-2024-34359 class), suspicious metadata (URLs/commands), split-shard
inconsistencies.

**CONSTRAINTS:**
- Read-only on owner files (`/mnt/storage/**`); never write/move/chmod there.
- Never load a model: parse header structures only, never materialize weights.
- Stdlib only. Parsing must not depend on llama.cpp being present.

**EXECUTION STEPS:**
1. `src/weighthound/gguf_parser.py`: streaming read-only parser — magic,
   version, KV map (all 13 metadata types incl. arrays), tensor info array,
   data-section layout + alignment; raises `GgufParseError` on malformed
   input; exposes tensor count/dims/offsets/declared-bytes.
2. `src/weighthound/gguf_audit.py`: checks GGUF-001..008 (see parser test
   plan), registered into `cli.AUDITS` for `scan`.
3. Tests: fixtures benign/hostile_template/overflow_offsets/truncated/
   url_metadata → expected severities; parser unit tests (KV round-trip).
4. Real-file validation (read-only): Ollama blobs + 92 GB quant shard 1;
   paste actual outputs. Investigate the odd shard tensor counts honestly.

**VERIFICATION PROTOCOL:**

- [ ] `.venv/bin/python -m pytest tests/ -q` — expected: all pass incl. new
  GGUF tests — **actual output:** (paste)
- [ ] `weighthound scan` on hostile/overflow/truncated fixtures — expected:
  exit 1 with named findings — **actual output:** (paste)
- [ ] Read-only run on real Ollama GGUF blob(s) + quant shard — expected:
  clean or explained findings — **actual output:** (paste)

**REFLECTION:** (fill after execution)

**STATUS / AUDIT:**
- status: in_progress
- results logged in STATE.md: pending
- audit_notes: Empty