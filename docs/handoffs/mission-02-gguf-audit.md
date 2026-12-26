# M02 — GGUF parser + static audit — DONE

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

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass incl. new
  GGUF tests — **actual output (2026-12-26):**
  ```
  47 passed in 0.07s
  ```
- [x] `weighthound scan` on malicious GGUF fixtures — expected: exit 1 with
  named findings — **actual output (2026-12-26, test_cli.py):** hostile
  template → GGUF-007 HIGH; overflow → GGUF-003 HIGH; truncated → GGUF-001
  HIGH; full fixture-dir scan exit_code=1 (asserted in test, 18 files).
- [x] Read-only run on real files — expected: clean or explained findings —
  **actual output (2026-12-26):**
  ```
  sha256-ed12a467… (qwen3-vl:8b blob, 5.7 GiB)      exit=0  CLEAN
  sha256-0800cbac… (embeddinggemma:300m, 593 MiB)   exit=0  CLEAN
  quant shard 00001/00033 (661 MiB)                 exit=0  CLEAN
  quant shard 00002/00033 (35.8 GiB)                exit=0  CLEAN
  quant shard 00033/00033 (1.1 GiB)                 exit=0  CLEAN
  ```
  (quiet mode: no findings → no output; exit 0 each. First run of the day
  had 2 false positives — see reflection.)

**REFLECTION:** Real-file validation earned its place — it caught two bugs
synthetic fixtures could not:
1. **Tokenizer vocab false positive:** GGUF-008 scanned `tokenizer.ggml.merges`
   (BPE tables legitimately contain strings like `Ġcurl s`) → HIGH on the
   clean qwen3-vl blob. Fixed: all `tokenizer.*` keys excluded from the
   URL/command scan (chat_template stays under GGUF-007). Regression
   fixture `vocab_tokens.gguf` + test added.
2. **Wrong ggml type table:** my from-memory enum was the pre-2024 numbering
   (Q8_0=6, Q2_K=8…). The owner's llama.cpp tree (ggml.h lines 389-434 +
   ggml-common.h static_asserts) has the current one (Q8_0=8, Q4_K=12…).
   Verified empirically: shard 1 `output.weight` [2560×248320] id 8 →
   ceil(n/32)×34 = 675,430,400 B == exact observed tensor gap. Table rewritten
   with source citations + pinned regression test + empirical anchor.
   Shard 2's "1 tensor" mystery solved: `per_layer_token_embd.weight`
   [160×320,001,536] Q5_1 (id 7) = 38.4 GB — fits the 35.76 GiB shard
   exactly. Shards 2+ carrying only split.count/split.no/split.tensors.count
   is standard llama.cpp split layout → GGUF-006 refined (was INFO noise).
   Lesson recorded in code comments: never restore enum tables from memory.

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-26
- audit_notes: Empty