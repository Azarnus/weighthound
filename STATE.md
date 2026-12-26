# STATE.md — weighthound

**The single source of truth.** Created 2026-12-26. No predecessor doc —
this project starts here.

## Where things stand

- **Active / dormant since:** active 2026-12-26 (bootstrap day).
- **Version:** v0 (pre-alpha; no tagged release).
- **Tests:** see "Done" section — count only what pytest actually printed.
- **Core law:** never load/execute a model; static inspection only.

## 🔴 Critical caveats (read before making any status claim)

1. Behavioral backdoor detection (sleeper agents) is **out of scope for v1**
   — a static file auditor cannot see it. Any claim of "detects malicious
   models" must be qualified: file-level threats only (pickle RCE, parser
   anomalies, hostile templates, tampered blobs).
2. The 92 GB quant at `/mnt/storage/Qwen3.8-Flash-Next/` has a non-standard
   shard layout (33 parts, shard tensor counts looked odd in a raw header
   peek) — do not assume llama.cpp split semantics; parse and report facts.

## Done (verified against code, date)

- **Bootstrap** (2026-12-26): repo init, .gitignore, README stub —
  evidence: root commit `d148ff9`, `git log --oneline` output in
  `docs/handoffs/mission-00-bootstrap.md`.
- **M01 core** (2026-12-26): package skeleton (`src/weighthound/`:
  findings/identify/report/cli), fixture generator, pytest suite — evidence:
  `docs/handoffs/mission-01-core-identify.md`.
- **M02 GGUF audit** (2026-12-26): `gguf_parser.py` (read-only header/KV/
  tensor-table parser) + `gguf_audit.py` (checks GGUF-001..008: parse
  failure, absurd counts, offset-beyond-file, size overflow, layout oddities,
  split-shard awareness, Jinja2 SSTI template scan, metadata URL/command
  scan). **Tests: 47 passed** (2026-12-26). Real-file validation (read-only):
  qwen3-vl 5.7 GiB blob, embeddinggemma 593 MiB blob, quant shards
  1/2/33 of the 33-shard 92 GB set — **all CLEAN, exit 0**. Two false
  positives found on real files and fixed (tokenizer vocab scan; stale ggml
  type table — now pinned to the owner's llama.cpp source with an empirical
  anchor test). Evidence: `docs/handoffs/mission-02-gguf-audit.md`.
  **Caveat:** GGUF-004 exact-size checks cover types in `EXACT_SIZES`
  (transcribed from ggml-common.h static_asserts); unknown/IQ-block types
  fall back to a 1-bit/elem lower bound — missed-detection surface, by design
  (no guessing).

- **M03 pickle + safetensors** (2026-12-26): `pickle_scan.py` (pickletools
  opcode walk — never unpickles; dangerous-globals table incl. posix.system
  alias; multi-concatenated-stream scanning; nested-pickle detection;
  zip-bomb size caps) + `safetensors_audit.py` (header/offsets/dtype/metadata
  checks). **Tests: 65 passed** (2026-12-26). Real-file validation (owner-
  authorized tiny downloads in `samples/`): tiny-distilbert pytorch_model.bin
  → CLEAN, tiny-random-mpnet model.safetensors (87 tensors) → CLEAN. Real
  files caught 3 bugs fixtures missed (concatenated streams, GLOBAL operand
  resolution, order-dependent overlap check) — all fixed with regression
  fixtures. Evidence: `docs/handoffs/mission-03-pickle-safetensors.md`.
  **Caveat:** dangerous-globals table is curated, not exhaustive —
  obfuscated payloads (e.g. getattr chains via allowlisted modules) can
  slip through; INFO-level "unusual global" is the safety net, not a
  guarantee.

## Next (priority order)

1. **M04** — Ollama manifest↔blob SHA-256 verification (`ollama-verify`
   subcommand) + Markdown report + real-store validation run on
   `/mnt/storage/Ollama` (read-only). Mission:
   `docs/handoffs/mission-04-ollama-verify.md`.
2. Post-M04: README rewrite, AGENTS.md/STATE.md refresh, then Phase-2
   planning (behavioral backdoor probing, HF-repo batch scanning).

## Registers & history

- **Defect register:** none yet.
- **Decisions:** name = `weighthound`; Python stdlib-only runtime; docs in
  English (project may be published).
- **Handoff history:** `docs/handoffs/` — one file per mission, never
  rewritten once finished.
- **Incidents:** none yet.