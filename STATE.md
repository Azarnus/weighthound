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

- **M04 ollama-verify + Markdown report** (2026-12-26):
  `ollama_verify.py` (manifest walk, per-layer size + SHA-256 re-hash,
  OV-001..004, orphan-blob accounting, `--model` filter; strictly read-only,
  chunked streaming, TTY-gated progress) + `render_markdown()` + `scan --md`
  + `ollama-verify` subcommand. **Tests: 74 passed** (2026-12-26). Real-run
  validation on the owner's store `/mnt/storage/Ollama` (read-only):
  **7 models, 29 layers, all hashes + sizes match → CLEAN, exit 0** in 52 s
  (~70 GiB hashed); 7 orphan blobs counted (informational). Full fixture
  scan with JSON+MD: 23 files, exit 1 as expected (6 CRITICAL / 7 HIGH are
  the malicious fixtures). Evidence:
  `docs/handoffs/mission-04-ollama-verify.md`.

- **README rewrite** (2026-12-26): full public-facing README — checks
  catalog (verified by grepping check_ids from the tree, not memory),
  install/usage, exit codes, honest scope limits. Commit follows this edit.

- **M05 HDF5 + ONNX audits** (2026-12-26): `onnx_audit.py` (stdlib protobuf
  wire-format walker — ranges only, never copies payloads; ModelProto field
  numbers pinned to onnx.proto + empirical anchor on a real CNTK file;
  ONNX-001..005) + `h5_audit.py` (superblock v0/v2/v3 parsing — layouts
  pinned to the HDF5 File Format Specification v4.0 AND cross-checked
  against real h5py-generated files; v1 deliberately limited: no anchor
  obtainable; printable-run-guarded string sweep; HDF5-001..006).
  **Tests: 91 passed** (2026-12-26). Real-file validation: real 26 KB
  tiny-mnist.onnx + real HDF5 probes (v0 + v2 superblocks) → all CLEAN,
  exit 0. Notable findings: HDF5 2.0 (bundled in h5py 3.16) defaults to
  the classic v0 superblock; v0's 4-byte consistency flag confirmed by
  EOF-address-exact-file-size alignment. Dev-only dep added: h5py (runtime
  stays stdlib-only). Evidence: `docs/handoffs/mission-05-h5-onnx.md`.
  **Caveat:** the ONNX walker audits top-level fields + graph name/doc +
  opsets + metadata only — it does not descend into nodes/initializers;
  a payload hidden deep inside a TensorProto raw_data field is not seen.

## Next (priority order)

1. **Phase-2 planning** with the owner: behavioral backdoor probing
   (out of scope for v1 — needs a decision), HF-repo batch scanning,
   deeper ONNX descent (nodes/initializers) if wanted.
2. Optional polish: `weighthound scan` progress output for large
   directories; man-style `--help` epilog with examples.

## Registers & history

- **Defect register:** none yet.
- **Decisions:** name = `weighthound`; Python stdlib-only runtime; docs in
  English (project may be published).
- **Handoff history:** `docs/handoffs/` — one file per mission, never
  rewritten once finished.
- **Incidents:** none yet.