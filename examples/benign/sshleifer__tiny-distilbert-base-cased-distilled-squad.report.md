# weighthound scan report

- **Date:** <normalized>
- **Tool version:** 0.3.0
- **Files scanned:** 7
- **Verdict:** **CLEAN** — No finding reached the fail threshold (MEDIUM). Advisory observations, if any, never fail a scan. CLEAN is not a certification of safety — see “Limits of this scan” below.

## Severity counts

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 0 |
| ERROR | 0 |

## How to read severities

| Tier | Meaning | Fails scan? |
|---|---|---|
| **CRITICAL** | dangerous fact — the file enables code execution or tampering when loaded; act on it | yes |
| **HIGH** | dangerous fact — parser-exploit surface or integrity breach; act on it | yes |
| **MEDIUM** | suspicious structure — fails the scan until reviewed and explained | yes |
| **LOW** | advisory — not malicious by itself; verify provenance | no |
| **INFO** | advisory — context, coverage, or limit note; verify provenance | no |

## Extra

- **repo:** sshleifer/tiny-distilbert-base-cased-distilled-squad
- **revision:** 33a976c7ab7d41310ea4063d311dbf66c8aaa001
- **files_total:** 7
- **files_downloaded:** 7
- **files_range_proxied:** 0
- **hashes_verified:** 2
- **files_skipped:** 0
- **unverifiable (no published LFS sha256):** 5

## Files

### `.gitattributes`

size 345 B · unrecognized

No findings.

### `config.json`

size 467 B · unrecognized

No findings.

### `pytorch_model.bin`

format **pickle** · size 239.1 KiB · raw pickle stream, protocol 2 · sha256 `849b1b8d5e5207dfeaaf8f84a554faced978748b789f2ece180530ea767086dd`

No findings.

### `special_tokens_map.json`

size 112 B · unrecognized

No findings.

### `tf_model.h5`

format **hdf5** · size 285.9 KiB · HDF5 signature (Keras .h5 family) · sha256 `a2fb026c97b76e5afe12e6e2738c1de48abd3203a56ca9b16deffb9ec9cd45d6`

No findings.

### `tokenizer_config.json`

size 49 B · unrecognized

No findings.

### `vocab.txt`

size 208.4 KiB · unrecognized

No findings.

## Checks that fired

None — nothing was flagged.
## Limits of this scan

- A CLEAN verdict means “no known static threat detected by the documented checks” — it is NOT a certification of safety.
- Behavioral backdoors (sleeper agents) are out of scope for any static file audit; weighthound detects file-level threats only.
- The dangerous-globals table is curated, not exhaustive; obfuscated payloads (e.g. getattr chains through allowlisted modules) can slip through. The INFO-level “unusual global” is a safety net, not a guarantee.
- The ONNX audit does not descend into nodes/initializers; a payload hidden inside a TensorProto raw_data field is not seen.
- HDF5 superblock v1 gets no address checks (no empirical anchor obtainable; documented by design).
- GGUF exact-size checks cover known ggml types; unknown/IQ-block types fall back to a 1-bit-per-element lower bound.
- scan-repo: files without a published LFS sha256 are content-audited but their integrity cannot be verified (REPO-004 counts them).
- scan-repo range-lite: over-cap GGUF/safetensors files are inspected from head+tail windows only — never hash-verified, middle not fetched (REPO-005 marks every proxied file).
- Python (.py) and template-file audits are calibrated for MODEL-REPO context: scanning a general code directory flags dual-use tooling; the lexicons are curated attack-class tables, not guarantees.
- zip containers — including MLX (Apple Silicon) .npz weight files — are identified but have no deep audit module yet: 'no findings' on a zip means identification-only, not contents-verified.
- Every finding is deterministic — same file, same findings, every run; no machine learning, no randomness. Severities are documented expert judgments about exploitability, not probabilities. `weighthound explain <CHECK-ID>` gives the full rationale for any check.
- weighthound complements, not replaces, dedicated tooling (e.g. protectai/pickle-scanner); it is a fast, zero-dependency first pass.

---
*weighthound never loads or executes models — static byte inspection only. File-level threats only; behavioral backdoors (sleeper agents) are out of scope.*