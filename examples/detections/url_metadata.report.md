# weighthound scan report

- **Date:** <normalized>
- **Tool version:** 0.3.0
- **Files scanned:** 1
- **Verdict:** **CLEAN** — No finding reached the fail threshold (MEDIUM). Advisory observations, if any, never fail a scan. CLEAN is not a certification of safety — see “Limits of this scan” below.

## Severity counts

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 1 |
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

## Files

### `fixtures/url_metadata.gguf`

format **gguf** · size 544 B · GGUF v3

| Severity | Check | Finding | Detail |
|---|---|---|---|
| LOW | GGUF-008 | metadata 'description': URL present | 'https://weighthound.invalid/model-card' — not malicious by itself; verify provenance |

## Checks that fired

*Full rationale on demand: `weighthound explain <CHECK-ID>`.*

### `GGUF-008` — Metadata URL / download-and-execute  (GGUF)

- **What:** URLs or download-and-execute strings (curl/wget … | sh) inside GGUF key-value metadata.
- **Why:** Metadata is displayed in model cards and pasted into terminals by users and agents; a 'download and run' lure is an execution vector. HIGH for download-and-execute strings; LOW for a plain URL (model cards legitimately link to documentation — not malicious by itself).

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