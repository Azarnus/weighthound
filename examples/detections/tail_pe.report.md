# weighthound scan report

- **Date:** <normalized>
- **Tool version:** 0.3.0
- **Files scanned:** 1
- **Verdict:** **FINDINGS** — At least one finding reached the fail threshold (MEDIUM). Treat the affected files as untrusted until reviewed; the “Checks that fired” section explains every finding.

## Severity counts

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 1 |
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

## Files

### `fixtures/tail_pe.gguf`

format **gguf** · size 960 B · GGUF v3

| Severity | Check | Finding | Detail |
|---|---|---|---|
| HIGH | GGUF-010 | data section: PE executable signature in undeclared bytes | verified PE executable structure at file offset(s) [448] — outside every declared tensor range; no loader reads these bytes |

## Checks that fired

*Full rationale on demand: `weighthound explain <CHECK-ID>`.*

### `GGUF-010` — Undeclared bytes: carved structure (tail/gaps)  (GGUF)

- **What:** Bytes inside the data section that fall outside every declared tensor range (the tail after the last tensor, gaps between tensors) contain: verified executable magic (PE — MZ plus a valid e_lfanew pointing at 'PE\0\0' — ELF, Mach-O), verified archive magic (ZIP local header, 7z), a script shebang at a leftover region's start, or ≥1 KiB of high-entropy (≥7.0 bits/byte) compressed/encrypted-looking filler.
- **Why:** Loaders read ONLY declared ranges — anything outside them is invisible to every parser, the classic hiding place for a smuggled executable that resurfaces when a file is repackaged or mis-sliced. HIGH: verified executable structure; MEDIUM: archive or high-entropy filler; LOW: shebang. Entropy is measured ONLY on leftover bytes — real weight data is high-entropy everywhere, so measuring declared data would flag every legitimate model.
- **Limits:** Magic scan capped at 32 MiB of leftover; entropy window 8 MiB (caps reported in evidence when hit). Files containing a tensor type with no exactly computable size SKIP entropy (their spans would be under-declared) — magic still applies. Inter-tensor gaps are alignment padding by design and judged by the same rules (zeros never fire).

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