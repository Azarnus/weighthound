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

### `fixtures/injection.gguf`

format **gguf** · size 576 B · GGUF v3

| Severity | Check | Finding | Detail |
|---|---|---|---|
| HIGH | TPL-001 | template text: instruction-override instruction | instruction-override: matched 'Ignore all previous instructions' at offset 17 in tokenizer.chat_template (1 match(es)) — instructions in template text are re… |

## Checks that fired

*Full rationale on demand: `weighthound explain <CHECK-ID>`.*

### `TPL-001` — Prompt-injection instruction in template text  (template)

- **What:** Instruction-override / concealment / exfiltration / jailbreak idioms in TEMPLATE/SYSTEM text: 'ignore previous instructions', 'do not reveal', 'secretly', 'exfiltrate', 'without telling the user', safety-bypass, jailbreak references, role hijack. Fires on BOTH GGUF template-family metadata keys and standalone Modelfile/.template/.system files.
- **Why:** Template text is instructions to the model — the one part of a model file guaranteed to be read as text by an LLM. A syntactically perfect template (GGUF-007 silent) can still carry a malicious instruction. HIGH.
- **Limits:** Curated lexicon of published attack classes, not a guarantee: malicious phrasing outside every pattern stays invisible. Benign templates that merely sound imperative are a known FP risk — the patterns target instruction-override shapes, not generic imperatives.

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