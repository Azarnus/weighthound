# weighthound scan report

- **Date:** <normalized>
- **Tool version:** 0.3.0
- **Files scanned:** 1
- **Verdict:** **FINDINGS** — At least one finding reached the fail threshold (MEDIUM). Treat the affected files as untrusted until reviewed; the “Checks that fired” section explains every finding.

## Severity counts

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 2 |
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

### `fixtures/stego_bidi.gguf`

format **gguf** · size 672 B · GGUF v3

| Severity | Check | Finding | Detail |
|---|---|---|---|
| HIGH | GGUF-009 | tokenizer.chat_template: invisible Unicode — override×1 | 1 invisible character(s) of class 'override' (RLO) in tokenizer.chat_template — positions [148] visible form: {{- bos_token -}}{%- set messages = messages \|… |
| HIGH | TPL-001 | template text: instruction-override instruction | instruction-override: matched 'ignore previous instructions' at offset 149 in tokenizer.chat_template (1 match(es)) — instructions in template text are read … |
| LOW | GGUF-009 | tokenizer.chat_template: invisible Unicode — pdf×1 | 1 invisible character(s) of class 'pdf' (PDF) in tokenizer.chat_template — positions [177] visible form: {{- bos_token -}}{%- set messages = messages \| defa… |

## Checks that fired

*Full rationale on demand: `weighthound explain <CHECK-ID>`.*

### `GGUF-009` — Invisible Unicode in template/metadata  (GGUF)

- **What:** The chat template or a string metadata value contains Unicode characters that render invisible or near-invisible: directional overrides (LRE/RLE/LRO/RLO — the Trojan-Source class), tag characters (U+E0000..E007F, which can spell arbitrary sentences), or bidi isolates/marks. The report escapes each flagged character as ‹U+XXXX› so the hidden text becomes visible to the reviewer.
- **Why:** These characters are fully visible to the AI consuming the file but invisible to the human reviewing it — a published prompt-injection vector (BiDi-override and Unicode-tag steganography attacks) that matters more as models get wired into agents. HIGH for overrides and tag characters (essentially never legitimate in metadata; tag runs are decoded into the evidence when they spell text); MEDIUM for isolates/marks (can be legitimate RTL text — review required, not proof); LOW for a lone pop-directional (rendering artifact).
- **Limits:** Scans tokenizer.chat_template + string metadata KVs; all other tokenizer.* data tables are excluded (a tokenizer must be able to encode any text — same exclusion as GGUF-008). Deliberately NOT flagged: ZWSP/ZWNJ/ZWJ, BOM, variation selectors, soft hyphen — legitimate emoji/ligature/Persian usage would drown the signal. Tag runs directly after U+1F3F4 (division-flag emoji) are exempt.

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