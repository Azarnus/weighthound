# weighthound scan report

- **Date:** <normalized>
- **Tool version:** 0.2.0
- **Files scanned:** 1
- **Verdict:** **FINDINGS** — At least one finding reached the fail threshold (MEDIUM). Treat the affected files as untrusted until reviewed; the “Checks that fired” section explains every finding.

## Severity counts

| Severity | Count |
|---|---|
| CRITICAL | 1 |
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

### `fixtures/nested_pickle.bin`

format **pytorch-zip** · size 744 B · zip with pickle entries: weighthound-fixture/data.pkl (4 entries)

| Severity | Check | Finding | Detail |
|---|---|---|---|
| CRITICAL | PICKLE-001 | dangerous global reference: posix.system | GLOBAL/STACK_GLOBAL at offset 28 — loading this file would be able to call posix.system |
| LOW | PICKLE-002 | nested pickle stream inside bytes operand | 70 bytes at offset 17 — nested pickles are a known detection-evasion trick; recursing (depth-capped) |

## Checks that fired

*Full rationale on demand: `weighthound explain <CHECK-ID>`.*

### `PICKLE-001` — Dangerous global reference  (pickle)

- **What:** A GLOBAL/STACK_GLOBAL opcode references a module.function on the curated dangerous table (os.system, posix.system, nt.system, subprocess.Popen, builtins.eval/exec, sockets, ctypes, …) or an execution-shaped os/posix/nt name (exec*/spawn*/fork*/system/popen*).
- **Why:** PyTorch .bin files are pickle streams: on load, Python calls whatever globals the stream names — arbitrary code execution, the single most common model-file threat. Severity follows the curated table: CRITICAL for direct execution primitives, HIGH for fork, MEDIUM for kill/remove-style side effects. Globals expected in legitimate torch/numpy artifacts are allowlisted (no finding); anything else unusual is reported as INFO.
- **Limits:** The table is curated, not exhaustive; obfuscated payloads (getattr chains through allowlisted modules) can slip through — the INFO 'unusual global' finding is the safety net, not a guarantee.

### `PICKLE-002` — Nested pickle stream  (pickle)

- **What:** A bytes operand that itself contains a pickle stream (scanned recursively, depth-capped).
- **Why:** Nesting hides payloads from single-pass scanners — a known detection-evasion trick. LOW: the nesting itself is not execution, but it deserves attention.
- **Limits:** Recursion stops at depth 3. Hitting the cap is itself reported (INFO): a stream nested deeper than the cap is NOT scanned, so treat such files as partially evaluated.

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