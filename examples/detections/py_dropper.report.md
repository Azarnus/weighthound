# weighthound scan report

- **Date:** <normalized>
- **Tool version:** 0.3.0
- **Files scanned:** 1
- **Verdict:** **FINDINGS** — At least one finding reached the fail threshold (MEDIUM). Treat the affected files as untrusted until reviewed; the “Checks that fired” section explains every finding.

## Severity counts

| Severity | Count |
|---|---|
| CRITICAL | 2 |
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

### `fixtures/py_dropper.py`

format **python** · size 264 B · Python source (trust_remote_code execution surface)

| Severity | Check | Finding | Detail |
|---|---|---|---|
| CRITICAL | PY-002 | download-and-execute pattern (network + execution sink) | network primitive(s) urllib.request.urlopen AND execution sink(s) exec in the same file — the dropper shape: fetch, then run |
| CRITICAL | PY-003 | execution of decoded bytes (decode + exec sink) | decode primitive(s) base64.b64decode AND execution sink(s) exec — encoded payloads decoded into code is attack-only |
| HIGH | PY-005 | dynamic code / sandbox-escape idioms | non-literal exec/eval/compile/import, dunder traversal, or dynamic-attribute indexing — computed code and sandbox-escape gadgets are attack-only in model repos |

## Checks that fired

*Full rationale on demand: `weighthound explain <CHECK-ID>`.*

### `PY-002` — Download-and-execute pattern  (python)

- **What:** A network primitive (urllib/requests/httpx/aiohttp/http.client/socket chains or from-imports) AND an execution sink (exec/eval, shell primitive, subprocess, __import__, importlib) in the same file.
- **Why:** The dropper shape: fetch a payload, then run it. Both primitives alone have benign uses; together, in model-repo Python, they are attack-only. CRITICAL.
- **Limits:** Same-file co-occurrence (not proximity): obfuscation that separates the pieces does not defeat detection — it IS the detection. May co-fire with PY-001/PY-005 for the underlying sink (by design: the combo names the pattern, the primitives name the pieces).

### `PY-003` — Execution of decoded bytes  (python)

- **What:** A decode-to-bytes primitive (base64/codecs/marshal/pickle/binascii/bytes.fromhex) AND an execution sink in the same file.
- **Why:** Encoded payloads decoded into code is attack-only: no model repo needs b64decode(marshal.loads(...)) + exec. CRITICAL.
- **Limits:** Same-file co-occurrence granularity as PY-002. Decode without a sink is not flagged (ingredient alone — documented gap).

### `PY-005` — Dynamic code / sandbox-escape idioms  (python)

- **What:** exec/eval/compile/__import__/importlib.import_module with NON-literal arguments (f-strings, expressions); dunder traversal (__builtins__, __globals__, __subclasses__, __mro__, __class__); globals()[ / vars()[ ; code.InteractiveConsole.
- **Why:** Computed code and sandbox-escape gadgets are attack-only in model repos: the same Jinja dunder chains GGUF-007 catches in templates, here at Python token level. HIGH.
- **Limits:** Literal __import__('os') is EXEMPT (static lazy import, seen in legitimate code); literal exec/eval lands in PY-007 instead. __class__ is flagged (rare in model code); general directories may contain legitimate introspection.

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