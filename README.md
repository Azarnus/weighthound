# weighthound

[![PyPI](https://img.shields.io/pypi/v/weighthound)](https://pypi.org/project/weighthound/)
[![Python](https://img.shields.io/pypi/pyversions/weighthound)](https://pypi.org/project/weighthound/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Zero deps](https://img.shields.io/badge/deps-0-success)](#)

**Static security auditor for open-weight model files.** It reads bytes —
never loads, unpickles, or executes anything. No model ever runs on your
machine because of weighthound.

Model downloads are a supply-chain risk: PyTorch `.bin` files are pickle
streams (arbitrary code execution on load), GGUF files have a history of
parser-exploit CVEs, and chat templates are Jinja2 (server-side template
injection surface). weighthound inspects all of this statically and tells
you what is in the file before anything ever loads it.

- **Zero dependencies** — pure Python stdlib at runtime (a feature, not an
  oversight: an auditor that needs a fat dependency tree is a bad joke).
- **Local-first** — runs entirely on your machine; nothing is uploaded.
- **Read-only** — never writes to, moves, or modifies scanned files.

## What it checks

| Format | Checks |
|---|---|
| **GGUF** | `GGUF-001` header parse failure · `GGUF-002` empty/absurd tensor counts · `GGUF-003` tensor offset beyond data section · `GGUF-004` declared size/dims beyond file (CWE-190 class, exact per-ggml-type sizes pinned to the llama.cpp source) · `GGUF-005` header layout oddity · `GGUF-006` provenance notes (incl. split-shard awareness) · `GGUF-007` Jinja2 SSTI in `chat_template` (`__globals__`, `|attr`, shell-exec references, base64 blobs) · `GGUF-008` metadata URLs and `curl\|sh` strings · `GGUF-009` invisible-Unicode steganography (BiDi overrides, tag characters, isolates) · `GGUF-010` carved structure in undeclared bytes (tail/gaps: verified PE/ELF/Mach-O/ZIP/7z magic, shebangs, high-entropy filler) |
| **Pickle / PyTorch `.bin`** | Opcode-level walk via `pickletools` (a parser, never an executor): `PICKLE-001` dangerous global references (`os.system`/`posix.system`, `subprocess`, `builtins.eval`/`exec`, `socket`, `ctypes`, …) with a curated allowlist for known torch/numpy globals · `PICKLE-002` nested pickle streams hidden in bytes operands · `PICKLE-003` URL / download-and-execute / long-base64 strings · `PICKLE-004` truncated, oversized, or unreadable streams. Handles legacy concatenated-stream files and zip containers, with zip-bomb size caps. |
| **safetensors** | `ST-001` impossible/invalid JSON header · `ST-002` malformed entries, offsets beyond EOF, overlapping data regions · `ST-003` unknown dtype · `ST-004` absurd shapes, negative dims, metadata URL/command strings · `ST-005` bloated `__metadata__` · `ST-006` invisible-Unicode steganography · `ST-007` carved structure in undeclared bytes (tail/gaps) |
| **Ollama store** | `ollama-verify` re-hashes every blob and compares against manifest digests: `OV-001` missing blob · `OV-002` size mismatch · `OV-003` hash mismatch (possible tampering, CRITICAL) · `OV-004` broken manifest. Orphan blobs are counted, not accused. |
| **HF repo (`scan-repo`)** | Fetches a Hugging Face **model** repo, downloads files up to a size cap, and verifies each download against HF's declared LFS sha256 before auditing it: `REPO-001` downloaded hash ≠ declared LFS hash (possible tampering, CRITICAL) · `REPO-002` size mismatch (HIGH) · `REPO-003` download failed / hostile path (MEDIUM) · `REPO-004` file skipped, over the cap (INFO) · `REPO-005` range-proxied inspection (INFO). **Range-lite (default on):** over-cap GGUF/safetensors files are no longer a blind spot — their first and last 4 MiB are fetched via HTTP Range and assembled into a sparse declared-size proxy that goes through the same audits (~8 MiB of bandwidth for a file of any size); proxied files are never hash-verified (impossible from partial bytes) and the report says so. `--no-range-scan` restores the old skip-everything behavior. Files are then run through every format audit above. Path-traversal-safe; downloads go to a throwaway temp dir. |
| **ONNX** | Protobuf wire-format walk of the ModelProto (stdlib parser, never executed): `ONNX-001` not a parseable protobuf / invalid UTF-8 strings · `ONNX-002` ir_version & opset-version sanity (pinned to onnx.proto) · `ONNX-003` truncated or over-long fields · `ONNX-004` string-field sweep (URL LOW / download-and-execute HIGH / base64 INFO) · `ONNX-005` unusual opset domains (INFO) · `ONNX-006` invisible-Unicode steganography |
| **HDF5** | `HDF5-001` missing/truncated superblock · `HDF5-002` unknown superblock version · `HDF5-003` implausible offset/length sizes · `HDF5-004` end-of-file address sanity · `HDF5-005` root object header address sanity · `HDF5-006` printable-text sweep (URL LOW / download-and-execute HIGH / base64 INFO). Superblock layouts pinned to the HDF5 File Format Specification and cross-checked against real files. |
| **zip / npy (MLX)** | Format detection and identification only — no audit module yet. MLX (Apple Silicon) weights ship as safetensors (deep-audited above) or `.npz`/`.npy` (identified only, until the npz-audit fast-follow lands). |
| **Python `.py`** (trust_remote_code surface) | Token-level lexical audit via stdlib `tokenize` (a parser, never an executor): `PY-001` shell/exec primitives (`os.system`, `os.execv*`, `pty.spawn` — CRITICAL) · `PY-002` download-and-execute (network + exec sink — CRITICAL) · `PY-003` exec of decoded bytes (CRITICAL) · `PY-004` subprocess (HIGH) · `PY-005` dynamic code / sandbox-escape idioms (HIGH) · `PY-006` persistence-path writes (HIGH) · `PY-007` bare literal eval/exec (MEDIUM) · `PY-008` unparseable source (MEDIUM). Strings and comments never fire; benign torch-style modeling code stays clean. |
| **Modelfile / `.template` / `.system`** | Prompt-instruction files: `TPL-001` prompt-injection idioms in template text ("ignore previous instructions", concealment, exfiltration — HIGH; also fires on GGUF chat templates) · `TPL-002` curl/wget/pipe-to-sh strings (HIGH) · `TPL-003` URL / base64 lures (MEDIUM) · `TPL-004` invisible-Unicode steganography (HIGH). Templates are never rendered — lexical sweeps only. |

Exit codes (ClamAV-style): **0** clean · **1** findings at or above the
fail threshold (MEDIUM) · **2** scan error.

## Install

Requires Python ≥ 3.11. No runtime dependencies — ever.

**From PyPI** (recommended — isolated environment, `weighthound` on your
PATH; works on Linux, macOS, and Windows):

```sh
pipx install weighthound
```

Or, if you have [uv](https://docs.astral.sh/uv/) (same isolation, much
faster):

```sh
uv tool install weighthound
```

Only plain `pip`, no pipx/uv? Any virtualenv works — needs nothing but
Python, no sudo:

```sh
python3 -m venv ~/wh-env                                    # Windows: py -m venv wh-env
~/wh-env/bin/pip install weighthound                        # Windows: wh-env\Scripts\pip install weighthound
~/wh-env/bin/weighthound --version                          # Windows: wh-env\Scripts\weighthound.exe --version
```

If `weighthound` ever lands "command not found" after installing (Windows
pip often puts executables in a directory that isn't on your PATH), the
module form works identically from anywhere: `python3 -m weighthound`.

**From source:**

```sh
git clone https://github.com/Azarnus/weighthound && cd weighthound
python3 -m venv .venv            # Windows: py -m venv .venv
.venv/bin/pip install .          # Windows: .venv\Scripts\pip install .
.venv/bin/weighthound --version  # Windows: .venv\Scripts\weighthound --version
```

## Try it in 60 seconds

Not sure what you're getting? Run the self-demo:

```sh
weighthound demo
```

It generates the full set of **synthetic** fixtures — inert bytes that are
*created, never executed* (the core law applies to the demo too) — scans a
representative subset, and prints what it catches:

```
weighthound demo — synthetic fixtures: created, NEVER executed.
generated 56 inert fixtures in a temp dir; scanning 21 representative ones:

  benign.gguf                gguf          clean
  hostile_template.gguf      gguf          HIGH×2
  url_metadata.gguf          gguf          LOW×1
  stego_bidi.gguf            gguf          HIGH×2 LOW×1
  stego_tags.gguf            gguf          HIGH×1
  tail_pe.gguf               gguf          HIGH×1
  tail_entropy.gguf          gguf          MEDIUM×1
  benign_modeling.py         python        clean
  py_dropper.py              python        CRITICAL×2 HIGH×1
  py_persistence.py          python        HIGH×1
  injection.gguf             gguf          HIGH×1
  Modelfile_evil             template      HIGH×4 MEDIUM×1
  rce.pkl                    pickle        CRITICAL×1
  nested_pickle.bin          pytorch-zip   CRITICAL×1 LOW×1
  multi_stream.pkl           pickle        CRITICAL×1
  evil_meta.safetensors      safetensors   LOW×1
  bad_offsets.safetensors    safetensors   HIGH×1
  stego_meta.safetensors     safetensors   MEDIUM×1
  onnx_evil_meta.onnx        onnx          HIGH×1 LOW×2
  stego_doc.onnx             onnx          HIGH×1 LOW×1
  evil_url.h5                hdf5          HIGH×1 LOW×2

nothing was loaded or executed — the payloads above are inert bytes.
every check explained: weighthound explain   |   full audit: weighthound scan <file>
```

(Actual output, 2026-12-30. The demo always exits 0 — the detections are
the demonstration. Fixtures rebuild byte-identically on every run.)

## Real reports

Want to see what a report actually looks like? [`examples/`](examples/)
contains committed reports, physically generated by weighthound itself:

- **benign/** — a real Hugging Face repo
  (`sshleifer/tiny-distilbert-base-cased-distilled-squad`, pinned commit
  `33a976c7ab7d…`) scanned with `scan-repo` — verdict **CLEAN**.
- **detections/** — one report per detection class (pickle RCE, hostile
  chat templates, invisible-Unicode steganography, bad offsets, URL
  lures…), from synthetic fixtures that are created, never executed.

[`examples/MANIFEST.json`](examples/MANIFEST.json) pins provenance: repo,
full commit sha, per-file LFS sha256, tool version. A test regenerates
the detection reports and diffs them **byte-for-byte** — the determinism
guarantee is checked on every run, not claimed. See
[`examples/README.md`](examples/README.md).

## Usage

```sh
# what is this file? (magic bytes, size, SHA-256)
weighthound identify model.gguf

# full static audit of files or directories — JSON, Markdown, or a
# self-contained HTML report (opens in any browser, no dependencies)
weighthound scan ~/Downloads/models/ --out report.json --md report.md --html report.html

# verify an Ollama store: re-hash blobs, compare against manifests
weighthound ollama-verify --store /mnt/storage/Ollama
weighthound ollama-verify --model qwen3-vl:8b   # just one model

# scan a Hugging Face repo BEFORE you trust it: list, then download +
# verify declared LFS hashes + audit (downloads to a temp dir, never executed)
weighthound scan-repo sshleifer/tiny-distilbert-base-cased-distilled-squad --list
weighthound scan-repo some-model --max-download-mb 500 --md report.md

# why is a check flagged, and why that severity?
weighthound explain                # catalog of all 54 checks
weighthound explain GGUF-008       # full rationale for one check
```

`scan` accepts multiple paths; directories are filtered to known model
extensions, explicit file paths are always scanned. `--hash` adds SHA-256
of every file (slow on big files). Reports go to `--out` (JSON), `--md`
(Markdown), and `--html` (self-contained browser report).

### Reading the results

Reports explain themselves. A severity legend separates **dangerous facts**
(CRITICAL/HIGH/MEDIUM — they fail the scan, exit 1) from **advisories**
(LOW/INFO — verify provenance, never fail it). Every finding links to a
glossary entry saying *what* the check detected, *why* it matters, *why
that severity*, and its known *limits* — and a "Limits of this scan"
section states what a CLEAN verdict does **not** mean.

Findings are deterministic byte-level facts (same file → same findings,
every run — no machine learning, no randomness). Severities are documented
expert judgments about exploitability, not probabilities. For the full
rationale of any check: `weighthound explain <CHECK-ID>`.

## What weighthound cannot do

Honest limits, stated up front:

- **Behavioral backdoors are out of scope.** A sleeper agent that behaves
  only on specific inputs is invisible to any static file audit. weighthound
  detects *file-level* threats only.
- **The dangerous-globals table is curated, not exhaustive.** Obfuscated
  payloads (e.g. `getattr` chains through allowlisted modules) can slip
  through; the INFO-level "unusual global" finding is a safety net, not a
  guarantee.
- **It complements, not replaces, dedicated tooling** like `protectai/pickle-scanner`
  or HF's safetensors audit — it is a fast local first pass with no
  dependencies.

## Testing & CI

The test suite (222 tests against synthetic fixtures — never executed)
runs on GitHub Actions on every push: **Ubuntu, Windows, and macOS ×
Python 3.11–3.14**. Platform-specific behavior (Windows console
encoding guards, pickle `GLOBAL` platform aliases like `posix.system`
vs `nt.system`) is exercised on real runners, not just simulated —
and since v0.3.0 the malicious-pickle fixtures themselves are
canonicalized to byte-identical output on every platform
(defect W1), so even the committed example reports are cross-platform.

Verified status (latest run, 2026-12-31 — the post-release docs commit):

| Platform | py3.11 | py3.12 | py3.13 | py3.14 |
|---|---|---|---|---|
| Ubuntu | ✅ | ✅ | ✅ | ✅ |
| Windows | ✅ | ✅ | ✅ | ✅ |
| macOS | ⚠️¹ | ✅ | ✅ | ✅ |

¹ **A queued macOS leg is an infrastructure limitation, not a code
problem — and which Python version it hits varies run to run**: the
v0.3.0 gate run had py3.14 cancelled (3.11–3.13 green); the very next
run (this one) had py3.11 cancelled (3.12–3.14 green). GitHub
auto-cancels queued macOS jobs after ~15 minutes when no runner can
be acquired (an ongoing macOS-arm64
capacity crunch, reported since at least Nov 2026 — community
discussions [#212075](https://github.com/orgs/community/discussions/212075)
and [#214411](https://github.com/orgs/community/discussions/214411)).
The CI serializes the macOS jobs (`max-parallel: 1`) so each Python
version gets its own queue window; the py3.11 leg finally completed
**green** on 2026-12-30 (run 52614307732), so the cells can pass —
what is scarce is runner availability, not code. The suite passes on
macOS across three Python versions in both recent runs, and weighthound
is pure-stdlib Python that runs anywhere Python ≥ 3.11 runs.

Note: runs on the [Actions page](https://github.com/Azarnus/weighthound/actions)
may show a red "failure" status purely from these queue cancellations —
that is not a test failure; the suite is green everywhere it can run
today. Full evidence and the closure rationale live in `STATE.md`
(Next, item 1(b)) and in the comments of `.github/workflows/ci.yml`.

## Development

```sh
.venv/bin/pip install -e ".[dev]"          # pytest
.venv/bin/python scripts/make_fixtures.py  # regenerate synthetic test fixtures
.venv/bin/python -m pytest tests/ -q
```

All fixtures are synthetic and are **never executed** — including in tests.
Malicious fixtures are built with the `__reduce__` tuple technique purely
so the scanner has something to detect. Design documents and per-mission
verification logs live in `docs/handoffs/`; `STATE.md` is the single source
of truth for project status.

## License

MIT
