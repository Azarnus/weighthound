# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/); this
project adheres to [Semantic Versioning](https://semver.org/).

## [0.3.0] — 2026-12-30

### Added

- **Tier 2: Python + template/prompt audits** (mission 14) — closes
  the `trust_remote_code` and prompt-injection surfaces:
  - **Python `.py` lexical audit** (`PY-001`..`PY-008`, module
    `py_audit.py`): token-level analysis via stdlib `tokenize` (a parser,
    never an executor). Shell/exec primitives (CRITICAL),
    download-and-execute combos (CRITICAL), exec of decoded bytes
    (CRITICAL), subprocess (HIGH), dynamic code / sandbox-escape
    idioms (HIGH), persistence-path writes (HIGH), bare literal
    eval/exec (MEDIUM), unparseable source (MEDIUM). Strings and
    comments never fire; benign torch-style modeling code, plain
    imports, and literal `__import__("os")` stay clean. `.py` files
    join directory scans and `scan-repo` audits.
  - **Template/prompt-file audit** (`TPL-001`..`TPL-004`, modules
    `template_audit.py` + `prompt_audit.py`): Modelfile / `.template`
    / `.system` files — prompt-injection idioms ("ignore previous
    instructions", concealment, exfiltration — HIGH), curl/wget/pipe-to-
    sh strings (HIGH), URL/base64 lures (MEDIUM), invisible-Unicode
    stego over the whole file (HIGH). TPL-001 also fires on GGUF
    template-family metadata keys (chat templates are instructions to
    the model). Templates are never rendered.
  - Registry now 54 checks; 36 new tests. Fixtures: 8 `.py` + 3
    `.template` + 2 Modelfile + injection.gguf (created, never
    executed). Examples gained `injection`, `py_dropper`,
    `Modelfile_evil` report pairs.
- **Range-lite scan-repo** (`REPO-005`, module `range_scan.py`) —
  over-cap GGUF/safetensors files are no longer a blind spot: their
  first and last 4 MiB are fetched via HTTP Range requests and
  assembled into a **sparse declared-size proxy** (the zero-filled
  middle is a file hole — ~8 MiB of bandwidth and disk for a file of
  any declared size) that goes through the same audits unchanged.
  Proxied files are never hash-verified (impossible from partial
  bytes) — every one is annotated with an INFO finding and a
  `range_scan` identity meta block, counted separately
  (`files_range_proxied`), and listed in the report limits. If the
  server ignores Range requests the proxy is head-only (tail carving
  skipped, meta says so); window-fetch failures degrade to the plain
  skip. Pickle/PyTorch (stream formats) and ONNX/HDF5 (whole-structure
  audits) are not range-applicable and keep the skip, with the reason
  reported. `--no-range-scan` restores the old behavior. Live-verified
  against `microsoft/Phi-3-mini-4k-instruct-gguf` (2.2 GiB GGUF, real
  HTTP 206s, 8 MiB fetched, CLEAN, leftover probe = 0 B). Registry now
  42 checks; 16 new tests.
- **Leftover-bytes carving + entropy** (GGUF-010 / ST-007, shared
  module `carving.py`) — inspects the bytes *no parser claims*: the
  complement of declared tensor ranges within the data region (tail
  after the last tensor + inter-tensor gaps). Finds verified
  executable magic (PE with a validated `e_lfanew → PE\0\0` chain, ELF,
  Mach-O — HIGH), archive magic (ZIP, 7z — MEDIUM), script shebangs at
  leftover starts (LOW), and ≥1 KiB of high-entropy (≥7.0 bits/byte)
  filler (MEDIUM). Entropy is measured ONLY on leftovers — real weight
  data is high-entropy everywhere, so measuring declared data would
  flag every legitimate model. Verified-magic (not 2-byte guesses),
  32 MiB magic-scan cap + 8 MiB entropy window (reported in evidence),
  unknown-quantization files skip entropy (under-declared spans).
  Chunked streaming with per-span carry reset (no fake matches over
  span gaps). Real-file validation: 3 real GGUF shards (0.7–1.7 GiB)
  + 1 Ollama blob (931 MiB, 334 tensors) — all fully clean,
  leftover = 0 B (well-formed files have no hiding place). Registry
  now 41 checks; 11 new tests.
- `examples/` — committed, physically generated reports: a real tiny HF
  repo (`sshleifer/tiny-distilbert-base-cased-distilled-squad`, pinned
  commit sha, per-file LFS sha256s in `MANIFEST.json`) scanned CLEAN
  with `scan-repo`, plus one report pair per detection class from the
  synthetic fixtures (pickle RCE, nested pickle, SSTI template, URL
  lures, invisible-Unicode stego ×2, bad offsets, ONNX/HDF5 lures).
  `tests/test_examples.py` regenerates the detection reports and diffs
  them byte-for-byte (dates/temp paths normalized) — the determinism
  guarantee is enforced on every run; MANIFEST ↔ report consistency is
  checked offline. Generator: `scripts/make_examples.py`
  (`--skip-benign` = offline). Non-clean repos are never committed —
  the script refuses.
- **Invisible-Unicode steganography detection** (GGUF-009 / ST-006 /
  ONNX-006, shared module `unicode_stego.py`) — catches text that is
  invisible to a human reviewer but fully visible to the AI consuming
  the file: directional overrides (LRE/RLE/LRO/RLO — the BiDi
  "Trojan-Source" prompt-injection class), tag characters U+E0000..
  E007F (which can spell arbitrary sentences — decoded into the
  evidence when they map to ASCII), and bidi isolates/marks. Reports
  escape each flagged character as ‹U+XXXX› so the hidden text becomes
  visible. Severity: HIGH overrides/tags, MEDIUM isolates (possible
  legitimate RTL — review, not proof), LOW lone pop-directional.
  False-positive discipline: ZWJ/ZWSP/ZWNJ (emoji, Persian half-space),
  BOM, variation selectors deliberately NOT flagged; division-flag
  emoji (🏴 + tags) exempt; tokenizer data tables excluded (same rule
  as GGUF-008). Registry now 39 checks; 8 new tests incl. a
  double-sweep regression.
- `weighthound demo` — the 60-second self-demo: generates the full
  synthetic fixture set (inert bytes, never executed) in a temp dir,
  scans a representative subset, prints per-file verdicts spanning
  clean → CRITICAL across every format family. Exits 0 whenever the
  demo ran — the detections ARE the demonstration. The fixture builders
  moved into the package (`weighthound.demo`): one source of truth
  shared by the demo subcommand, `scripts/make_fixtures.py`, and the
  test suite; every fixture byte-identical to the pre-refactor script
  (verified: `diff -r` → 0 differing files).

### Fixed

- Pickle audit: Windows `nt.*` execution aliases (`nt.system`,
  `nt.spawnl`, …) now score **CRITICAL** — previously only the `os`/
  `posix` aliases were covered by the curated table and the exec-prefix
  rule, so a payload using the Windows alias scored LOW "unusual global
  reference" **on any host** (defect C3, found by the first
  cross-platform CI run, 2026-12-29). New host-independent regression
  test pins every alias (`os`/`posix`/`nt` `.system`, `nt.spawnl`);
  `nt.stat` & friends stay INFO — no false-positive creep.

### Changed

- CI: the macOS legs moved to their own job serialized with
  `max-parallel: 1` — a workaround for GitHub's macOS-arm64 runner
  capacity crunch (the platform auto-cancels queued hosted jobs after
  ~15 min without a runner; community #212075/#214411). Coverage
  unchanged (3 OSes × py3.11–3.14).
- `scripts/ci_annotate.py` (dev tooling): publishes failed-test
  details as check-run annotations — anonymously readable, unlike job
  logs on a public repo.
- README: new "Testing & CI" section with the honest per-platform
  verified status; the macOS CI limitation is now documented for users
  (owner transparency request, 2026-12-29).

## [0.2.0] — 2026-12-28

### Added

- `weighthound explain [CHECK-ID...]` — the full rationale of any check:
  what it detects, why it matters, why that severity, and its known
  limits. No arguments prints the catalog of all 36 checks (M09).
- Reports now explain themselves (M09): a severity legend separating
  **dangerous facts** (CRITICAL/HIGH/MEDIUM, fail the scan) from
  **advisories** (LOW/INFO, verify provenance); a "Checks that fired"
  glossary linked from every finding; and a "Limits of this scan"
  grey-zone block — a CLEAN verdict is never presented as a certification
  of safety.
- HTML report rework (M09): collapsible per-file sections (pure
  `<details>` — findings open, clean closed), auto dark mode via CSS
  media query — still zero JavaScript, zero external references, fully
  escaped. `scan-repo` Context now includes the unverifiable-file count.
- `scripts/fuzz_bounty.py` — deterministic pre-release bounty harness
  (dev tool, stdlib only): mutation fuzz over every fixture format,
  targeted hostile structures (zip bombs, impossible headers, deep
  nesting), XSS report verification, FIFO and path-safety probes. A
  hang is never a pass (hard subprocess timeouts).

### Changed

- Check rationales live in a single registry (`checks_meta.py`); a
  consistency test fails the suite when a check without rationale is
  added, so reports can never silently lack an answer.

### Fixed

- Directory scans no longer hang on a planted FIFO named like a model
  (bounty B1): `collect_targets` only accepts regular files (and
  symlinks to them).
- Hitting the pickle nesting depth cap is now reported — an INFO
  finding "nested pickle at depth cap — not inspected further" — instead
  of silently stopping (bounty B2); pickles nested deeper than the cap
  are explicitly marked as not scanned.
- A zip with an unknown extract version no longer aborts the whole scan
  (bounty B3): Python's zipfile raises `NotImplementedError` there —
  neither `BadZipFile` nor `OSError` — which escaped the old guards, so
  one corrupted byte in one file's version field skipped the audit of
  every other file. `identify` now labels such files unreadable, the
  pickle audit reports them (PICKLE-004), and every command covers all
  files before exiting.
- `identify`: plain zip containers (no pickle entries) were mislabelled
  `pytorch-zip` — the substring test `"pickle" in detail` matched the
  phrase "no pickle", making the plain-`zip` branch dead code (defect D1,
  found by the MLX `.npz` probe). Fixed with a structural `has_pickle`
  flag. Also: `.npz`/`.npy` joined the directory-scan extension set and
  bare `.npy` files get magic-based identification — MLX weight
  containers are now honestly labelled (identification only; no deep
  zip/npy audit until the fast-follow lands).

## [0.1.0] — 2026-12-27

First release. Static security auditing for open-weight model files —
**weighthound never loads, unpickles, or executes a model**; all
inspection is read-only byte-level parsing. Pure Python stdlib at
runtime (zero dependencies).

### Added

- `weighthound identify` — magic-byte format detection (GGUF,
  PyTorch-zip, pickle, safetensors, HDF5, ONNX, zip), size, SHA-256.
- `weighthound scan` — full static audit of files or directories, with
  JSON (`--out`) and Markdown (`--md`) reports. Exit codes: 0 clean,
  1 findings ≥ MEDIUM, 2 scan error.
- **GGUF audit** (GGUF-001..008): parser-exploit anomalies (offsets and
  sizes beyond the file, exact per-ggml-type sizes pinned to the
  llama.cpp source), hostile Jinja2 chat templates (SSTI surface),
  metadata URL / `curl|sh` strings, split-shard awareness.
- **Pickle audit** (PICKLE-001..004): opcode-level walk via
  `pickletools` (never an executor); dangerous-global detection
  (`os.system`/`posix.system`, `subprocess`, `builtins.eval/exec`,
  sockets, ctypes…); nested-pickle and concatenated-stream handling;
  zip-bomb size caps; string sweeps.
- **safetensors audit** (ST-001..005): header validity, data-offset
  sanity (beyond EOF, overlaps), dtype/shape sanity, metadata sweeps.
- **ONNX audit** (ONNX-001..005): stdlib protobuf wire-format walk of
  the ModelProto (field numbers pinned to onnx.proto); truncation,
  ir_version/opset sanity, string-field sweeps, unusual domains.
- **HDF5 audit** (HDF5-001..006): superblock structure per the HDF5
  File Format Specification (v0/v2/v3, empirically anchored; v1
  limited by design); end-of-file and root-header address sanity;
  printable-run-guarded string sweep.
- `weighthound ollama-verify` — re-hash Ollama store blobs and compare
  against manifest digests (OV-001..004): tamper/corruption detection
  for installed models. Read-only, orphan-blob accounting.
- `weighthound scan-repo` — the "scan before you trust" workflow: fetch a
  Hugging Face **model** repo's file list, download files up to a size cap
  into a throwaway temp dir, **verify every download against HF's declared
  LFS sha256** (REPO-001..004), then run the full audit pipeline on them.
  `--list` prints the inventory without downloading; path-traversal-safe;
  models only in v1 (datasets are a fast-follow).
- `--html` report on `scan`, `scan-repo`, and `ollama-verify`: a single
  **self-contained** HTML file (inline CSS, no JavaScript, no external
  resources — opens offline) with a color-coded verdict, severity counts,
  and per-file findings. Every untrusted string from a scanned file is
  HTML-escaped, so a malicious model cannot inject markup/JS into its own
  report.
- Synthetic test fixtures (31 model-like files, **never executed**) and
  a 100+ test pytest suite; real-file validation against production
  models, a live Ollama store, and a live Hugging Face repo.
- CI matrix (Ubuntu/macOS/Windows × Python 3.11–3.14) and tag-triggered
  PyPI publishing via trusted publishing.

### Known limits (by design, see README)

- Behavioral backdoors (sleeper agents) are out of scope: file-level
  threats only.
- The dangerous-globals table is curated, not exhaustive.
- ONNX audit does not descend into nodes/initializers; HDF5 v1
  superblocks get limited checks.
