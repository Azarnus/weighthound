# Mission 09 — check rationale + self-explaining reports

**Date:** 2026-12-28 · **Status:** DONE · **Tests:** 130 passed (114 → 130, 16 new)

## Trigger (owner feedback on the M08 demo reports)

1. "Are the findings & severity ABSOLUTE TRUTH or PROBABILITIES?" → the
   reports must state the honesty contract explicitly: findings are
   deterministic byte-level **facts**; severities are documented expert
   **judgments** about exploitability; CLEAN is **not** a certification of
   safety (the grey zone).
2. "Add explanation on the finding and why it is flagged (high/critical…)" →
   per-check rationale (what / why / why-that-severity / limits), surfaced
   in reports AND on demand via a new `weighthound explain` subcommand.
3. "Rework how the report looks — easier to read for humans." → collapsible
   per-file sections, severity legend, glossary with anchors, limits block,
   auto dark mode.

Owner decisions (question tool, 2026-12-27): "Reports + explain subcommand",
"Clean + auto dark mode", "Legend + limits block" — all three recommended
options approved.

## What shipped

- **`src/weighthound/checks_meta.py`** (new): registry of all **36 checks**
  (GGUF-001..008, PICKLE-001..004, ST-001..005, ONNX-001..005,
  HDF5-001..006, OV-001..004, REPO-001..004) with `what` / `why` /
  `limits`, plus `SEVERITY_LEGEND` and `REPORT_LIMITS` (the global grey-zone
  bullets). Every entry grounded in the emitting audit module — not memory.
- **`weighthound explain [CHECK-ID...]`** (new subcommand): no args =
  catalog grouped by family; ids = full What/Why/Limits blocks (case
  insensitive); unknown ids → stderr + exit 2.
- **Reports** (`report.py`): severity legend ("dangerous facts" vs
  "advisories", fail-threshold column), "Checks that fired" glossary with
  `#check-<ID>` anchors linked from every finding (registry ids only — a
  hostile check id can never reach an href), "Limits of this scan" block,
  collapsible `<details>` per file (findings/errors open, clean closed),
  auto dark mode via `prefers-color-scheme` (CSS only — still **zero
  JavaScript, zero external refs**, everything escaped). Markdown report
  gained the same legend/glossary/limits sections. Console gains a
  "why flagged? weighthound explain" hint when findings exist.
- **`scan-repo` Context** now includes the unverifiable-file count (was
  console-only — the report must never understate coverage gaps).
- **Drift guard** (`tests/test_checks_meta.py`): scans `src/weighthound/*.py`
  for `check_id="XX-NNN"` literals; any check without a registry entry fails
  the suite. Plus meta-completeness, family-coverage, and legend-order tests.

## Verification (actual output, 2026-12-28)

Suite (twice — before and after the scan-repo Context fix):

```
$ .venv/bin/python -m pytest tests/ -q
130 passed in 0.45s
$ .venv/bin/python -m pytest tests/ -q
130 passed in 0.34s
```

Live `explain`:

```
$ .venv/bin/python -m weighthound explain GGUF-008 PICKLE-001
GGUF-008 — Metadata URL / download-and-execute  [GGUF]
  What:  URLs or download-and-execute strings (curl/wget … | sh) inside GGUF key-value metadata.
  Why:   Metadata is displayed in model cards and pasted into terminals by users and agents; a 'download and run'
         lure is an execution vector. HIGH for download-and-execute strings; LOW for a plain URL (model cards
         legitimately link to documentation — not malicious by itself).

PICKLE-001 — Dangerous global reference  [pickle]
  What:  A GLOBAL/STACK_GLOBAL opcode references a module.function on the curated dangerous table (os.system,
         posix.system, subprocess.Popen, builtins.eval/exec, sockets, ctypes, …) or an execution-shaped os/posix
         name (exec*/spawn*/fork*/system/popen*).
  Why:   PyTorch .bin files are pickle streams: on load, Python calls whatever globals the stream names — arbitrary
         code execution, the single most common model-file threat. Severity follows the curated table: CRITICAL for
         direct execution primitives, HIGH for fork, MEDIUM for kill/remove-style side effects. Globals expected in
         legitimate torch/numpy artifacts are allowlisted (no finding); anything else unusual is reported as INFO.
  Limits: The table is curated, not exhaustive; obfuscated payloads (getattr chains through allowlisted modules)
          can slip through — the INFO 'unusual global' finding is the safety net, not a guarantee.
```

Demo reports regenerated with the new renderer (both opened in the owner's
browser), structure verified programmatically:

```
samples/demo/fixtures-findings.html: parse OK | 40 KB | glossary anchors: 18 | dangling: none | sections+darkmode OK | 0 external refs
samples/demo/scan-repo-hf-report.html: parse OK | 11 KB | glossary anchors: 0 | dangling: none | sections+darkmode OK | 0 external refs
```

(0 anchors in the scan-repo report is correct: CLEAN, no check fired. The
verification asserts `href`/`src` never point at `http(s):` — URLs from
fixture evidence appear only as escaped text.)

Scan verdicts unchanged (no audit logic touched):

```
fixtures scan:  summary: INFO=3  LOW=8  MEDIUM=3  HIGH=12  CRITICAL=6  →  FINDINGS   (exit 1)
scan-repo:      summary: nothing  →  CLEAN                                       (exit 0)
```

## Design notes

- Rationale is **static per check** (same text wherever the check fires),
  not dynamic per instance — instance specifics already live in each
  finding's `detail` (offsets, matched strings). This keeps the registry
  honest and testable; per-check `limits` fields carry the grey-zone notes
  (curated tables, ONNX walker depth, HDF5 v1, sweep caps).
- `Finding` dataclass unchanged — rationale is looked up by `check_id` at
  render time (single source of truth, no duplication, no migration).
- Unknown check ids (e.g. audit-crash markers) render as plain text, never
  as anchors; the glossary notes when only unregistered ids fired.

## Limits / follow-ups

- None blocking. M09 is unreleased: next tag **v0.2.0** when the owner says
  go (PyPI publication on hold by owner — see STATE.md → Next).