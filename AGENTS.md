# AGENTS.md — weighthound

Instructions for AI agents working in this repository (auto-loaded by OpenCode
and other AGENTS.md-compatible tools on every request).

## What this project is

`weighthound` is a static security auditor for open-weight model files
(GGUF, safetensors, PyTorch pickle, H5, ONNX) and for Ollama model stores.
It detects malicious content — pickle RCE payloads, GGUF parser-exploit
anomalies, hostile Jinja2 chat templates, tampered blobs — **without ever
loading or executing a model**. Pure-Python stdlib at runtime (zero deps);
Python for tests. Local-first: everything runs on the owner's machine.

## Document map — who is the source of truth

| File | Role |
|---|---|
| `AGENTS.md` | This file — agent instructions. |
| `STATE.md` | **The single mutable source of truth.** Update per mission. **Never create parallel status files.** |
| `docs/handoffs/` | One mission file per mission; never rewrite a finished one. |

## Commands (verified 2026-12-26)

- `.venv/bin/python -m pytest tests/ -q` — test suite (N documented in STATE.md; re-read the count from output, never from memory)
- `.venv/bin/python scripts/make_fixtures.py` — regenerates `tests/fixtures/generated/` (safe: fixtures are created, never executed)
- `.venv/bin/python -m weighthound identify <file>` — format + size + SHA-256 of one file
- `.venv/bin/python -m weighthound scan <file-or-dir>... [--out R.json] [--md R.md] [--html R.html] [--hash] [-q]` — full static audit; exit 0 clean / 1 findings ≥ MEDIUM / 2 error. (`--html` = self-contained browser report; also on `scan-repo` / `ollama-verify`.)
- `.venv/bin/python -m weighthound ollama-verify --store DIR [--model NAME[:TAG]] [--out R.json] [--md R.md] [--html R.html]` — re-hash store blobs, compare against manifest digests; read-only. Defaults to `$OLLAMA_MODELS` or `~/.ollama/models`. Full-store run on the owner's store ≈ 52 s (~70 GiB hashed).
- `.venv/bin/python -m weighthound scan-repo <hf-repo-id> [--list] [--revision REF] [--max-download-mb N] [--include GLOB] [--exclude GLOB] [--no-range-scan] [--out R.json] [--md R.md] [--html R.html]` — fetch a Hugging Face **model** repo, verify each download against HF's declared LFS sha256, then run the static audits; downloads go to a throwaway temp dir (default cap 64 MB/file; `0` = no cap). Over-cap GGUF/safetensors files get **range-lite** inspection by default (head+tail 4 MiB windows → sparse declared-size proxy → same audits; `REPO-005` INFO annotation; `--no-range-scan` disables). Optional `HF_TOKEN` env for gated repos. Models only in v1 (datasets = fast-follow).
- `.venv/bin/python -m weighthound explain [CHECK-ID...]` — why a check exists and why its severity; no args = catalog of all 54 checks. Rationale registry: `src/weighthound/checks_meta.py` (single source of truth; a consistency test fails the suite when a `check_id` literal lacks an entry).
- `.venv/bin/python -m build && .venv/bin/python -m twine check --strict dist/*` — packaging verification (dev extras: build, twine). Release = push a `v*` tag → `.github/workflows/release.yml` publishes to PyPI via trusted publishing. CI matrix (3 OSes × py3.11–3.14) lives in `.github/workflows/ci.yml` — macOS is a separate job serialized with `max-parallel: 1`, a workaround for GitHub's macOS-arm64 runner crunch (queued jobs are auto-cancelled after ~15 min without a runner). Read the ci.yml comments before touching the topology.

## Hard rules (enforced by the owner, not by tooling)

1. **The Verification Mandate:** nothing is Done until its verification
   protocol was physically executed and the **actual output pasted** into
   `STATE.md`. "PASS" without output is not evidence.
2. **NEVER execute or load a model.** No `torch.load`, no `pickle.load`, no
   `ollama run`, no model inference — ever, on any file, for any reason.
   Static parsing only. This is the project's core law.
3. **Owner's models are read-only.** The Ollama store (`/mnt/storage/Ollama`)
   and `/mnt/storage/Qwen3.8-Flash-Next/**` belong to the owner and are in
   active use. Read bytes only; never write, move, chmod, or delete anything
   there. No `sudo`.
4. **Stop conditions:** if a mission's STOP CONDITION is met, halt and report
   in the state doc. Do not improvise around it.
5. **Fixtures are synthetic and never executed.** Malicious fixtures exist to
   be *scanned*, never *loaded* (see rule 2 — no exceptions, including tests).
6. **Git is the audit trail:** commit per mission/phase with a descriptive
   message. History preserves everything — including past mistakes.

## Current state (date-stamped 2026-12-28)

- M00–M10 complete (bootstrap, core, GGUF audit, pickle+safetensors,
  ollama-verify + Markdown reports, HDF5+ONNX audits, release readiness,
  HF `scan-repo`, HTML report, check-rationale registry + `explain` +
  self-explaining reports, pre-release bug bounty: 3 defects found +
  fixed — FIFO hang, silent depth-cap truncation, whole-scan abort on
  unknown zip versions — plus the deterministic `scripts/fuzz_bounty.py`
  harness). **Tests: 222 passed** (2026-12-31; mission 11: `weighthound
  demo` + invisible-Unicode stego check + `examples/` with a
  byte-for-byte regen-diff test; mission 12: leftover-bytes carving +
  entropy (GGUF-010/ST-007, real-file validated); mission 13: range-lite
  scan-repo (REPO-005, sparse head+tail proxy, live-verified against a
  real 2.2 GiB HF GGUF); mission 14: Tier 2 — Python lexical audit
  (PY-001..008, token-level via stdlib tokenize) + template/prompt-file
  audit (TPL-001..004, GGUF chat-template wiring included). Registry
  now 54 checks; defect W1 fixed en route (platform-canonical pickle
  fixtures — Windows CI red since mission 11, missed in those checks;
  lesson: CI gates assert CONCLUSIONS). **Tests: 222 passed**.)
  **RELEASED `v0.3.0` 2026-12-31** (tag `d8d81a9`; PyPI 0.3.0 live,
  trusted publishing first-try; owner tool upgraded). Earlier tagged
  `v0.2.0` (= M00–M10) on
  2026-12-28 and **published to PyPI 2026-12-29** (0.2.0 live; trusted
  publishing permanent — future releases = push a `v*` tag). Repo:
  github.com/Azarnus/weighthound (**public since 2026-12-29**, owner
  decision). Commit author name is "Azarnus" — history was
  rewritten 2026-12-27, so pre-rewrite SHAs in old notes are stale. See
  STATE.md — it is the single source of truth; do not claim capabilities
  that are not in the tree. Re-audit this section after any long pause. CI verified across 3 OSes at the v0.3.0 gate 2026-12-31: ubuntu 4/4 + windows 4/4 + macos py3.11/3.12/3.13 green; macOS py3.14 cancelled in queue (runner-capacity crunch — which version it hits varies run to run; never a code failure) — user-facing documentation: README "Testing & CI"; closure record: STATE.md Next 1(b) + mission-14 file.