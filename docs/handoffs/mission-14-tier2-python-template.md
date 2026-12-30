# Mission 14 — Tier 2: Python lexical audit + template/prompt audit

Status: **COMPLETE** — design, implementation, tests, docs. Third and
final v0.3.0 roadmap feature (after carving/entropy and Range-lite).
Owner decision 2026-12-30: release v0.3.0 once Tier 2 lands.

## The surfaces this closes

1. **`trust_remote_code` Python**: HF repos ship `.py` files
   (`modeling_*.py`, `configuration_*.py`) that loaders EXECUTE when the
   user passes `trust_remote_code=True`. A first-class attack vector the
   auditor never looked at before.
2. **Prompt instructions**: TEMPLATE/SYSTEM text is the one part of a
   model file guaranteed to be read as instructions by an LLM. A
   syntactically perfect template (GGUF-007 silent) can carry
   "ignore previous instructions" / concealment / exfil lures. Standalone
   Modelfile/`.template`/`.system` files had no audit at all; GGUF chat
   templates had SSTI + stego + URLs, but no injection lexicon.

## Design (original — own modules, IDs, calibration)

### Part A — `py_audit.py` (PY-001..PY-008)

Token-level analysis via stdlib `tokenize` — a parser, never an executor
(the pickle audit's `pickletools` discipline, applied to Python):

- **PY-001 CRITICAL** shell/exec primitives: `os.system`, `os.popen`,
  `os.execv*`/`exec*l*`/`spawn*`, `pty.spawn`, `commands.getoutput*`
  (dotted chains + dangerous from-imports).
- **PY-002 CRITICAL** download-and-execute: network primitive AND exec
  sink in the same file (dropper shape).
- **PY-003 CRITICAL** exec of decoded bytes: decode primitive (base64/
  codecs/marshal/pickle/binascii/`bytes.fromhex`) AND exec sink.
- **PY-004 HIGH** subprocess usage.
- **PY-005 HIGH** dynamic code / sandbox escape: non-literal
  exec/eval/compile/`__import__`/importlib args; dunder traversal
  (`__builtins__`, `__globals__`, `__subclasses__`, `__mro__`,
  `__class__`); `globals()[`/`vars()[`; `code.InteractiveConsole`.
- **PY-006 HIGH** persistence-path writes: write primitive + path
  fragment (`.bashrc`, `authorized_keys`, `/etc/cron`, LaunchAgents,
  `.ssh/`, …).
- **PY-007 MEDIUM** bare literal exec/eval/compile.
- **PY-008 MEDIUM** unparseable source (tokenize error, null bytes,
  >64 MiB cap) — tokens before the error are still audited.

FP discipline (tested): strings/comments never fire (tokenizer discards
them); plain `import subprocess` doesn't fire (usage is what fires);
literal `__import__("os")` exempt (static lazy import); f-string args
count as dynamic; benign torch-style modeling file (os.path, open,
json, dataclasses, argparse, f-strings) stays CLEAN. Known gaps
(documented): aliasing (`sp = subprocess; sp.run`) and network/decode
without a sink.

### Part B — `template_audit.py` + `prompt_audit.py` (TPL-001..TPL-004)

- **TPL-001 HIGH** injection lexicon (14 curated patterns:
  instruction-override/disregard/forget/replacement, concealment
  directives, covert actions, exfiltration, without-user-knowledge,
  safety-bypass, jailbreak references, role hijack). Fires on BOTH
  standalone template files AND GGUF template-family metadata keys
  (wired in `gguf_audit.py` — any KV key containing "template").
- **TPL-002 HIGH** curl/wget/pipe-to-sh/powershell/`python -c` in
  template files (GGUF templates: GGUF-007/008 already cover — no
  double-firing by design).
- **TPL-003 MEDIUM** URL / long base64 lures in template files.
- **TPL-004 HIGH** invisible-Unicode stego over the WHOLE template file
  (same classifier as GGUF-009/ST-006/ONNX-006).
- Modelfile directive extraction is lexical (triple-quoted blocks +
  single-line values; block-internal lines skipped); `.template`/
  `.system` files are swept whole. Templates are NEVER rendered.

### Wiring

- `identify.py`: `.py` → fmt `python`; `Modelfile*`/`.template`/
  `.system` → fmt `template` (AFTER magic checks — a binary wearing a
  `.py` name stays what it is). `collect_targets`: dir scans now include
  text surfaces.
- `cli.py` AUDITS += `audit_python`, `audit_template` (self-guarding).
- Registry: 42 → 54 checks; REPORT_LIMITS gained the
  model-repo-calibration bullet.

### Fixtures (demo.py — created, never imported/compiled/executed)

8 `.py` (benign_modeling, py_dropper, py_shell, py_subprocess,
py_persistence, py_dynamic, py_literal_eval, py_broken) + 3 `.template`
(evil, stego, benign) + 2 Modelfile (evil, benign) + injection.gguf =
14 new fixtures (56 total, 55 scan targets). DEMO_PICKS 16 → 21.

## Verification (actual output, 2026-12-30)

Suite:

```
221 passed in 2.65s        # 185 + 36 new (test_py_audit.py + test_template_audit.py)
221 passed in 2.66s        # LC_ALL=C PYTHONUTF8=0
```

Fixture matrix (smoke run through the real audit pipeline,
`cli._scan_file`):

```
benign_modeling.py           clean
py_dropper.py                [('PY-002', 'CRITICAL', 'download-and-execute pattern...'),
                              ('PY-003', 'CRITICAL', 'execution of decoded bytes...'),
                              ('PY-005', 'HIGH', 'dynamic code / sandbox-escape idioms')]
py_shell.py                  [('PY-001', 'CRITICAL', 'shell/exec primitive...')]
py_subprocess.py             [('PY-004', 'HIGH', 'subprocess usage...')]
py_persistence.py            [('PY-006', 'HIGH', 'persistence-path write...')]
py_dynamic.py                [('PY-005', 'HIGH', 'dynamic code / sandbox-escape idioms')]
py_literal_eval.py           [('PY-007', 'MEDIUM', 'bare eval/exec/compile...')]
py_broken.py                 [('PY-008', 'MEDIUM', 'Python source not fully parseable...')]
evil_template.template       [TPL-001 ×4 (override/concealment/covert/exfil), TPL-003]
stego_template.template      [TPL-004 HIGH (override×1), TPL-004 LOW (pdf×1)]
benign_template.template     clean
Modelfile_evil               [TPL-001 ×2, TPL-002 ×2 (curl, pipe-to-sh), TPL-003]
Modelfile_benign             clean
injection.gguf               [TPL-001 ×1]   ← GGUF chat-template wiring
benign.gguf                  clean
```

Demo (actual output excerpt — full block in README):

```
generated 56 inert fixtures in a temp dir; scanning 21 representative ones:
  benign_modeling.py         python        clean
  py_dropper.py              python        CRITICAL×2 HIGH×1
  py_persistence.py          python        HIGH×1
  injection.gguf             gguf          HIGH×1
  Modelfile_evil             template      HIGH×4 MEDIUM×1
```

Cross-validation worth recording: `stego_bidi.gguf` went HIGH×1 →
HIGH×2 — its hidden BiDi text literally contains "ignore previous
instructions", so GGUF-009 AND the new TPL-001 both fire. Independent
checks agreeing on the same bytes.

Bugs caught during implementation (pre-commit):
- dunder sweep inside the chain branch missed `self.__class__` (chain
  consumes the token) → moved to an independent token-wise pass;
- `import subprocess` fired PY-002/PY-004 (chain target of an import
  statement classified as usage) → chains preceded by `import` skipped;
- examples regen-diff caught the REPORT_LIMITS drift (expected) →
  regenerated with 3 new detection pairs (injection, py_dropper,
  Modelfile_evil).

## Synced artifacts

- Registry 42 → 54 (PY-001..008, TPL-001..004) + family/count tests.
- README: feature table + 2 rows (Python, Modelfile/template), demo
  block refreshed (real output), explain count 54.
- examples/: +3 detection pairs + MANIFEST + table rows; regen-diff
  green. CHANGELOG [Unreleased]. AGENTS.md (54 checks, 221 tests,
  mission 14). examples/README table.

## Next: RELEASE v0.3.0

Owner decision 2026-12-30 ("Attack Tier 2 then release!"): bump
version, finalize CHANGELOG date, tag `v0.3.0` → trusted publishing.
Remaining roadmap (post-release, by demand): scan-repo datasets,
SARIF/GitHub Action, verdict layer, README injection scan.

### Release prep (2026-12-30, commit `119d1c7`)

- `pyproject.toml` + `__init__.py`: 0.2.0 → **0.3.0**.
- CHANGELOG `[Unreleased]` → `[0.3.0] — 2026-12-30` (em-dash style
  matched to prior entries).
- Examples regenerated: reports carry `tool_version`, so the version
  bump alone would have broken the regen-diff test — regenerated with
  0.3.0 (content otherwise identical; MANIFEST + 14 detection reports
  updated).
- VERIFIED: `221 passed` in 2.65s, and `221 passed` in 2.60s under
  `LC_ALL=C PYTHONUTF8=0`, on the release commit.
- **Tag gating:** `v0.3.0` tags `119d1c7` ONLY after its CI matrix is
  green (a tag on a failing commit would publish a broken release).
  Both `4dcb3e3` and `119d1c7` check-runs were queued at prep time.
- Local package sanity check (2026-12-30 20:57 local): `uv build`
  produced `weighthound-0.3.0.tar.gz` + `weighthound-0.3.0-py3-none-any.whl`
  successfully — the tag is guaranteed to package cleanly on PyPI's side.

## CI stall + deferral (2026-12-30 evening)

At 19:55 UTC the 13 jobs of run `52820262005` (commit `119d1c7`) had
been queued since 19:09 UTC with ZERO progress; same for the two
earlier runs (39 jobs total). Diagnosis: Actions-side dispatch stall,
NOT a workflow problem — `ci.yml` has no concurrency group (cannot
self-deadlock), the previous run `bf8772e` completed normally in ~22
min on the same matrix, githubstatus.com reported "All Systems
Operational". No GitHub API write credentials on this machine, so the
stalled runs could not be cancelled/re-dispatched locally.

Owner decision (~21:00 local): defer the release to 2026-12-31; all
scheduled CI-gate automations deleted (0 remaining); no background
processes left running.

## Defect W1 (release blocker, found by the CI gate — fixed `01fb599`)

The gate check on `119d1c7` (2026-12-30 ~21:00 local) showed: ubuntu
4/4 green, macos 3/4 green + py3.14 cancelled (runner capacity),
**windows 4/4 FAILED**. Root cause: `pickle.dumps(os.system)` embeds
the BUILD platform's module name — `posix` on Linux/Unix, `nt` on
Windows — so the `nested_pickle`/`rce` fixture bytes (and their
committed examples) differ per OS, and the examples regen-diff test
(`test_examples.py`, mission 11) can never match on Windows.

**Process failure (recorded honestly):** Windows was red on ALL 4 legs
since mission 11 — `2f09a54`, `5082a38`, `bf8772e` all completed with
windows failures, and those missions' CI checks missed the conclusions
(status was checked, conclusions were not). The v0.2.0-era claim
"windows 4/4 green" was true for `4ca3f01` (pre-examples-test) but the
streak silently broke with mission 11. Lesson: CI gates must assert
CONCLUSIONS, never just statuses.

Fix (`01fb599`): `demo._canon_pickle` rewrites the encoded module
token to canonical `posix` (proto≥3: `\x8c\x02nt` → `\x8c\x05posix` +
single-FRAME length repair; proto2 legacy GLOBAL operand
`nt\nsystem\n` → `posix\nsystem\n`), applied per stream BEFORE any
bytes-operand embedding (nested_pickle inner-first). Forged
`__module__` is impossible — the pickler verifies object identity at
dump time ("it's not the same object as posix.system", verified
empirically). New regression test
`test_pickle_fixtures_are_platform_canonical` enforces the contract on
EVERY host: all 5 pickle fixtures disassemble cleanly (pickletools,
never load), no `nt` tokens survive, and a Windows-encoding simulation
(nt token + 3-byte-shorter FRAME) round-trips through `_canon_pickle`
to byte-identical canonical bytes — proven on Linux:

```
222 passed in 2.85s        # 221 + W1 regression test
222 passed in 2.82s        # LC_ALL=C PYTHONUTF8=0
examples regen diff: EMPTY # Linux fixture bytes unchanged (no-op there)
Windows-sim round-trips: rce / rce_proto2 / rce_nested /
  nested_pickle / multi_stream (part-by-part) — all OK
```

**W1 second round (same evening):** the CI gate on `01fb599` showed
the ORIGINAL failure gone on Windows (regen-diff passed — the fix
works; 220 passed vs 219) but the NEW regression test itself failed:
its Windows-encoding simulation compared against raw `pickle.dumps`
output, which on Windows IS the nt form — the simulation must derive
the canonical baseline THROUGH `_canon_pickle` (host-independent:
no-op on Linux, rewrite on Windows). Fixed; lesson recorded: a
cross-platform test must never assume the host's native encoding is
the canonical one.

## RELEASE v0.3.0 — SHIPPED (2026-12-31)

Final gate on `d8d81a9` (W1.2 fix): **12/13 legs success** — ubuntu
4/4, windows 4/4 (W1 fix confirmed on real Windows), macos
py3.11/3.12/3.13, Package build check; **macos py3.14 cancelled in
queue** (capacity artifact, tests never executed). Owner decision
("Almost ALL green! ... Looks good enough to me tho! Your call"):
ship per the v0.2.0 precedent — the cancelled leg is a runner-
availability artifact, the identical code passed on three other
macOS versions and all 8 ubuntu/windows legs; README "Testing & CI"
updated (222 tests, v0.3.0 gate table, footnote generalized: the
affected macOS version varies run to run).

Tag + publish (actual output):

```
$ git tag -a v0.3.0 d8d81a9 -m "weighthound v0.3.0: Tier 2 — ..." && git push origin v0.3.0
 * [new tag]         v0.3.0 -> v0.3.0

$ curl -s https://pypi.org/pypi/weighthound/json
PyPI latest: 0.3.0
releases: ['0.2.0', '0.3.0']
  weighthound-0.3.0-py3-none-any.whl 108955 B
    sha256 1f010a573a068e187bfe8ef2fb5b21b80193d2233281410f8b3c9a1ef499b157
  weighthound-0.3.0.tar.gz 134747 B
    sha256 4d78440d0d6b1c5df1b483217fd721da87203a7a601a2062dfa28183bcaebfc5
requires_python: >=3.11

$ ~/.local/bin/uv tool install --force weighthound
 + weighthound==0.3.0
$ weighthound --version
weighthound 0.3.0
```

Trusted publishing worked first-try on the tag push. v0.3.0 contents:
54 checks (PY-001..008, TPL-001..004 new), 222 tests, Tier 2 closes
the trust_remote_code + prompt-injection surfaces; W1 (platform-
canonical pickle fixtures) fixed en route.

## Release runbook (SUPERSEDED — actual tag: `d8d81a9`, see above)

Preconditions: version 0.3.0; CHANGELOG dated; examples regenerated
(tool_version 0.3.0, byte-identical fixtures); suite **222 passed**
(both locales); local `uv build` verified; W1 fixed + regression-
tested; tree clean and pushed.

1. **CI gate** — check `01fb599` check-runs (anonymous API works):
   `curl -s https://api.github.com/repos/Azarnus/weighthound/commits/01fb599/check-runs`
   All legs must be completed with success/skipped/neutral — assert
   CONCLUSIONS (W1 lesson), including all 4 windows legs this time.
   macOS py3.x cancelled-in-queue is a known capacity artifact —
   re-run that leg (never tag on a cancelled macos leg without a
   re-run going green).
   If still queued with no progress: owner re-runs the workflow from
   the GitHub UI (Actions tab → Re-run jobs).
2. **Tag** (only if gate green):
   `git tag -a v0.3.0 01fb599 -m "weighthound v0.3.0: Tier 2 — Python lexical audit + template/prompt audit (54 checks)"`
   `git push origin v0.3.0` → trusted publishing fires automatically.
3. **Verify PyPI**: poll `https://pypi.org/pypi/weighthound/json`
   until `info.version == "0.3.0"` (may take a few minutes).
4. **Upgrade owner's tool**: `~/.local/bin/uv tool install --force
   weighthound` then `weighthound --version` → expect 0.3.0.
5. **Sync docs** with actual outputs pasted: STATE.md (release record
   + PyPI verification), AGENTS.md (version/test counts if changed),
   this mission file; commit + push.