# M06 — Release readiness (Windows/Linux/macOS) — DONE

**APPROVAL:** 2026-12-27 · **APPROVED** by Maxence (owner, chat: "Okay !
Let's follow your direction choices :D !" after the M06/M07 proposal).

**OBJECTIVE:** Turn the project into an installable, distributable app.
The runtime is stdlib-only and platform-neutral by construction (verified:
no POSIX-only imports), so the gaps are distribution + trust, not code:

1. **Windows console safety** — output glyphs (`→`, `—`, `…`) crash on
   legacy Windows consoles (cp1252/cp850 codepages) with
   UnicodeEncodeError. Guard + regression test.
2. **Trust documents** — LICENSE (MIT), CHANGELOG.md, SECURITY.md
   (responsible disclosure; non-negotiable for a security tool).
3. **Packaging metadata** — classifiers, keywords, OS-independent marker.
4. **CI** — GitHub Actions matrix: ubuntu/macos/windows × Python
   3.11–3.14 running the full test suite; separate build job
   (`python -m build` + `twine check`). conftest auto-generates fixtures,
   so CI needs no extra setup step.
5. **Release pipeline** — tag-triggered PyPI publish via trusted
   publishing (OIDC, no stored API keys).
6. **README** — install story (pipx one-liner + from-source).

**OUT OF SCOPE (owner actions, documented not performed):** creating the
GitHub repo, choosing its name/URL, first PyPI upload (trusted-publisher
config or manual token upload), pushing tags. Local `v0.1.0` tag is
created; the rest waits for the owner.

**CONSTRAINTS:** runtime stays stdlib-only (build/twine/pyyaml are dev
tools only); no new features; every claim in docs verified against the
tree; CI matrix claims stay honest — "configured + syntax-checked" until
the owner pushes and sees real runs.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass incl.
  the new cp1252-console regression test —
  **actual output (2026-12-27):**
  ```
  92 passed in 0.13s
  ```
  **Mutation check** (proof the regression test catches the bug):
  guard call disabled via sed →
  `FAILED tests/test_cli.py::test_legacy_windows_console_does_not_crash
  - Assert... / 1 failed in 0.02s`; guard restored → `1 passed in 0.01s`
  (verified back in place at cli.py:241).
- [x] `python -m build` + `twine check dist/*` — expected: valid sdist +
  wheel — **actual output (2026-12-27):**
  ```
  Successfully built weighthound-0.1.0.tar.gz and weighthound-0.1.0-py3-none-any.whl
  Checking dist/weighthound-0.1.0-py3-none-any.whl: PASSED
  Checking dist/weighthound-0.1.0.tar.gz: PASSED
  ```
  (`--strict` used.) Wheel contains all 13 modules + bundled LICENSE +
  entry_points; sdist additionally carries tests/ and LICENSE.
- [x] Fresh-venv install of the built wheel → `weighthound --version` +
  `weighthound scan <fixture>` — **actual output (2026-12-27):**
  ```
  weighthound 0.1.0
  tests/fixtures/generated/benign.gguf  [gguf, 448 B]
      GGUF v3
      no findings
  summary: nothing  →  CLEAN
  smoke exit=0
  deps beyond stdlib: none
  ```
  (clean venv at /tmp/opencode/wh-smoke, wheel only — no source tree.)
- [x] Workflow YAML parses (pyyaml one-off check, not a project dep) —
  **actual output (2026-12-27):**
  ```
  .github/workflows/ci.yml: OK — jobs: ['test', 'build']
  .github/workflows/release.yml: OK — jobs: ['pypi']
  matrix: 3 OSes x 4 Pythons = 12 jobs
  ```
- [x] `git tag v0.1.0` created — **actual output:** (pasted below after
  tagging; see commit history)

**REFLECTION:**
- conftest.py already auto-generates fixtures on first use → the CI
  matrix needs no fixture step (verified by reading it, and the smoke
  job in ci.yml regenerates anyway for the CLI check).
- `dump_json`/markdown writes already used explicit `encoding="utf-8"`
  (M01 hygiene) — the ONLY Windows-hostile surface was console glyphs;
  one `_harden_stdio()` guard + one regression test closes it. The
  mutation check proves the test isn't decorative.
- Honest status on the cross-OS claim: the 12-job matrix is
  **configured and syntax-checked, not yet executed** — it runs for real
  only when the owner pushes to GitHub. Likewise the cp1252 fix is
  *simulated* locally (TextIOWrapper with cp1252); real-world confirmation
  comes from the first windows-latest CI run. STATE.md says exactly this.
- Owner actions remaining (documented in mission + STATE): create the
  GitHub repo (name/URL decides the `[project.urls]` TODO in
  pyproject.toml), push, configure PyPI trusted publishing (or do one
  manual `twine upload`), push the `v0.1.0` tag → release workflow
  publishes; then `pipx install weighthound` on a real machine.

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-27
- audit_notes: Empty
