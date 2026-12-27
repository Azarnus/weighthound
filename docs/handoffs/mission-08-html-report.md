# M08 — HTML report (`--html`): the dependency-free access layer — DONE

**APPROVAL:** 2026-12-27 · **APPROVED** by Maxence (owner, chat: chose
"CLI + HTML report (Recommended)" as the interface direction — the CLI stays
the product; a self-contained HTML report is the accessibility step for
non-terminal users, with the zero-dep trust story intact).

**OBJECTIVE:** `render_html(results, tool_version, extra=None)` in
`report.py` produces a **single self-contained HTML file** (inline CSS, no
external resources, no JavaScript) showing the verdict, severity counts,
optional extra (repo/store context), and every file's findings — the same
information as `--md`, but openable in any browser by a non-terminal user.
Wired as `--html PATH` on `scan`, `scan-repo`, and `ollama-verify`.

**SECURITY REQUIREMENT (non-negotiable):** the report renders *untrusted*
data — hostile filenames, finding details, and evidence extracted from
malicious model files. **Every user/model-controlled string MUST be
HTML-escaped** (`html.escape`) so a file named `<script>…` or a detail
containing `</td><script>…` cannot inject markup/JS into the report. A
security tool's report must not become an XSS vector. This is tested
explicitly (a fixture whose detail contains HTML/JS must render escaped).

**CONSTRAINTS:** stdlib only (`html`, `datetime`); no new dependencies; no
JavaScript; deterministic output (timestamp aside); the CLI's existing
`--out`/`--md`/`--json` behavior is untouched.

**OUT OF SCOPE:** interactive filtering/sorting in the browser (no JS);
dark mode; per-format icons. Pure static report.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass incl. new
  `tests/test_report_html.py` — **actual output (2026-12-27):**
  ```
  114 passed in 0.14s
  ```
  (107 pre-M08 + 7 new: 6 in test_report_html.py + 1 scan-repo --html test.)
  The suite caught a real bug during development: `html.escape()` requires a
  *string*, but the `scan-repo`/`ollama-verify` `extra` dicts carry **int**
  values (`files_total`, …) → `'int' object has no attribute 'replace'`.
  Fixed by coercing with `str()` before escaping. (Markdown was immune — it
  f-strings values.)
- [x] XSS-escape check — **actual output:**
  `tests/test_report_html.py::test_render_html_escapes_untrusted_content`
  PASSED: a hostile path `<img src=x onerror=…>`, a title `</td><script>…`,
  and a detail `<script>…</script>` all render escaped (`&lt;script&gt;`,
  `&lt;img …&gt;`, `&lt;/td&gt;&lt;script&gt;`); no live `<script>`/`<img`
  survives. Integration proof below: scanning the *malicious* fixture dir
  yields a report with **zero** raw `<script>` tags.
- [x] LIVE: `scan-repo … --html` + `scan <fixtures> --html` —
  **actual output (2026-12-27):**
  ```
  scan-repo sshleifer/tiny-distilbert-… --html wh-repo.html   exit=0
    4772 bytes, 102 tags, <script> count=0, DOCTYPE…</html> intact
    <p class="verdict verdict-CLEAN">CLEAN</p>  + repo context (sshleifer…)
  scan tests/fixtures/generated --html wh-fixtures.html       exit=1
    19686 bytes, 612 tags, <script> count=0, DOCTYPE…</html> intact
    <p class="verdict verdict-FINDINGS">FINDINGS</p>  (malicious fixtures tripped)
    raw '<script>' present? NO  ← escaping holds on real hostile content
  ```
  Both parsed with stdlib `html.parser`: well-formed, self-contained, no JS,
  no external URLs.

**REFLECTION:**
- `render_html` mirrors `render_markdown`'s structure (verdict / counts /
  extra / per-file findings) so the two reports stay in sync informationally;
  the HTML adds color-coded severity badges via inline CSS only.
- The escaping requirement was the whole point: a security tool that renders
  *malicious* data must not become an XSS vector. Every untrusted string goes
  through `html.escape`; the integration test (scan the hostile fixture dir →
  no raw `<script>`) is the proof that matters, not just the unit test.
- Self-contained = inline CSS, no JS, no external fonts/CDN → the report opens
  offline, years from now, with no privacy leaks (no phone-home for fonts).
- Honest limit: no interactive filtering/sorting (would need JS); it's a
  static report by design. Dark mode deferred.

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-27
- audit_notes: Empty