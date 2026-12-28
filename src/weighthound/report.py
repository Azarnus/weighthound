"""Console + Markdown + HTML rendering of scan results (JSON lives in findings).

Reports answer three questions a human actually asks:

1. **What happened?**  — verdict, severity counts, per-file findings.
2. **Why am I seeing this?** — the check glossary (what each fired check
   detects and why it carries that severity) from :mod:`weighthound.checks_meta`,
   plus the ``weighthound explain`` command for anything else.
3. **What does this NOT tell me?** — the "Limits of this scan" block: the
   grey zone. A CLEAN verdict is never a certification of safety.

HTML reports stay self-contained (inline CSS, no JavaScript, no external
resources) and every value originating from a scanned file is HTML-escaped.
"""

from __future__ import annotations

import datetime
import html
import re

from .checks_meta import CHECKS, REPORT_LIMITS, SEVERITY_LEGEND, fired_checks
from .findings import FAIL_AT, ScanResult, Severity, severity_counts
from .identify import human_size

_SEV_MARK = {
    Severity.INFO: " ",
    Severity.LOW: ".",
    Severity.MEDIUM: "!",
    Severity.HIGH: "▲",
    Severity.CRITICAL: "✖",
}

_SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "ERROR")

#: check ids eligible for glossary anchors (registry ids only — a hostile
#: check id can then never reach an href).
_ANCHOR_RE = re.compile(r"^[A-Z]+-[0-9]{3}$")


def _verdict(results: list[ScanResult]) -> str:
    if any(r.error is not None for r in results):
        return "ERROR"
    if any(f.severity >= FAIL_AT for r in results for f in r.findings):
        return "FINDINGS"
    return "CLEAN"


_VERDICT_NOTE = {
    "CLEAN": "No finding reached the fail threshold (MEDIUM). Advisory "
             "observations, if any, never fail a scan. CLEAN is not a "
             "certification of safety — see “Limits of this scan” below.",
    "FINDINGS": "At least one finding reached the fail threshold (MEDIUM). "
                "Treat the affected files as untrusted until reviewed; the "
                "“Checks that fired” section explains every finding.",
    "ERROR": "One or more files could not be scanned at all (exit code 2). "
             "An unscanned file is an unknown, not a pass.",
}


def render_console(results: list[ScanResult], quiet: bool = False) -> str:
    lines: list[str] = []
    for r in results:
        ident = r.identity or {}
        if ident.get("model"):
            head = f"{ident['model']}  (manifest: {r.path})"
        else:
            size = human_size(ident.get("size_bytes", 0)) if ident.get("size_bytes") else "?"
            fmt = ident.get("format") or "unknown"
            digest = ident.get("sha256")
            head = f"{r.path}  [{fmt}, {size}]"
            if digest:
                head += f"  sha256:{digest[:16]}…"
        lines.append(head)
        if ident.get("detail"):
            lines.append(f"    {ident['detail']}")
        if r.error:
            lines.append(f"    ERROR: {r.error}")
            continue
        if not r.findings:
            lines.append("    no findings")
        for f in sorted(r.findings, key=lambda f: (-int(f.severity), f.check_id)):
            mark = _SEV_MARK[f.severity]
            lines.append(f"    [{mark}] {f.severity.name:<8} {f.check_id}: {f.title}")
            if f.detail and not quiet:
                lines.append(f"        {f.detail}")
    counts = severity_counts(results)
    summary = "  ".join(f"{k}={v}" for k, v in counts.items() if v)
    verdict = _verdict(results)
    lines.append(f"summary: {summary or 'nothing'}  →  {verdict}")
    if not quiet and any(r.findings for r in results):
        lines.append("why flagged? weighthound explain <CHECK-ID>  "
                     "(catalog: weighthound explain)")
    return "\n".join(lines)


def _legend_rows() -> list[tuple[str, str, str]]:
    """(tier, meaning, fails-scan) rows for reports."""
    rows = []
    for tier, meaning in SEVERITY_LEGEND:
        fails = "yes" if Severity[tier] >= FAIL_AT else "no"
        rows.append((tier, meaning, fails))
    return rows


def _glossary_lines(meta, indent: str = "") -> list[str]:
    out = [f"{indent}- **What:** {meta.what}", f"{indent}- **Why:** {meta.why}"]
    if meta.limits:
        out.append(f"{indent}- **Limits:** {meta.limits}")
    return out


def render_markdown(results: list[ScanResult], tool_version: str, extra: dict | None = None) -> str:
    """Human-reviewable Markdown report."""
    counts = severity_counts(results)
    verdict = _verdict(results)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# weighthound scan report",
        "",
        f"- **Date:** {now}",
        f"- **Tool version:** {tool_version}",
        f"- **Files scanned:** {len(results)}",
        f"- **Verdict:** **{verdict}** — {_VERDICT_NOTE[verdict]}",
        "",
        "## Severity counts",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in _SEV_ORDER:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines += [
        "",
        "## How to read severities",
        "",
        "| Tier | Meaning | Fails scan? |",
        "|---|---|---|",
    ]
    for tier, meaning, fails in _legend_rows():
        lines.append(f"| **{tier}** | {meaning} | {fails} |")
    lines.append("")

    if extra:
        lines.append("## Extra")
        lines.append("")
        for k, v in extra.items():
            lines.append(f"- **{k}:** {v}")
        lines.append("")

    lines.append("## Files")
    lines.append("")
    for r in results:
        ident = r.identity or {}
        size = ident.get("size_bytes")
        lines.append(f"### `{r.path}`")
        lines.append("")
        meta = []
        if ident.get("format"):
            meta.append(f"format **{ident['format']}**")
        if size:
            meta.append(f"size {human_size(size)}")
        if ident.get("detail"):
            meta.append(ident["detail"])
        if ident.get("model"):
            meta.append(f"model **{ident['model']}**")
        if ident.get("sha256"):
            meta.append(f"sha256 `{ident['sha256']}`")
        if meta:
            lines.append(" · ".join(meta))
            lines.append("")
        if r.error:
            lines.append(f"**ERROR:** {r.error}")
            lines.append("")
            continue
        if not r.findings:
            lines.append("No findings.")
            lines.append("")
            continue
        lines.append("| Severity | Check | Finding | Detail |")
        lines.append("|---|---|---|---|")
        for f in sorted(r.findings, key=lambda f: (-int(f.severity), f.check_id)):
            detail = (f.detail or "").replace("|", "\\|").replace("\n", " ")
            if len(detail) > 160:
                detail = detail[:157] + "…"
            lines.append(f"| {f.severity.name} | {f.check_id} | {f.title} | {detail} |")
        lines.append("")

    fired = fired_checks(results)
    lines.append("## Checks that fired")
    lines.append("")
    if not fired:
        lines.append("None — nothing was flagged.")
    else:
        lines.append("*Full rationale on demand: `weighthound explain <CHECK-ID>`.*")
        lines.append("")
        for meta in fired:
            lines.append(f"### `{meta.check_id}` — {meta.name}  ({meta.family})")
            lines.append("")
            lines += _glossary_lines(meta)
            lines.append("")

    lines.append("## Limits of this scan")
    lines.append("")
    lines += [f"- {lim}" for lim in REPORT_LIMITS]
    lines.append("")

    lines.append(
        "---\n*weighthound never loads or executes models — static byte "
        "inspection only. File-level threats only; behavioral backdoors "
        "(sleeper agents) are out of scope.*"
    )
    return "\n".join(lines)


_HTML_CSS = """
:root {
  color-scheme: light;
  --bg: #ffffff; --fg: #111827; --muted: #4b5563; --faint: #6b7280;
  --border: #e5e7eb; --card: #f9fafb; --code-bg: #f3f4f6; --hover: #f3f4f6;
  --ok-bg: #dcfce7; --ok-fg: #14532d; --ok-br: #86efac;
  --bad-bg: #fee2e2; --bad-fg: #7f1d1d; --bad-br: #fca5a5;
  --warn-bg: #ffedd5; --warn-fg: #7c2d12; --warn-br: #fdba74;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --bg: #0d1117; --fg: #e6edf3; --muted: #9ca3af; --faint: #8b949e;
    --border: #30363d; --card: #161b22; --code-bg: #21262d; --hover: #1c2128;
    --ok-bg: #14532d; --ok-fg: #dcfce7; --ok-br: #166534;
    --bad-bg: #7f1d1d; --bad-fg: #fee2e2; --bad-br: #991b1b;
    --warn-bg: #7c2d12; --warn-fg: #ffedd5; --warn-br: #9a3412;
  }
}
* { box-sizing: border-box; }
body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
       margin: 2rem auto; max-width: 64rem; padding: 0 1.25rem;
       color: var(--fg); background: var(--bg); line-height: 1.55; }
h1 { font-size: 1.6rem; margin-bottom: 0.25rem; }
h2 { font-size: 1.2rem; margin-top: 2.25rem; border-bottom: 1px solid var(--border);
     padding-bottom: 0.3rem; }
h3 { font-size: 1rem; margin: 0.5rem 0; word-break: break-all; }
a { color: inherit; }
ul.meta { list-style: none; padding: 0; color: var(--muted); }
ul.meta li { margin: 0.15rem 0; }
.verdict { font-size: 1.35rem; font-weight: 700; padding: 0.5rem 1.1rem;
           border-radius: 0.5rem; display: inline-block; margin: 0.75rem 0 0.25rem; }
.verdict-CLEAN   { color: var(--ok-fg);  background: var(--ok-bg);  border: 1px solid var(--ok-br); }
.verdict-FINDINGS, .verdict-ERROR { color: var(--bad-fg); background: var(--bad-bg); border: 1px solid var(--bad-br); }
.verdict-note { color: var(--muted); max-width: 52rem; margin: 0.25rem 0 0; }
table { border-collapse: collapse; width: 100%; margin: 0.6rem 0; }
th, td { border: 1px solid var(--border); padding: 0.45rem 0.65rem; text-align: left;
         vertical-align: top; }
th { background: var(--card); }
table.counts { width: auto; min-width: 18rem; }
table.counts td.num { text-align: right; font-variant-numeric: tabular-nums;
                      font-weight: 600; }
.sev { display: inline-block; padding: 0.12rem 0.55rem; border-radius: 0.75rem;
       color: #fff; font-size: 0.78rem; font-weight: 600; white-space: nowrap; }
.sev-CRITICAL { background: #7f1d1d; }
.sev-HIGH { background: #b91c1c; }
.sev-MEDIUM { background: #c2410c; }
.sev-LOW { background: #1d4ed8; }
.sev-INFO { background: #4b5563; }
.sev-ERROR { background: #111827; }
code { background: var(--code-bg); padding: 0.1rem 0.35rem; border-radius: 0.25rem;
       font-size: 0.9em; word-break: break-all; }
details.file { margin: 0.9rem 0; border: 1px solid var(--border); border-radius: 0.5rem;
               background: var(--card); overflow: hidden; }
details.file > summary { cursor: pointer; padding: 0.6rem 0.9rem; list-style: none;
                         display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
details.file > summary::-webkit-details-marker { display: none; }
details.file > summary::before { content: "▸"; color: var(--faint); transition: transform .1s; }
details.file[open] > summary::before { transform: rotate(90deg); }
details.file > summary:hover { background: var(--hover); }
details.file[open] > summary { border-bottom: 1px solid var(--border); }
details.file > .filebody { padding: 0.4rem 0.9rem 0.9rem; }
.summary-path { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                font-size: 0.9em; word-break: break-all; }
.summary-meta { color: var(--muted); font-size: 0.85rem; }
.count-chip { font-size: 0.78rem; font-weight: 600; padding: 0.1rem 0.5rem;
              border-radius: 0.75rem; background: var(--code-bg); color: var(--muted); }
.count-chip.has { background: var(--warn-bg); color: var(--warn-fg);
                  border: 1px solid var(--warn-br); }
.clean { color: #15803d; }
@media (prefers-color-scheme: dark) { .clean { color: #4ade80; } }
.err { color: #b91c1c; }
@media (prefers-color-scheme: dark) { .err { color: #f87171; } }
article.check { margin: 1rem 0; padding: 0.8rem 1rem; border: 1px solid var(--border);
                border-left: 4px solid var(--faint); border-radius: 0.4rem; }
article.check h3 { margin-top: 0; }
article.check .family { color: var(--faint); font-size: 0.8rem; font-weight: 400; }
article.check p { margin: 0.35rem 0; }
article.check .label { font-weight: 600; }
.limits { background: var(--card); border: 1px solid var(--border); border-radius: 0.5rem;
          padding: 0.75rem 1.25rem; margin: 0.75rem 0; }
.limits li { margin: 0.35rem 0; }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border);
         color: var(--faint); font-size: 0.85rem; }
@media print {
  details.file > summary::before { content: ""; }
  details.file { break-inside: avoid; }
  a { text-decoration: none; }
}
"""


def _sev_badge(name: str) -> str:
    return f'<span class="sev sev-{html.escape(name)}">{html.escape(name)}</span>'


def _check_link(check_id: str) -> str:
    """Check id rendered as a glossary anchor link — only for registry ids."""
    safe = html.escape(check_id)
    if _ANCHOR_RE.match(check_id) and check_id in CHECKS:
        return f'<a href="#check-{safe}"><code>{safe}</code></a>'
    return f"<code>{safe}</code>"


def render_html(results: list[ScanResult], tool_version: str, extra: dict | None = None) -> str:
    """Self-contained HTML report (inline CSS, no JavaScript, no external assets).

    Same information as :func:`render_markdown`, for users who want to open a
    report in a browser. **Every value that originates from a scanned file**
    (paths, finding titles/details, evidence, ``extra`` keys/values) is
    HTML-escaped: this report renders untrusted data and must never become an
    XSS vector. Glossary anchors are only emitted for registry check ids.
    """
    esc = html.escape
    counts = severity_counts(results)
    verdict = _verdict(results)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    fired = fired_checks(results)
    any_findings = any(r.findings for r in results)

    out: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>weighthound scan report — {esc(verdict)}</title>",
        "<style>",
        _HTML_CSS,
        "</style>",
        "</head>",
        "<body>",
        "<h1>weighthound scan report</h1>",
        '<ul class="meta">',
        f"<li><strong>Date:</strong> {esc(now)}</li>",
        f"<li><strong>Tool version:</strong> {esc(tool_version)}</li>",
        f"<li><strong>Files scanned:</strong> {len(results)}</li>",
        "</ul>",
        f'<p class="verdict verdict-{esc(verdict)}">{esc(verdict)}</p>',
        f'<p class="verdict-note">{esc(_VERDICT_NOTE[verdict])}</p>',
        "<h2>Severity counts</h2>",
        '<table class="counts"><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>',
    ]
    for sev in _SEV_ORDER:
        out.append(
            f"<tr><td>{_sev_badge(sev)}</td>"
            f'<td class="num">{counts.get(sev, 0)}</td></tr>'
        )
    out.append("</tbody></table>")

    # --- how to read severities (the grey-zone legend) ------------------------
    out += [
        "<h2>How to read severities</h2>",
        "<table><thead><tr><th>Tier</th><th>Meaning</th><th>Fails scan?</th>"
        "</tr></thead><tbody>",
    ]
    for tier, meaning, fails in _legend_rows():
        out.append(
            f"<tr><td>{_sev_badge(tier)}</td><td>{esc(meaning)}</td>"
            f"<td>{esc(fails)}</td></tr>"
        )
    out.append("</tbody></table>")
    out.append(
        "<p class='verdict-note'>Findings are deterministic byte-level facts; "
        "severities are documented expert judgments about exploitability — not "
        "probabilities. Full rationale for any check: "
        "<code>weighthound explain &lt;CHECK-ID&gt;</code>.</p>"
    )

    if extra:
        out.append("<h2>Context</h2>")
        out.append('<ul class="meta">')
        for k, v in extra.items():
            out.append(f"<li><strong>{esc(str(k))}:</strong> {esc(str(v))}</li>")
        out.append("</ul>")

    # --- files (collapsible; findings open, clean closed) ----------------------
    out.append(f"<h2>Files ({len(results)})</h2>")
    for r in results:
        ident = r.identity or {}
        worst = max((int(f.severity) for f in r.findings), default=-1)
        open_attr = " open" if (r.findings or r.error is not None) else ""
        badge = _sev_badge(Severity(worst).name) if worst >= 0 else ""
        if r.error is not None:
            badge = _sev_badge("ERROR")
        n = len(r.findings)
        chip = (f'<span class="count-chip has">{n} finding{"s" if n != 1 else ""}</span>'
                if n else '<span class="count-chip">no findings</span>')
        meta_bits: list[str] = []
        if ident.get("format"):
            meta_bits.append(esc(ident["format"]))
        if ident.get("size_bytes"):
            meta_bits.append(f"size {esc(human_size(ident['size_bytes']))}")
        if ident.get("model"):
            meta_bits.append(f"model {esc(ident['model'])}")
        summary_meta = " · ".join(meta_bits)
        out.append(f"<details class='file'{open_attr}>")
        out.append(
            "<summary>"
            f"{badge}"
            f"<code class='summary-path'>{esc(r.path)}</code>"
            f"{chip}"
            f"<span class='summary-meta'>{summary_meta}</span>"
            "</summary>"
        )
        out.append('<div class="filebody">')
        detail_bits = [f"<li>{esc(ident['detail'])}</li>"] if ident.get("detail") else []
        if ident.get("sha256"):
            detail_bits.append(f"<li>sha256 <code>{esc(ident['sha256'])}</code></li>")
        if detail_bits:
            out.append(f"<ul class='meta'>{''.join(detail_bits)}</ul>")
        if r.error is not None:
            out.append(f'<p class="err"><strong>ERROR:</strong> {esc(r.error)}</p>')
        elif not r.findings:
            out.append('<p class="clean">No findings.</p>')
        else:
            out.append(
                '<table class="findings"><thead><tr><th>Severity</th><th>Check</th>'
                "<th>Finding</th><th>Detail</th></tr></thead><tbody>"
            )
            for f in sorted(r.findings, key=lambda f: (-int(f.severity), f.check_id)):
                detail = (f.detail or "").replace("\n", " ")
                out.append(
                    "<tr>"
                    f"<td>{_sev_badge(f.severity.name)}</td>"
                    f"<td>{_check_link(f.check_id)}</td>"
                    f"<td>{esc(f.title)}</td>"
                    f"<td>{esc(detail)}</td>"
                    "</tr>"
                )
            out.append("</tbody></table>")
        out.append("</div></details>")

    # --- why these findings: glossary of fired checks --------------------------
    out.append("<h2>Checks that fired</h2>")
    if not fired:
        out.append("<p>No check fired — nothing was flagged.</p>"
                   if not any_findings else
                   "<p>No registered check fired; see the findings tables above "
                   "for unregistered check ids.</p>")
    else:
        out.append("<p class='verdict-note'>Full rationale on demand: "
                   "<code>weighthound explain &lt;CHECK-ID&gt;</code>.</p>")
        for meta in fired:
            out.append(f'<article class="check" id="check-{esc(meta.check_id)}">')
            out.append(
                f"<h3><code>{esc(meta.check_id)}</code> — {esc(meta.name)} "
                f'<span class="family">({esc(meta.family)})</span></h3>'
            )
            out.append(f"<p><span class='label'>What:</span> {esc(meta.what)}</p>")
            out.append(f"<p><span class='label'>Why:</span> {esc(meta.why)}</p>")
            if meta.limits:
                out.append(f"<p><span class='label'>Limits:</span> {esc(meta.limits)}</p>")
            out.append("</article>")

    # --- the grey zone: limits of this scan ------------------------------------
    out.append("<h2>Limits of this scan</h2>")
    out.append('<div class="limits"><ul>')
    for lim in REPORT_LIMITS:
        out.append(f"<li>{esc(lim)}</li>")
    out.append("</ul></div>")

    out.append(
        "<footer>weighthound never loads or executes models — static byte "
        "inspection only. File-level threats only; behavioral backdoors "
        "(sleeper agents) are out of scope.</footer>"
    )
    out.append("</body>")
    out.append("</html>")
    return "\n".join(out)