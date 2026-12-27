"""Console + Markdown + HTML rendering of scan results (JSON lives in findings)."""

from __future__ import annotations

import datetime
import html

from .findings import FAIL_AT, ScanResult, Severity, severity_counts
from .identify import human_size

_SEV_MARK = {
    Severity.INFO: " ",
    Severity.LOW: ".",
    Severity.MEDIUM: "!",
    Severity.HIGH: "▲",
    Severity.CRITICAL: "✖",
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
    verdict = "CLEAN" if not any(
        f.severity >= FAIL_AT for r in results for f in r.findings
    ) and not any(r.error for r in results) else "FINDINGS"
    if any(r.error for r in results):
        verdict = "ERROR"
    lines.append(f"summary: {summary or 'nothing'}  →  {verdict}")
    return "\n".join(lines)


def render_markdown(results: list[ScanResult], tool_version: str, extra: dict | None = None) -> str:
    """Human-reviewable Markdown report."""
    counts = severity_counts(results)
    errors = sum(1 for r in results if r.error)
    verdict = "ERROR" if errors else ("FINDINGS" if any(
        f.severity >= FAIL_AT for r in results for f in r.findings
    ) else "CLEAN")
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# weighthound scan report",
        "",
        f"- **Date:** {now}",
        f"- **Tool version:** {tool_version}",
        f"- **Files scanned:** {len(results)}",
        f"- **Verdict:** **{verdict}**",
        "",
        "## Severity counts",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "ERROR"):
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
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

    lines.append(
        "---\n*weighthound never loads or executes models — static byte "
        "inspection only. File-level threats only; behavioral backdoors "
        "(sleeper agents) are out of scope.*"
    )
    return "\n".join(lines)


_HTML_CSS = """
:root { color-scheme: light; }
body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
       margin: 2rem auto; max-width: 60rem; padding: 0 1rem; color: #111827;
       background: #ffffff; line-height: 1.5; }
h1 { font-size: 1.6rem; margin-bottom: 0.25rem; }
h2 { font-size: 1.2rem; margin-top: 2rem; border-bottom: 1px solid #e5e7eb;
     padding-bottom: 0.25rem; }
h3 { font-size: 1rem; margin: 0.5rem 0; word-break: break-all; }
ul.meta { list-style: none; padding: 0; color: #374151; }
ul.meta li { margin: 0.15rem 0; }
.verdict { font-size: 1.4rem; font-weight: 700; padding: 0.5rem 1rem;
           border-radius: 0.5rem; display: inline-block; }
.verdict-CLEAN { color: #14532d; background: #dcfce7; }
.verdict-FINDINGS { color: #7f1d1d; background: #fee2e2; }
.verdict-ERROR { color: #7f1d1d; background: #fee2e2; }
table { border-collapse: collapse; width: 100%; margin: 0.5rem 0; }
th, td { border: 1px solid #e5e7eb; padding: 0.4rem 0.6rem; text-align: left;
         vertical-align: top; }
th { background: #f9fafb; }
table.counts { width: auto; min-width: 16rem; }
.sev { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 0.75rem;
       color: #fff; font-size: 0.8rem; font-weight: 600; }
.sev-CRITICAL { background: #7f1d1d; }
.sev-HIGH { background: #b91c1c; }
.sev-MEDIUM { background: #c2410c; }
.sev-LOW { background: #1d4ed8; }
.sev-INFO { background: #4b5563; }
.sev-ERROR { background: #111827; }
code { background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 0.25rem;
       font-size: 0.9em; word-break: break-all; }
.file { margin: 1.5rem 0; padding: 1rem; border: 1px solid #e5e7eb;
        border-radius: 0.5rem; }
.filemeta { color: #4b5563; margin: 0.25rem 0; }
.clean { color: #15803d; }
.err { color: #b91c1c; }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #e5e7eb;
         color: #6b7280; font-size: 0.85rem; }
"""


def render_html(results: list[ScanResult], tool_version: str, extra: dict | None = None) -> str:
    """Self-contained HTML report (inline CSS, no JavaScript, no external assets).

    Same information as :func:`render_markdown`, for users who want to open a
    report in a browser. **Every value that originates from a scanned file**
    (paths, finding titles/details, evidence, ``extra`` keys/values) is
    HTML-escaped: this report renders untrusted data and must never become an
    XSS vector.
    """
    esc = html.escape
    counts = severity_counts(results)
    errors = sum(1 for r in results if r.error is not None)
    if errors:
        verdict = "ERROR"
    elif any(f.severity >= FAIL_AT for r in results for f in r.findings):
        verdict = "FINDINGS"
    else:
        verdict = "CLEAN"
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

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
        f'<p class="verdict verdict-{verdict}">{esc(verdict)}</p>',
        "<h2>Severity counts</h2>",
        '<table class="counts"><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>',
    ]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "ERROR"):
        out.append(
            f'<tr><td><span class="sev sev-{sev}">{esc(sev)}</span></td>'
            f"<td>{counts.get(sev, 0)}</td></tr>"
        )
    out.append("</tbody></table>")

    if extra:
        out.append("<h2>Context</h2>")
        out.append('<ul class="meta">')
        for k, v in extra.items():
            out.append(f"<li><strong>{esc(str(k))}:</strong> {esc(str(v))}</li>")
        out.append("</ul>")

    out.append("<h2>Files</h2>")
    for r in results:
        ident = r.identity or {}
        out.append('<div class="file">')
        out.append(f"<h3><code>{esc(r.path)}</code></h3>")
        meta_bits: list[str] = []
        if ident.get("format"):
            meta_bits.append(f"format <strong>{esc(ident['format'])}</strong>")
        if ident.get("size_bytes"):
            meta_bits.append(f"size {esc(human_size(ident['size_bytes']))}")
        if ident.get("detail"):
            meta_bits.append(esc(ident["detail"]))
        if ident.get("model"):
            meta_bits.append(f"model <strong>{esc(ident['model'])}</strong>")
        if ident.get("sha256"):
            meta_bits.append(f"sha256 <code>{esc(ident['sha256'])}</code>")
        if meta_bits:
            out.append(f'<p class="filemeta">{" · ".join(meta_bits)}</p>')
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
                    f'<td><span class="sev sev-{f.severity.name}">{esc(f.severity.name)}</span></td>'
                    f"<td><code>{esc(f.check_id)}</code></td>"
                    f"<td>{esc(f.title)}</td>"
                    f"<td>{esc(detail)}</td>"
                    "</tr>"
                )
            out.append("</tbody></table>")
        out.append("</div>")

    out.append(
        "<footer>weighthound never loads or executes models — static byte "
        "inspection only. File-level threats only; behavioral backdoors "
        "(sleeper agents) are out of scope.</footer>"
    )
    out.append("</body>")
    out.append("</html>")
    return "\n".join(out)