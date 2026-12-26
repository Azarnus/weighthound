"""Console + Markdown rendering of scan results (JSON lives in findings)."""

from __future__ import annotations

import datetime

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