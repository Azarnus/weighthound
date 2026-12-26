"""Console rendering of scan results (JSON lives in report/findings)."""

from __future__ import annotations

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