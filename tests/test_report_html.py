"""HTML report tests — structure, verdicts, and (critically) XSS escaping.

The report renders data extracted from *malicious* model files, so escaping
untrusted content is a security property, tested here explicitly.
"""

from __future__ import annotations

import pytest

from weighthound import cli
from weighthound.findings import Finding, ScanResult, Severity
from weighthound.report import render_html


# --- structure + verdicts ---------------------------------------------------

def test_render_html_clean_structure():
    out = render_html([ScanResult(path="clean.gguf")], "0.1.0")
    assert out.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in out
    assert "verdict-CLEAN" in out
    assert "No findings." in out
    assert "weighthound never loads or executes models" in out
    # self-contained: no JavaScript, no external resource links
    assert "<script" not in out
    assert "http://" not in out
    assert "https://" not in out


def test_render_html_findings_and_error_verdicts():
    bad = ScanResult(path="bad.gguf")
    bad.findings.append(Finding("GGUF-004", Severity.CRITICAL, "offset beyond EOF"))
    out = render_html([bad], "0.1.0")
    assert "verdict-FINDINGS" in out
    assert "GGUF-004" in out and "sev-CRITICAL" in out

    err = ScanResult(path="x", error="boom")
    assert "verdict-ERROR" in render_html([err], "0.1.0")


def test_render_html_extra_is_escaped():
    out = render_html([ScanResult(path="a")], "0.1.0", extra={"repo": "<b>x</b>"})
    assert "&lt;b&gt;x&lt;/b&gt;" in out
    assert "<b>x</b>" not in out


# --- XSS escaping (the security property) ------------------------------------

def test_render_html_escapes_untrusted_content():
    hostile_path = "<img src=x onerror=alert(1)>"
    r = ScanResult(path=hostile_path)
    r.findings.append(
        Finding(
            check_id="X-001",
            severity=Severity.HIGH,
            title="</td><script>alert('xss')</script>",
            detail='<script>document.write("pwned")</script>',
            file=hostile_path,
        )
    )
    out = render_html([r], "0.1.0")
    # no live markup may survive ...
    assert "<script>" not in out
    assert "<img" not in out
    assert "</td><script>" not in out  # the title's breakout sequence, intact
    # ... but the escaped (inert) forms are present and readable
    assert "&lt;script&gt;" in out
    assert "&lt;img src=x onerror=alert(1)&gt;" in out
    assert "&lt;/td&gt;&lt;script&gt;" in out


# --- CLI wiring --------------------------------------------------------------

def test_cli_scan_html_flag(tmp_path, fx):
    out = tmp_path / "report.html"
    rc = cli.main(["scan", fx("benign.gguf"), "--html", str(out)])
    assert rc == 0
    content = out.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")
    assert "weighthound scan report" in content
    assert "verdict-CLEAN" in content


def test_cli_scan_html_escapes_hostile_dir(tmp_path, fixtures_dir):
    """A directory of fixtures (some malicious) -> HTML report stays inert."""
    out = tmp_path / "dir.html"
    # scan the whole generated fixture dir; several fixtures carry hostile strings
    rc = cli.main(["scan", fixtures_dir, "--html", str(out), "-q"])
    assert rc in (0, 1)  # malicious fixtures may trip findings; report must still render
    content = out.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")
    assert "<script>" not in content  # no live script tag from any fixture detail