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


# --- M09: legend, glossary, limits, dark mode ---------------------------------

def test_render_html_legend_glossary_limits_darkmode():
    r = ScanResult(path="x.gguf")
    r.findings.append(Finding("GGUF-004", Severity.HIGH, "declared size beyond file"))
    out = render_html([r], "0.1.0")
    # the grey-zone legend + global limits block
    assert "How to read severities" in out
    assert "Limits of this scan" in out
    assert "not a certification" in out or "NOT a certification" in out
    # glossary: fired check gets an anchored entry, and the finding links to it
    assert 'id="check-GGUF-004"' in out
    assert 'href="#check-GGUF-004"' in out
    # collapsible files (pure HTML, no JS); files with findings open by default
    assert "<details" in out
    assert "<details class='file' open>" in out
    # auto dark mode via CSS media query only
    assert "prefers-color-scheme: dark" in out
    # still zero JavaScript
    assert "<script" not in out


def test_render_html_clean_file_collapsed_and_unregistered_ids_unlinked():
    # clean file section renders (closed) with the "No findings." text
    out = render_html([ScanResult(path="clean.gguf")], "0.1.0")
    assert "<details class='file'>" in out
    assert "No findings." in out
    # an unknown (non-registry) check id must never become an anchor link
    r = ScanResult(path="weird.bin")
    r.findings.append(Finding("X-001", Severity.LOW, "mystery"))
    out2 = render_html([r], "0.1.0")
    assert 'href="#check-X-001"' not in out2
    assert "X-001" in out2  # still visible as plain text


def test_render_markdown_has_legend_glossary_limits():
    from weighthound.report import render_markdown

    r = ScanResult(path="x.gguf")
    r.findings.append(Finding("ST-002", Severity.HIGH, "offsets beyond EOF"))
    md = render_markdown([r], "0.1.0")
    assert "## How to read severities" in md
    assert "## Checks that fired" in md
    assert "ST-002" in md and "What:" in md
    assert "## Limits of this scan" in md


def test_console_hint_points_to_explain():
    from weighthound.report import render_console

    r = ScanResult(path="x")
    r.findings.append(Finding("GGUF-001", Severity.HIGH, "header unreadable"))
    assert "weighthound explain" in render_console([r])
    assert "weighthound explain" not in render_console([r], quiet=True)
    clean = render_console([ScanResult(path="c")])
    assert "weighthound explain" not in clean  # no findings -> no hint