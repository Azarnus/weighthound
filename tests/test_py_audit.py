"""Python lexical audit (PY-001..PY-008) — mission 14, Tier 2.

Fixtures are created, never imported/compiled/executed (core law). The
tests drive ``audit_python`` directly and once through the real CLI scan
pipeline. FP discipline is the headline: the benign torch-style modeling
file, docstring mentions, plain imports, and literal __import__ all stay
clean.
"""

from __future__ import annotations

import os

import pytest

from weighthound import cli
from weighthound.findings import Severity
from weighthound.py_audit import audit_python

PY_IDS = {f"PY-{i:03d}" for i in range(1, 9)}


@pytest.fixture
def fxdir(tmp_path):
    from weighthound import demo
    d = str(tmp_path / "fx")
    demo.build_all(d, verbose=False)
    return d


def _ids(findings):
    return {f.check_id for f in findings if f.check_id in PY_IDS}


# --- fixture matrix: each malicious shape fires its check(s) -----------------

@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("py_dropper.py", {"PY-002", "PY-003", "PY-005"}),   # net+decode+exec
        ("py_shell.py", {"PY-001"}),
        ("py_subprocess.py", {"PY-004"}),
        ("py_persistence.py", {"PY-006"}),
        ("py_dynamic.py", {"PY-005"}),
        ("py_literal_eval.py", {"PY-007"}),
        ("py_broken.py", {"PY-008"}),
    ],
)
def test_malicious_fixtures_fire(fxdir, fixture, expected):
    hits = audit_python(os.path.join(fxdir, fixture))
    assert _ids(hits) == expected, [(f.check_id, f.title) for f in hits]


def test_benign_modeling_file_is_clean(fxdir):
    """FP discipline: torch-style modeling code (os.path, open, json,
    dataclasses, argparse, f-strings) fires NOTHING."""
    hits = audit_python(os.path.join(fxdir, "benign_modeling.py"))
    assert not hits, [(f.check_id, f.title) for f in hits]


# --- token-level discipline ---------------------------------------------------

def test_strings_and_comments_never_fire(tmp_path):
    p = tmp_path / "doc.py"
    p.write_text(
        '"""This file uses os.system and subprocess.Popen — see docs."""\n'
        "# TODO: remove the os.system call and eval() usage\n"
        "DOC = 'os.system(\"rm -rf /\")'\n"
        "x = 1\n",
        encoding="utf-8",
    )
    assert not audit_python(str(p)), "docstring/comment/string mentions must not fire"


def test_from_imports(tmp_path):
    p = tmp_path / "fi.py"
    p.write_text("from os import system, popen\n", encoding="utf-8")
    assert "PY-001" in _ids(audit_python(str(p)))

    p2 = tmp_path / "fi2.py"
    p2.write_text("from subprocess import Popen as P\n", encoding="utf-8")
    assert "PY-004" in _ids(audit_python(str(p2)))

    p3 = tmp_path / "fi3.py"
    p3.write_text("from os import path\nfrom base64 import b64decode\n", encoding="utf-8")
    # os.path is benign; b64decode alone is an ingredient (no sink) — clean
    assert not audit_python(str(p3)), "benign from-imports must not fire"


def test_fstring_argument_is_dynamic_not_literal(tmp_path):
    p = tmp_path / "fs.py"
    p.write_text('cmd = "ls"\nexec(f"print({cmd})")\n', encoding="utf-8")
    ids = _ids(audit_python(str(p)))
    assert "PY-005" in ids and "PY-007" not in ids


def test_literal_import_is_exempt(tmp_path):
    p = tmp_path / "li.py"
    p.write_text('os = __import__("os")\n', encoding="utf-8")
    # static lazy import: exempt (documented). Non-literal would be PY-005.
    assert "PY-005" not in _ids(audit_python(str(p)))
    p2 = tmp_path / "li2.py"
    p2.write_text('name = "os"\nos = __import__(name)\n', encoding="utf-8")
    assert "PY-005" in _ids(audit_python(str(p2)))


def test_plain_import_without_usage_is_clean(tmp_path):
    p = tmp_path / "imp.py"
    p.write_text("import subprocess\nimport urllib.request\nx = 1\n", encoding="utf-8")
    assert not audit_python(str(p)), "imports without usage must not fire"


def test_network_alone_is_clean(tmp_path):
    """Documented gap: an ingredient without a sink is not flagged."""
    p = tmp_path / "net.py"
    p.write_text(
        "import urllib.request\n"
        "data = urllib.request.urlopen('http://x.invalid').read()\n"
        "print(len(data))\n",
        encoding="utf-8",
    )
    assert not audit_python(str(p))


def test_partial_token_stream_still_audited(tmp_path):
    """PY-008 reports the gap, but tokens before the error are analyzed."""
    p = tmp_path / "partial.py"
    p.write_text(
        "import os\n"
        "def broken(x,\n"
        "    os.system('id')\n",
        encoding="utf-8",
    )
    hits = audit_python(str(p))
    ids = _ids(hits)
    assert "PY-008" in ids      # unclosed paren → tokenizer stopped early
    assert "PY-001" in ids      # the os.system BEFORE the error still fires


# --- self-guards ---------------------------------------------------------------

def test_non_python_files_noop(tmp_path):
    p = tmp_path / "model.gguf"
    p.write_bytes(b"GGUF" + b"\x00" * 60)
    assert audit_python(str(p)) == []


def test_cli_pipeline_end_to_end(fxdir):
    """The audit is wired into AUDITS: cli._scan_file reports PY checks."""
    r = cli._scan_file(os.path.join(fxdir, "py_dropper.py"), "off")
    assert r.identity["format"] == "python"
    ids = {f.check_id for f in r.findings}
    assert {"PY-002", "PY-003"} <= ids
    assert any(f.severity == Severity.CRITICAL for f in r.findings)