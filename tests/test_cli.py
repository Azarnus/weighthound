"""CLI integration tests.

The CLI wires every registered audit module (GGUF, pickle, safetensors,
ONNX, HDF5 — see cli.AUDITS); test_scan_over_fixture_dir asserts the
aggregate behavior over the full synthetic fixture set. Exit-code logic
is unit-tested in test_findings_report.py.
"""

from __future__ import annotations

import json
import os

import pytest

from weighthound import cli


def test_identify_runs(capsys, fx):
    rc = cli.main(["identify", fx("benign.gguf"), "--no-hash"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "gguf" in out
    assert "GGUF v3" in out


def test_identify_json(capsys, fx):
    rc = cli.main(["identify", fx("benign.pkl"), "--json", "--no-hash"])
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    assert data[0]["format"] == "pickle"


def test_scan_over_fixture_dir(capsys, fixtures_dir, tmp_path):
    out_json = str(tmp_path / "report.json")
    rc = cli.main(["scan", fixtures_dir, "--out", out_json, "-q"])
    # M02: gguf audits registered → malicious GGUF fixtures must exit 1
    assert rc == 1
    assert os.path.exists(out_json)
    report = json.loads(open(out_json, encoding="utf-8").read())
    # 55 model-like fixtures (only not_a_model.txt excluded; 31 through M07
    # + 4 stego (mission 11) + 6 carving (mission 12) + 14 text surfaces
    # (mission 14: 8 .py + 3 .template + 2 Modelfile* + injection.gguf))
    assert report["summary"]["files_scanned"] == 55
    assert report["summary"]["exit_code"] == 1
    fmts = {f["identity"]["format"] for f in report["files"]}
    assert {"gguf", "pytorch-zip", "pickle", "safetensors", "hdf5",
            "python", "template"} <= fmts
    # the hostile template fixture must carry a HIGH finding
    hostile = next(f for f in report["files"] if f["path"].endswith("hostile_template.gguf"))
    assert any(
        f["check_id"] == "GGUF-007" and f["severity"] in ("HIGH", "CRITICAL")
        for f in hostile["findings"]
    )


def test_scan_missing_file_exit2(capsys):
    rc = cli.main(["scan", "/nonexistent/path/nope.gguf"])
    assert rc == 2
    assert "error" in capsys.readouterr().err.lower()


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "weighthound" in capsys.readouterr().out


def test_legacy_windows_console_does_not_crash(fx, monkeypatch):
    """Regression (M06): on a legacy Windows console (cp1252 codepage),
    glyphs like `→` must degrade to `?` instead of raising
    UnicodeEncodeError — which main() would swallow as a generic
    'weighthound error' and turn into exit code 2."""
    import io
    import sys

    buf = io.BytesIO()
    win_stdout = io.TextIOWrapper(buf, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", win_stdout)
    rc = cli.main(["scan", fx("benign.gguf")])
    win_stdout.flush()
    out = buf.getvalue().decode("cp1252")
    assert rc == 0, f"scan died on a cp1252 console: {out!r}"
    assert "CLEAN" in out