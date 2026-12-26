"""CLI integration tests.

Note: in M01 no audit modules are registered yet, so `scan` finds nothing on
malicious fixtures — that is expected. Exit-code logic is unit-tested in
test_findings_report.py; mission M02/M03 add end-to-end malicious-fixture
tests once audits exist.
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
    report = json.loads(open(out_json).read())
    # 18 model-like fixtures (not_a_model.txt and README.txt excluded)
    assert report["summary"]["files_scanned"] == 18
    assert report["summary"]["exit_code"] == 1
    fmts = {f["identity"]["format"] for f in report["files"]}
    assert {"gguf", "pytorch-zip", "pickle", "safetensors", "hdf5"} <= fmts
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