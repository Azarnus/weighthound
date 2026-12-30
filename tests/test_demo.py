"""`weighthound demo` + the packaged fixture builders (mission 11).

The builders moved from scripts/make_fixtures.py into weighthound.demo so
the demo subcommand, the dev script, and the test suite share ONE source
of truth (scripts/ is not shipped in the wheel — pip users could not run
the dev script, which is why the demo is a subcommand). These tests pin:
determinism (byte-identical rebuilds), demo behavior (exit 0, detections
shown, safety notice, temp-dir cleanup), DEMO_PICKS drift, and the dev
script wrapper still working end-to-end.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile

from weighthound import demo as demo_mod
from weighthound.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "make_fixtures.py")


def _hashes(d: str) -> dict[str, str]:
    out = {}
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            with open(p, "rb") as fh:
                out[name] = hashlib.sha256(fh.read()).hexdigest()
    return out


def test_build_all_deterministic(tmp_path):
    d1, d2 = str(tmp_path / "a"), str(tmp_path / "b")
    w1 = demo_mod.build_all(d1, verbose=False)
    w2 = demo_mod.build_all(d2, verbose=False)
    assert w1 == w2
    assert _hashes(d1) == _hashes(d2)
    assert len(w1) >= 25  # the full fixture set, not a subset


def test_demo_picks_exist(tmp_path):
    """DEMO_PICKS ⊆ build_all output (drift guard for the demo subset)."""
    written = set(demo_mod.build_all(str(tmp_path), verbose=False))
    missing = [n for n in demo_mod.DEMO_PICKS if n not in written]
    assert not missing, f"DEMO_PICKS references missing fixtures: {missing}"


def test_demo_runs_and_shows_detections(capsys):
    rc = main(["demo"])
    out = capsys.readouterr().out
    assert rc == 0  # findings ARE the demonstration — demo never exits 1
    assert "NEVER executed" in out
    assert "rce.pkl" in out and "CRITICAL" in out
    assert "benign.gguf" in out and "clean" in out
    assert "hostile_template.gguf" in out
    assert "evil_url.h5" in out


def test_demo_cleans_temp_dir(capsys, monkeypatch, tmp_path):
    made: list[str] = []
    real_mkdtemp = tempfile.mkdtemp

    def fake_mkdtemp(*a, **k):
        k["dir"] = str(tmp_path)
        p = real_mkdtemp(*a, **k)
        made.append(p)
        return p

    monkeypatch.setattr(tempfile, "mkdtemp", fake_mkdtemp)
    assert main(["demo"]) == 0
    assert made, "cmd_demo did not call tempfile.mkdtemp"
    assert not os.path.exists(made[0]), "demo left its temp dir behind"


def test_script_wrapper_end_to_end(tmp_path):
    """The dev script still works: it imports the packaged builders."""
    r = subprocess.run(
        [sys.executable, SCRIPT, str(tmp_path)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert os.path.exists(os.path.join(str(tmp_path), "benign.gguf"))
    assert os.path.exists(os.path.join(str(tmp_path), "README.txt"))
    assert "wrote" in r.stdout
