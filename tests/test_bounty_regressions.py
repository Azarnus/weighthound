"""Regressions for the 2026-12-28 pre-release bug bounty (M10).

Each test pins one defect found by scripts/fuzz_bounty.py plus manual review
of the hostile-input surface:

  B1 — a planted FIFO named like a model hung the whole directory scan
       (open() on a FIFO with no writer blocks forever).
  B2 — hitting the pickle nesting depth cap silently truncated coverage:
       pickles nested deeper than the cap vanished without any report.
  B3 — a zip with an unknown extract version raises NotImplementedError
       from zipfile (neither BadZipFile nor OSError), which escaped
       identify and ABORTED the entire scan (rc=2, remaining files
       unaudited).
  E  — hf_repo._safe_dest must reject traversal / absolute repo paths.
"""

from __future__ import annotations

import io
import os
import pickle
import shutil
import struct
import zipfile

import pytest

from weighthound.cli import _scan_file
from weighthound.findings import Severity
from weighthound.identify import collect_targets, detect_format
from weighthound.pickle_scan import audit_pickle


# --- B1: a planted FIFO must never be opened ---------------------------------

@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo (POSIX)")
def test_fifo_named_like_model_is_skipped(tmp_path):
    os.mkfifo(str(tmp_path / "planted.gguf"))
    assert collect_targets([str(tmp_path)]) == []


# --- B2: hitting the nesting depth cap must be reported, never silent ---------

def test_depth_cap_is_reported_not_silent(tmp_path):
    blob = pickle.dumps(b"payload")
    for _ in range(5):  # 6-level nest; the cap fires at depth 3
        blob = pickle.dumps(blob)
    p = tmp_path / "deep.pkl"
    p.write_bytes(blob)

    findings = audit_pickle(str(p))
    assert [f.check_id for f in findings].count("PICKLE-002") >= 3
    cap_notes = [
        f for f in findings
        if f.check_id == "PICKLE-002"
        and f.severity == Severity.INFO
        and "depth cap" in f.title + f.detail
    ]
    assert cap_notes, "a depth-cap hit must produce a visible INFO note, never silence"


# --- B3: unknown zip extract version must not escape identify/scan -----------

def _weird_version_zip(dirpath, name: str) -> str:
    """A real zip whose 'version needed to extract' fields say 14.8.

    Python's zipfile raises NotImplementedError for extract versions it
    does not know — an exception that is NEITHER BadZipFile NOR OSError,
    which is exactly how it escaped the old guards (bounty B3).
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("data.pkl", b"\x80\x02}q\x00.")
    data = bytearray(buf.getvalue())
    for sig, off in ((b"PK\x03\x04", 4), (b"PK\x01\x02", 6)):  # version fields
        i = data.find(sig)
        while i != -1:
            data[i + off:i + off + 2] = struct.pack("<H", 148)  # 14.8
            i = data.find(sig, i + 4)
    p = os.path.join(str(dirpath), name)
    with open(p, "wb") as fh:
        fh.write(bytes(data))
    return p


def test_weird_zip_version_does_not_escape_identify(tmp_path):
    p = _weird_version_zip(tmp_path, "weird.bin")
    # Must not raise. On Pythons that refuse the version the file is
    # labelled unreadable; on lenient ones it stays a zip — both fine.
    fmt, detail = detect_format(p)
    assert fmt in (None, "pytorch-zip", "zip")
    if fmt is None:
        assert "unreadable" in detail


def test_scan_covers_every_file_past_a_hostile_zip(tmp_path, fx):
    # `fx` triggers conftest's fixture generation — a raw path would fail
    # on a fresh checkout (defect C1, 2026-12-29: the first real CI run
    # caught this; the dev machine always had the generated files)
    _weird_version_zip(tmp_path, "weird.bin")
    shutil.copy(fx("benign.gguf"), str(tmp_path / "good.gguf"))

    results = [_scan_file(p, "off") for p in collect_targets([str(tmp_path)])]
    # the abort bug returned NOTHING (top-level rc=2); every file must be covered
    assert len(results) == 2
    by_name = {os.path.basename(r.path): r for r in results}
    assert by_name["weird.bin"].findings or by_name["weird.bin"].error
    assert by_name["good.gguf"].error is None
    assert by_name["good.gguf"].identity is not None


# --- E: hf_repo path safety ---------------------------------------------------

def test_safe_dest_rejects_traversal(tmp_path):
    from weighthound.hf_repo import RepoError, _safe_dest

    base = tmp_path / "dest"
    base.mkdir()
    hostile = [
        "../../etc/passwd", "/etc/passwd", "C:\\Windows\\system32\\x",
        "a/../../../../etc/shadow", "..\\..\\windows\\x", "./../../x",
    ]
    for name in hostile:
        with pytest.raises(RepoError):
            _safe_dest(str(base), name)

    good = _safe_dest(str(base), "models/llama-3.gguf")
    assert good.startswith(os.path.realpath(str(base)) + os.sep)