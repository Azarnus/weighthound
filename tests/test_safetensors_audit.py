"""Safetensors header audit tests."""

from __future__ import annotations

import json
import struct

from weighthound.findings import Severity
from weighthound.safetensors_audit import audit_safetensors


def _checks(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_benign_clean(fx):
    assert audit_safetensors(fx("benign.safetensors")) == []


def test_evil_metadata_low(fx):
    findings = audit_safetensors(fx("evil_meta.safetensors"))
    checks = _checks(findings)
    assert "ST-004" in checks
    assert all(f.severity == Severity.LOW for f in checks["ST-004"])


def test_bad_offsets_high(fx):
    findings = audit_safetensors(fx("bad_offsets.safetensors"))
    checks = _checks(findings)
    assert "ST-002" in checks
    assert any(f.severity == Severity.HIGH and "beyond end" in f.title
               for f in checks["ST-002"])


def test_broken_header_high(fx):
    findings = audit_safetensors(fx("broken_header.safetensors"))
    checks = _checks(findings)
    assert "ST-001" in checks
    assert checks["ST-001"][0].severity == Severity.HIGH


def test_non_safetensors_ignored(fx):
    assert audit_safetensors(fx("benign.gguf")) == []
    assert audit_safetensors(fx("benign.pkl")) == []


def _write_st(path, header: dict, data: bytes = b"\x00" * 16) -> str:
    h = json.dumps(header).encode()
    with open(path, "wb") as fh:
        fh.write(struct.pack("<Q", len(h)) + h + data)
    return str(path)


def test_true_overlap_medium(tmp_path):
    p = _write_st(
        tmp_path / "overlap.safetensors",
        {
            "a": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]},
            "b": {"dtype": "F32", "shape": [4], "data_offsets": [8, 24]},
        },
        data=b"\x00" * 24,
    )
    findings = audit_safetensors(p)
    assert any(f.severity == Severity.MEDIUM and "overlap" in f.title.lower()
               for f in findings), findings


def test_shuffled_layout_no_false_overlap(tmp_path):
    """Out-of-order but disjoint offsets are legal — must stay clean."""
    p = _write_st(
        tmp_path / "shuffled.safetensors",
        {
            "a": {"dtype": "F32", "shape": [4], "data_offsets": [16, 32]},
            "b": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]},
        },
        data=b"\x00" * 32,
    )
    assert audit_safetensors(p) == []


def test_unknown_dtype_low(tmp_path):
    p = _write_st(
        tmp_path / "weird_dtype.safetensors",
        {"a": {"dtype": "Q4_K", "shape": [4], "data_offsets": [0, 16]}},
    )
    findings = audit_safetensors(p)
    assert any(f.check_id == "ST-003" and f.severity == Severity.LOW for f in findings)