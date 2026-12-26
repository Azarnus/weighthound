"""ONNX audit tests. Fixtures are handcrafted protobuf bytes — never
loaded into onnxruntime, never executed; the audit only walks the wire
format."""

from __future__ import annotations

from weighthound.findings import Severity
from weighthound.onnx_audit import audit_onnx


def _checks(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_tiny_onnx_clean(fx):
    assert audit_onnx(fx("tiny.onnx")) == []


def test_truncated_onnx_high(fx):
    findings = audit_onnx(fx("onnx_truncated.onnx"))
    checks = _checks(findings)
    assert "ONNX-003" in checks
    assert all(f.severity == Severity.HIGH for f in checks["ONNX-003"])


def test_evil_metadata(fx):
    findings = audit_onnx(fx("onnx_evil_meta.onnx"))
    checks = _checks(findings)
    assert "ONNX-004" in checks
    sevs = {f.severity for f in checks["ONNX-004"]}
    assert Severity.HIGH in sevs  # curl ... | sh
    assert Severity.LOW in sevs   # the URLs


def test_badorver_medium_and_info(fx):
    findings = audit_onnx(fx("onnx_badorver.onnx"))
    checks = _checks(findings)
    assert "ONNX-002" in checks
    assert all(f.severity == Severity.MEDIUM for f in checks["ONNX-002"])
    assert len(checks["ONNX-002"]) == 2  # ir_version + opset version
    assert "ONNX-005" in checks
    assert all(f.severity == Severity.INFO for f in checks["ONNX-005"])


def test_not_protobuf_high(tmp_path):
    p = tmp_path / "fake.onnx"
    p.write_bytes(b"\xff\xff\xff\xff\xfe" * 8)
    findings = audit_onnx(str(p))
    checks = _checks(findings)
    assert "ONNX-001" in checks
    assert checks["ONNX-001"][0].severity == Severity.HIGH


def test_empty_onnx_high(tmp_path):
    p = tmp_path / "empty.onnx"
    p.write_bytes(b"")
    findings = audit_onnx(str(p))
    assert findings and findings[0].check_id == "ONNX-001"


def test_group_wire_type_rejected(tmp_path):
    # field 1, wire type 3 (deprecated group start) — invalid for ONNX
    p = tmp_path / "group.onnx"
    p.write_bytes(bytes([0x0B, 0x00]))
    findings = audit_onnx(str(p))
    checks = _checks(findings)
    assert "ONNX-001" in checks


def test_non_onnx_ignored(fx):
    assert audit_onnx(fx("benign.gguf")) == []
    assert audit_onnx(fx("benign.pkl")) == []
    # a non-.onnx file with random bytes must be ignored
    import tempfile, os
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(b"\x01\x02\x03")
        name = fh.name
    try:
        assert audit_onnx(name) == []
    finally:
        os.unlink(name)
