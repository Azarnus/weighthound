"""HDF5 audit tests on handcrafted superblock skeletons (never loaded —
the audit parses bytes only)."""

from __future__ import annotations

import random

from weighthound.findings import Severity
from weighthound.h5_audit import audit_h5


def _checks(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_benign_h5_clean(fx):
    assert audit_h5(fx("benign.h5")) == []


def test_evil_url_h5(fx):
    findings = audit_h5(fx("evil_url.h5"))
    checks = _checks(findings)
    assert "HDF5-006" in checks
    sevs = {f.severity for f in checks["HDF5-006"]}
    assert Severity.HIGH in sevs  # curl ... | sh
    assert Severity.LOW in sevs   # URLs


def test_bad_superblock_version(fx):
    findings = audit_h5(fx("bad_h5_version.h5"))
    checks = _checks(findings)
    assert "HDF5-002" in checks
    assert checks["HDF5-002"][0].severity == Severity.HIGH


def test_truncated_superblock(fx):
    findings = audit_h5(fx("truncated_h5.h5"))
    checks = _checks(findings)
    assert "HDF5-001" in checks
    assert any("truncated" in f.title for f in checks["HDF5-001"])


def test_fake_h5_zero_sizes_medium(fx):
    """fake.h5 = signature + zeros: offset/length sizes of 0 are invalid."""
    findings = audit_h5(fx("fake.h5"))
    checks = _checks(findings)
    assert "HDF5-003" in checks
    assert all(f.severity == Severity.MEDIUM for f in checks["HDF5-003"])


def test_eof_beyond_file_medium(tmp_path):
    """Handcraft a v0 skeleton whose EOF address lies past the file."""
    p = tmp_path / "eoflie.h5"
    data = bytearray(open(_benign_path(), "rb").read())
    # EOF address lives at offset 24 + 2*8 = 40 (8 bytes, little endian)
    data[40:48] = (10**9).to_bytes(8, "little")
    p.write_bytes(bytes(data))
    findings = audit_h5(str(p))
    checks = _checks(findings)
    assert "HDF5-004" in checks
    assert any("beyond" in f.title for f in checks["HDF5-004"])


def _benign_path() -> str:
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "fixtures", "generated", "benign.h5")


def test_root_header_outside_file_high(tmp_path):
    p = tmp_path / "badroot.h5"
    data = bytearray(open(_benign_path(), "rb").read())
    # root object header address: v0 → offset 24 + 4*8 + 8 = 64
    data[64:72] = (10**9).to_bytes(8, "little")
    p.write_bytes(bytes(data))
    findings = audit_h5(str(p))
    checks = _checks(findings)
    assert "HDF5-005" in checks
    assert checks["HDF5-005"][0].severity == Severity.HIGH


def test_binary_blob_no_false_positive(tmp_path):
    """Random binary payload must not trip the string sweep (patterns run
    only inside printable runs ≥ 8 chars — stray `| sh` bytes in float or
    compressed data are not findings)."""
    import random

    src = open(_benign_path(), "rb").read()
    rnd = random.Random(42)
    payload = rnd.randbytes(4096)
    p = tmp_path / "binary.h5"
    p.write_bytes(src[:96] + payload)
    findings = audit_h5(str(p))
    assert findings == [], [f.title for f in findings]


def test_non_hdf5_ignored(fx):
    assert audit_h5(fx("benign.gguf")) == []
    assert audit_h5(fx("benign.pkl")) == []
    import tempfile, os
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(b"\x01\x02\x03")
        name = fh.name
    try:
        assert audit_h5(name) == []
    finally:
        os.unlink(name)
