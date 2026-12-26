"""GGUF audit tests: each fixture must produce exactly the expected class."""

from __future__ import annotations

from weighthound.gguf_audit import audit_gguf, scan_jinja_template
from weighthound.findings import Severity


def _checks(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_benign_clean(fx):
    findings = audit_gguf(fx("benign.gguf"))
    assert findings == [], f"benign fixture raised: {[f.title for f in findings]}"


def test_array_kv_clean(fx):
    assert audit_gguf(fx("array_kv.gguf")) == []


def test_vocab_tables_not_scanned(fx):
    """Regression (real qwen3-vl blob, 2026-12-26): BPE merges/tokens contain
    'curl s', URLs etc. as pure vocabulary data — must NOT raise GGUF-008."""
    findings = audit_gguf(fx("vocab_tokens.gguf"))
    assert findings == [], f"vocab fixture raised: {[f.title for f in findings]}"


def test_hostile_template_flags_high(fx):
    findings = audit_gguf(fx("hostile_template.gguf"))
    checks = _checks(findings)
    assert "GGUF-007" in checks, "SSTI check did not fire"
    sev = {f.severity for f in checks["GGUF-007"]}
    assert Severity.HIGH in sev
    titles = " ".join(f.title for f in checks["GGUF-007"])
    assert "__globals__" in titles or "dunder" in titles


def test_hostile_template_scan_unit():
    evil = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
    findings = scan_jinja_template(evil)
    assert any(f.severity >= Severity.HIGH for f in findings)
    benign = "{{- bos_token -}}\n{{- 'Hello' -}}\n{%- for m in messages %}{{ m.content }}{%- endfor -%}"
    assert scan_jinja_template(benign) == []


def test_url_metadata_low(fx):
    findings = audit_gguf(fx("url_metadata.gguf"))
    checks = _checks(findings)
    assert "GGUF-008" in checks
    assert all(f.severity == Severity.LOW for f in checks["GGUF-008"])


def test_curlsh_metadata_high(fx):
    findings = audit_gguf(fx("curlsh_metadata.gguf"))
    checks = _checks(findings)
    assert "GGUF-008" in checks
    assert any(f.severity >= Severity.HIGH for f in checks["GGUF-008"])


def test_overflow_offsets_high(fx):
    findings = audit_gguf(fx("overflow_offsets.gguf"))
    checks = _checks(findings)
    assert "GGUF-003" in checks, "offset-beyond-file check did not fire"
    assert all(f.severity >= Severity.HIGH for f in checks["GGUF-003"])


def test_truncated_high(fx):
    findings = audit_gguf(fx("truncated.gguf"))
    checks = _checks(findings)
    assert "GGUF-001" in checks
    assert checks["GGUF-001"][0].severity == Severity.HIGH


def test_non_gguf_file_ignored(fx):
    """audit_gguf must no-op on files that are not GGUF (scan calls all audits)."""
    assert audit_gguf(fx("benign.safetensors")) == []
    assert audit_gguf(fx("benign.pkl")) == []


def test_split_later_shard_standard_is_clean(fx, tmp_path):
    """Regression (real 33-shard quant, 2026-12-26): a non-first shard with
    only split.* marker KV keys and no architecture must be CLEAN."""
    import shutil

    from weighthound.identify import build_identity

    dst = tmp_path / "m-00002-of-00033.gguf"
    shutil.copyfile(fx("split_shard2_clean.gguf"), dst)
    ident = build_identity(str(dst), hash_mode="off")
    assert audit_gguf(str(dst), ident) == []


def test_split_later_shard_extra_kv_is_info(fx, tmp_path):
    import shutil

    from weighthound.identify import build_identity

    dst = tmp_path / "m-00002-of-00033.gguf"
    shutil.copyfile(fx("split_shard2_extra.gguf"), dst)
    ident = build_identity(str(dst), hash_mode="off")
    findings = audit_gguf(str(dst), ident)
    assert len(findings) == 1
    assert findings[0].check_id == "GGUF-006"
    assert findings[0].severity == Severity.INFO
    assert "description" in findings[0].detail