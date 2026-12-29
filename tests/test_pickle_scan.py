"""Pickle static-scan tests. Fixtures are created, NEVER unpickled — the
tests only call audit_pickle(), which walks opcodes via pickletools."""

from __future__ import annotations

import pytest

from weighthound.findings import Severity
from weighthound.pickle_scan import _judge_global, audit_pickle


def _checks(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_benign_pickle_clean(fx):
    assert audit_pickle(fx("benign.pkl")) == []


def test_benign_torch_zip_clean(fx):
    assert audit_pickle(fx("benign_model.bin")) == []


def test_rce_pickle_critical(fx):
    findings = audit_pickle(fx("rce.pkl"))
    checks = _checks(findings)
    assert "PICKLE-001" in checks
    crit = [f for f in checks["PICKLE-001"] if f.severity == Severity.CRITICAL]
    assert crit, f"expected CRITICAL, got {[f.title for f in findings]}"
    # os.system pickles as posix.system — the alias must be caught
    assert any(f.evidence.get("name") == "system" for f in crit)


def test_rce_proto2_legacy_global(fx):
    """Protocol ≤2 GLOBAL carries 'module name' as one operand (real
    tiny-distilbert lesson) — the legacy path must resolve it too."""
    findings = audit_pickle(fx("rce_proto2.pkl"))
    crit = [f for f in findings if f.severity == Severity.CRITICAL]
    assert crit, f"legacy GLOBAL payload missed: {[f.title for f in findings]}"
    # the fixture embeds the HOST's os.system reference: posix on Linux,
    # nt on Windows (first cross-platform CI run, 2026-12-29) — all are
    # CRITICAL aliases of the same execution primitive
    assert any(
        f.evidence.get("module") in ("posix", "os", "nt") and f.evidence.get("name") == "system"
        for f in crit
    )


def test_rce_nested_globals(fx):
    findings = audit_pickle(fx("rce_nested.bin"))
    crit = [f for f in findings if f.severity == Severity.CRITICAL]
    mods = {(f.evidence.get("module"), f.evidence.get("name")) for f in crit}
    # the os.system alias is host-dependent (posix Linux / nt Windows)
    assert any(m in ("posix", "os", "nt") and n == "system" for m, n in mods), mods
    assert ("builtins", "eval") in mods


def test_dangerous_system_aliases_host_independent():
    """C3 regression (first cross-platform CI run, 2026-12-29): the verdict
    on a pickle must not depend on the scanning host. os.system pickles as
    posix.system on Linux and nt.system on Windows — every alias (plus the
    nt exec-prefixes) must be CRITICAL on every host."""
    for mod in ("os", "posix", "nt"):
        findings = _judge_global(mod, "system", "x.pkl", 0)
        assert findings, f"{mod}.system not flagged"
        assert findings[0].severity == Severity.CRITICAL, (
            f"{mod}.system scored {findings[0].severity}, expected CRITICAL")
    findings = _judge_global("nt", "spawnl", "x.pkl", 0)
    assert findings and findings[0].severity == Severity.CRITICAL, "nt.spawnl missed"


def test_nested_pickle_stream_detected(fx):
    findings = audit_pickle(fx("nested_pickle.bin"))
    checks = _checks(findings)
    assert "PICKLE-002" in checks, "nested-pickle detection did not fire"
    assert any(f.severity == Severity.LOW for f in checks["PICKLE-002"])
    # the inner payload must still be caught
    assert any(f.severity == Severity.CRITICAL for f in findings)


def test_unusual_global_is_info_only(fx):
    findings = audit_pickle(fx("weird_global.pkl"))
    assert len(findings) == 1
    assert findings[0].check_id == "PICKLE-001"
    assert findings[0].severity == Severity.INFO
    assert "math.sqrt" in findings[0].title


def test_non_pickle_files_ignored(fx):
    assert audit_pickle(fx("benign.gguf")) == []
    assert audit_pickle(fx("benign.safetensors")) == []
    assert audit_pickle(fx("not_a_model.txt")) == []


def test_concatenated_streams_all_scanned(fx):
    """Regression (real tiny-distilbert file, 2026-12-26): payload hidden in
    a stream AFTER a benign one must still be caught."""
    findings = audit_pickle(fx("multi_stream.pkl"))
    crit = [f for f in findings if f.severity == Severity.CRITICAL]
    assert crit, f"payload in stream 2 missed: {[f.title for f in findings]}"
    assert any(f.evidence.get("name") == "system" for f in crit)


def test_entry_size_cap(fx, monkeypatch):
    """Zip-bomb guard: entries above the cap are refused, not read."""
    import weighthound.pickle_scan as ps

    monkeypatch.setattr(ps, "MAX_PICKLE_ENTRY", 10)
    findings = audit_pickle(fx("benign_model.bin"))
    checks = _checks(findings)
    assert "PICKLE-004" in checks
    assert any("too large" in f.title for f in checks["PICKLE-004"])