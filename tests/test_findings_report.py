"""Findings model + report contract tests."""

from __future__ import annotations

import json

from weighthound.findings import (
    FAIL_AT,
    Finding,
    ScanResult,
    Severity,
    exit_code_for,
    results_to_json,
    severity_counts,
)


def _f(sev: Severity, check="test.check") -> Finding:
    return Finding(check_id=check, severity=sev, title="t", file="x")


def test_severity_ordering():
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    assert FAIL_AT == Severity.MEDIUM


def test_exit_code_contract():
    assert exit_code_for([]) == 0
    assert exit_code_for([ScanResult("a", findings=[_f(Severity.INFO), _f(Severity.LOW)])]) == 0
    assert exit_code_for([ScanResult("a", findings=[_f(Severity.MEDIUM)])]) == 1
    assert exit_code_for([ScanResult("a", findings=[_f(Severity.CRITICAL)])]) == 1
    # error dominates findings
    assert exit_code_for([ScanResult("a", error="boom", findings=[_f(Severity.CRITICAL)])]) == 2


def test_severity_counts():
    results = [
        ScanResult("a", findings=[_f(Severity.HIGH), _f(Severity.INFO)]),
        ScanResult("b", error="x"),
    ]
    counts = severity_counts(results)
    assert counts["HIGH"] == 1 and counts["INFO"] == 1 and counts["ERROR"] == 1


def test_json_roundtrip():
    results = [ScanResult("a", identity={"format": "gguf"}, findings=[_f(Severity.HIGH)])]
    report = results_to_json(results, "0.0.1-test")
    text = json.dumps(report)  # must be serializable
    back = json.loads(text)
    assert back["tool"] == "weighthound"
    assert back["summary"]["files_scanned"] == 1
    assert back["summary"]["exit_code"] == 1
    f0 = back["files"][0]["findings"][0]
    assert f0["severity"] == "HIGH" and f0["severity_value"] == 3
    assert back["contract"]["never_executes_models"] is True