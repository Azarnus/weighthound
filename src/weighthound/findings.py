"""Findings model: severities, findings, scan results.

Severity ladder and the exit-code contract:
  - exit 2 : tool error (a file could not be scanned at all)
  - exit 1 : at least one finding with severity >= FAIL_AT (MEDIUM)
  - exit 0 : clean (only INFO/LOW/MEDIUM-exempt observations, or nothing)
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


#: Findings at or above this severity make the scan exit non-zero.
FAIL_AT = Severity.MEDIUM


@dataclass(frozen=True)
class Finding:
    """One observation about one file."""

    check_id: str
    severity: Severity
    title: str
    detail: str = ""
    file: str = ""
    evidence: dict = field(default_factory=dict, compare=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["severity_value"] = int(self.severity)
        return d


@dataclass
class ScanResult:
    """Everything weighthound knows about one scanned file."""

    path: str
    identity: dict[str, Any] | None = None
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None  # set when the file could not be scanned at all

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "identity": self.identity,
            "error": self.error,
            "findings": [f.to_dict() for f in self.findings],
        }


def severity_counts(results: list[ScanResult]) -> dict[str, int]:
    counts = {s.name: 0 for s in Severity}
    for r in results:
        if r.error is not None:
            counts["ERROR"] = counts.get("ERROR", 0) + 1
        for f in r.findings:
            counts[f.severity.name] += 1
    return counts


def exit_code_for(results: list[ScanResult]) -> int:
    """ClamAV-style contract: 2 error, 1 findings >= FAIL_AT, 0 clean."""
    if any(r.error is not None for r in results):
        return 2
    if any(f.severity >= FAIL_AT for r in results for f in r.findings):
        return 1
    return 0


def results_to_json(results: list[ScanResult], tool_version: str) -> dict[str, Any]:
    import datetime

    return {
        "tool": "weighthound",
        "tool_version": tool_version,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "contract": {
            "exit_codes": {"0": "clean", "1": f"findings >= {FAIL_AT.name}", "2": "scan error"},
            "never_executes_models": True,
        },
        "summary": {
            "files_scanned": len(results),
            "severity_counts": severity_counts(results),
            "exit_code": exit_code_for(results),
        },
        "files": [r.to_dict() for r in results],
    }


def dump_json(obj: dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")