"""Registry consistency (M09): every check the audits can emit must have
a rationale entry, and every entry must be complete.

This is the guard against drift: if someone adds `check_id="XX-999"` to an
audit module without documenting it in checks_meta.py, the suite fails here
— so reports and `weighthound explain` can never silently lack an answer.
"""

from __future__ import annotations

import re
from pathlib import Path

from weighthound.checks_meta import CHECKS, REPORT_LIMITS, SEVERITY_LEGEND

_SRC = Path(__file__).resolve().parents[1] / "src" / "weighthound"
# registry-style check ids only: "GGUF-001" or f"...{...}" crash markers are
# deliberately excluded (they are not registry checks).
_ID_RE = re.compile(r'check_id=f?"([A-Z]+-[0-9]{3})"')


def _emitted_check_ids() -> set[str]:
    emitted: set[str] = set()
    for py in sorted(_SRC.glob("*.py")):
        if py.name == "checks_meta.py":
            continue
        emitted.update(_ID_RE.findall(py.read_text(encoding="utf-8")))
    return emitted


def test_every_emitted_check_has_rationale():
    emitted = _emitted_check_ids()
    assert emitted, "no check ids found in source — regex or layout changed?"
    missing = emitted - set(CHECKS)
    assert not missing, f"checks without rationale (add to checks_meta.py): {sorted(missing)}"


def test_registry_covers_all_families():
    families = {m.family for m in CHECKS.values()}
    assert families == {"GGUF", "pickle", "safetensors", "ONNX", "HDF5",
                        "ollama", "hf-repo", "python", "template"}


def test_expected_check_count():
    # 10 GGUF + 4 pickle + 7 safetensors + 6 ONNX + 6 HDF5 + 4 OV + 5 REPO
    # + 8 PY + 4 TPL
    assert len(CHECKS) == 54


def test_meta_fields_complete_and_consistent():
    for cid, meta in CHECKS.items():
        assert meta.check_id == cid, f"{cid}: id mismatch"
        assert len(meta.name) >= 3, cid
        assert len(meta.what) >= 20, f"{cid}: 'what' too short to be useful"
        assert len(meta.why) >= 40, f"{cid}: 'why' too short to be useful"
        assert meta.family in {"GGUF", "pickle", "safetensors", "ONNX", "HDF5",
                               "ollama", "hf-repo", "python", "template"}


def test_legend_covers_all_severities():
    tiers = {t for t, _ in SEVERITY_LEGEND}
    assert tiers == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    # legend order is most-severe first (report rendering depends on it)
    assert [t for t, _ in SEVERITY_LEGEND] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def test_report_limits_mention_the_core_honesty_points():
    joined = " ".join(REPORT_LIMITS).lower()
    assert "not a certification" in joined
    assert "sleeper agents" in joined or "behavioral backdoors" in joined
    assert "deterministic" in joined
    assert "zip containers" in joined  # the MLX .npz identification-only gap