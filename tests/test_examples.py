"""examples/ contract (mission 11, phase A).

The committed reports are a contract, and this test enforces it:

- detections/ is regenerated from the current code + fixtures via
  scripts/make_examples.generate_detections() and diffed BYTE-FOR-BYTE
  (dates + temp paths normalized inside the script). If a check's
  wording, severity, or a fixture's bytes change, this test fails until
  the maintainer regenerates — the determinism guarantee is checked,
  not claimed.
- MANIFEST.json must list exactly the committed reports, and every
  report must match its MANIFEST entry (exit code, fired check ids;
  benign: clean verdict + pinned revision + file list).

The benign section needs network to regenerate; its contract is
verified structurally here (offline).
"""

from __future__ import annotations

import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")

_spec = importlib.util.spec_from_file_location(
    "make_examples", os.path.join(ROOT, "scripts", "make_examples.py")
)
make_examples = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(make_examples)


def _read(rel: str) -> str:
    with open(os.path.join(EXAMPLES, rel), encoding="utf-8") as fh:
        return fh.read()


def _manifest() -> dict:
    return json.loads(_read("MANIFEST.json"))


def test_detections_reproduce_byte_identical():
    regenerated = make_examples.generate_detections()
    stems = [os.path.splitext(n)[0] for n in make_examples.DETECTIONS]
    expected = {f"detections/{s}.report.{ext}" for s in stems for ext in ("json", "md")}
    assert set(regenerated) == expected
    for rel, content in sorted(regenerated.items()):
        assert _read(rel) == content, (
            f"{rel} drifted from the committed example — regenerate with: "
            "python scripts/make_examples.py"
        )


def test_json_normalizer_handles_windows_paths_on_any_os():
    """Defect C5 regression: Windows reports store backslashes (JSON-
    escaped in raw text); the normalizer must strip temp prefixes on ANY
    host OS — parse-first + separator-aware. The old raw-text/os.sep
    version never matched on Windows and CI failed all 4 windows legs
    (eeafd0b..b5ad522 runs)."""
    win_prefix = "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\weighthound-examples-abc\\fixtures"
    doc = {
        "generated_at": "2026-12-30T00:00:00+00:00",
        "files": [{
            "path": win_prefix + "\\rce.pkl",
            "identity": {"path": win_prefix + "\\rce.pkl"},
            "findings": [{"file": win_prefix + "\\rce.pkl"}],
        }],
    }
    out = make_examples.normalize_report_json(json.dumps(doc), [(win_prefix, "fixtures/")])
    parsed = json.loads(out)
    f = parsed["files"][0]
    assert f["path"] == "fixtures/rce.pkl"
    assert f["identity"]["path"] == "fixtures/rce.pkl"
    assert f["findings"][0]["file"] == "fixtures/rce.pkl"
    assert parsed["generated_at"] == "<normalized>"
    assert out.endswith("}\n")
    # posix prefixes strip identically (the committed examples' shape)
    posix_prefix = "/tmp/weighthound-examples-xyz/fixtures"
    doc2 = {"generated_at": "x", "files": [{"path": posix_prefix + "/rce.pkl"}]}
    out2 = make_examples.normalize_report_json(json.dumps(doc2), [(posix_prefix, "fixtures/")])
    assert json.loads(out2)["files"][0]["path"] == "fixtures/rce.pkl"


def test_manifest_lists_exactly_the_committed_reports():
    m = _manifest()
    listed = {e["report_json"] for e in m["benign"]} | {e["report_md"] for e in m["benign"]}
    listed |= {e["report_json"] for e in m["detections"].values()}
    listed |= {e["report_md"] for e in m["detections"].values()}
    on_disk = set()
    for sub in ("benign", "detections"):
        d = os.path.join(EXAMPLES, sub)
        on_disk |= {f"{sub}/{f}" for f in os.listdir(d)}
    assert on_disk == listed, f"manifest/reports mismatch: {on_disk ^ listed}"


def test_benign_reports_are_clean_and_pinned():
    m = _manifest()
    assert m["benign"], "no benign examples committed"
    for entry in m["benign"]:
        doc = json.loads(_read(entry["report_json"]))
        # the committed verdict must be clean — non-clean repos are never shipped
        assert doc["summary"]["exit_code"] == 0, entry["repo"]
        assert not doc["summary"]["severity_counts"].get("CRITICAL")
        assert not doc["summary"]["severity_counts"].get("HIGH")
        assert not doc["summary"]["severity_counts"].get("MEDIUM")
        # pinned revision == the revision actually scanned
        assert doc["repo_summary"]["revision"] == entry["pinned_revision"]
        assert doc["repo_summary"]["repo"] == entry["repo"]
        # file list consistency
        assert {f["path"] for f in doc["files"]} == {f["path"] for f in entry["files"]}
        assert len(entry["pinned_revision"]) == 40, "commit sha must be pinned in full"


def test_detection_reports_match_manifest():
    m = _manifest()
    for stem, entry in m["detections"].items():
        doc = json.loads(_read(entry["report_json"]))
        assert doc["summary"]["exit_code"] == entry["exit_code"], stem
        fired = {f["check_id"] for fl in doc["files"] for f in fl["findings"]}
        assert fired == set(entry["check_ids"]), stem
        # a detection example must actually fire at least one check
        assert fired, f"{stem}: no findings — not a detection example"
        # the fixture name matches the stem
        assert entry["fixture"].startswith(stem)
