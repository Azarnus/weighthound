"""Ollama store verification tests on a synthetic fake store (tmp_path)."""

from __future__ import annotations

import hashlib
import json

import pytest

from weighthound.findings import Severity, exit_code_for
from weighthound.ollama_verify import verify_store

MODEL_BYTES = b"fake model weights " * 100
LICENSE_BYTES = b"MIT License\n"


def make_store(tmp_path, *, tamper=False, missing=False, size_lie=False,
               orphan=False, broken_manifest=False):
    store = tmp_path / "store"
    (store / "blobs").mkdir(parents=True)
    mdir = store / "manifests" / "registry.ollama.ai" / "library" / "testmodel"
    mdir.mkdir(parents=True)

    model_digest = hashlib.sha256(MODEL_BYTES).hexdigest()
    lic_digest = hashlib.sha256(LICENSE_BYTES).hexdigest()

    blob_content = bytearray(MODEL_BYTES)
    if tamper:
        blob_content[7] ^= 0xFF  # same size, different bytes → hash mismatch only
    (store / "blobs" / f"sha256-{model_digest}").write_bytes(bytes(blob_content))
    (store / "blobs" / f"sha256-{lic_digest}").write_bytes(LICENSE_BYTES)
    if missing:
        (store / "blobs" / f"sha256-{model_digest}").unlink()
    if orphan:
        (store / "blobs" / ("sha256-" + "0" * 64)).write_bytes(b"orphan")

    manifest = {
        "schemaVersion": 2,
        "layers": [
            {"mediaType": "application/vnd.ollama.image.model",
             "digest": f"sha256:{model_digest}",
             "size": len(MODEL_BYTES) + (1000 if size_lie else 0)},
            {"mediaType": "application/vnd.ollama.image.license",
             "digest": f"sha256:{lic_digest}", "size": len(LICENSE_BYTES)},
        ],
    }
    text = "{not json" if broken_manifest else json.dumps(manifest)
    (mdir / "latest").write_text(text, encoding="utf-8")
    return str(store)


def test_clean_store(tmp_path):
    results, summary = verify_store(make_store(tmp_path))
    assert all(not r.findings for r in results), [f.title for r in results for f in r.findings]
    assert exit_code_for(results) == 0
    assert summary.models_checked == 1
    assert summary.layers_checked == 2
    assert summary.blobs_orphaned == 0


def test_tampered_blob_critical(tmp_path):
    results, _ = verify_store(make_store(tmp_path, tamper=True))
    crit = [f for r in results for f in r.findings if f.severity == Severity.CRITICAL]
    assert crit and crit[0].check_id == "OV-003"
    assert "tampering" in crit[0].title.lower()
    assert exit_code_for(results) == 1


def test_missing_blob_high(tmp_path):
    results, _ = verify_store(make_store(tmp_path, missing=True))
    highs = [f for r in results for f in r.findings if f.check_id == "OV-001"]
    assert highs and highs[0].severity == Severity.HIGH
    assert exit_code_for(results) == 1


def test_size_lie_high(tmp_path):
    results, _ = verify_store(make_store(tmp_path, size_lie=True))
    highs = [f for r in results for f in r.findings if f.check_id == "OV-002"]
    assert highs and highs[0].severity == Severity.HIGH


def test_orphan_blob_informational(tmp_path):
    results, summary = verify_store(make_store(tmp_path, orphan=True))
    assert summary.blobs_orphaned == 1
    assert all(not r.findings for r in results)  # orphans don't accuse anyone


def test_broken_manifest(tmp_path):
    results, _ = verify_store(make_store(tmp_path, broken_manifest=True))
    meds = [f for r in results for f in r.findings if f.check_id == "OV-004"]
    assert meds and meds[0].severity == Severity.MEDIUM


def test_model_filter(tmp_path):
    store = make_store(tmp_path)
    results, summary = verify_store(store, only="testmodel")
    assert summary.models_checked == 1
    results, summary = verify_store(store, only="othermodel:tag")
    assert summary.models_checked == 0


def test_missing_store_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        verify_store(str(tmp_path / "nope"))


def test_cli_ollama_verify(tmp_path, capsys):
    from weighthound import cli

    store = make_store(tmp_path, tamper=True)
    out_json = str(tmp_path / "ov.json")
    rc = cli.main(["ollama-verify", "--store", store, "--out", out_json, "-q"])
    assert rc == 1
    report = json.loads(open(out_json, encoding="utf-8").read())
    assert report["command"] == "ollama-verify"
    assert report["store_summary"]["layers_checked"] == 2
    assert any(
        f["severity"] == "CRITICAL"
        for f in report["files"][0]["findings"]
    )