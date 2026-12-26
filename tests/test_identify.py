"""Format identification tests (magic bytes, splits, hashing)."""

from __future__ import annotations

import hashlib
import os
import shutil

import pytest

from weighthound.identify import build_identity, collect_targets, detect_format


@pytest.mark.parametrize(
    ("fixture", "expected_fmt"),
    [
        ("benign.gguf", "gguf"),
        ("hostile_template.gguf", "gguf"),
        ("url_metadata.gguf", "gguf"),
        ("overflow_offsets.gguf", "gguf"),
        ("truncated.gguf", "gguf"),  # magic-based; structural parse is M02
        ("benign_model.bin", "pytorch-zip"),
        ("benign.pkl", "pickle"),
        ("rce.pkl", "pickle"),
        ("rce_nested.bin", "pytorch-zip"),
        ("benign.safetensors", "safetensors"),
        ("evil_meta.safetensors", "safetensors"),
        ("bad_offsets.safetensors", "safetensors"),
        ("fake.h5", "hdf5"),
        ("not_a_model.txt", None),
    ],
)
def test_detect_format(fx, fixture, expected_fmt):
    fmt, detail = detect_format(fx(fixture))
    assert fmt == expected_fmt, f"{fixture}: got {fmt} ({detail}), want {expected_fmt}"


def test_gguf_detail_has_version(fx):
    _, detail = detect_format(fx("benign.gguf"))
    assert "GGUF v3" in detail


def test_split_shard_detection(tmp_path, fx):
    dst = tmp_path / "some-model-00007-of-00033.gguf"
    shutil.copyfile(fx("benign.gguf"), dst)
    ident = build_identity(str(dst), hash_mode="off")
    assert ident.split == {"index": 7, "total": 33}
    assert "split shard 7/33" in ident.detail


def test_sha256_correct(fx):
    path = fx("benign.gguf")
    with open(path, "rb") as fh:
        want = hashlib.sha256(fh.read()).hexdigest()
    ident = build_identity(path, hash_mode="force")
    assert ident.sha256 == want


def test_hash_auto_skips_large(fx):
    # fixtures are all < 64 MiB → auto hashes them
    ident = build_identity(fx("benign.gguf"), hash_mode="auto")
    assert ident.sha256 is not None
    ident = build_identity(fx("benign.gguf"), hash_mode="off")
    assert ident.sha256 is None


def test_collect_targets_filters_and_dedupes(tmp_path, fx):
    # copy a few fixtures into a temp dir plus noise
    d = tmp_path / "store"
    d.mkdir()
    shutil.copyfile(fx("benign.gguf"), d / "a.gguf")
    shutil.copyfile(fx("benign.safetensors"), d / "b.safetensors")
    (d / "notes.txt").write_text("noise")
    (d / ".git").mkdir()
    (d / ".git" / "junk.gguf").write_bytes(b"GGUF")  # skipped dir
    targets = collect_targets([str(d)])
    names = sorted(os.path.basename(t) for t in targets)
    assert names == ["a.gguf", "b.safetensors"]
    # direct file paths pass through, duplicates collapse
    assert collect_targets([str(d / "a.gguf"), str(d / "a.gguf")]) == [str(d / "a.gguf")]