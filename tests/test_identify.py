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
        # mission 14 text surfaces
        ("benign_modeling.py", "python"),
        ("py_dropper.py", "python"),
        ("evil_template.template", "template"),
        ("Modelfile_evil", "template"),
        ("Modelfile_benign", "template"),
        ("not_a_model.txt", None),
    ],
)
def test_detect_format(fx, fixture, expected_fmt):
    fmt, detail = detect_format(fx(fixture))
    assert fmt == expected_fmt, f"{fixture}: got {fmt} ({detail}), want {expected_fmt}"


def test_magic_beats_extension(tmp_path):
    """A binary wearing a .py name stays whatever it is (magic-first)."""
    p = tmp_path / "sneaky.py"
    p.write_bytes(b"GGUF" + b"\x00" * 60)
    fmt, _ = detect_format(str(p))
    assert fmt == "gguf"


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


def test_plain_zip_is_not_pytorch_zip(tmp_path):
    """D1 regression (2026-12-28): a zip with no pickle entries must be
    'zip' — the old substring test `"pickle" in detail` matched the phrase
    'no pickle' and mislabelled every readable zip as 'pytorch-zip'."""
    import zipfile

    p = tmp_path / "plain.zip"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("hello.txt", "not a model")
    fmt, detail = detect_format(str(p))
    assert fmt == "zip"
    assert "no pickle" in detail


def test_mlx_style_npz_identified_as_zip(tmp_path):
    """MLX (Apple Silicon) weights ship as safetensors or .npz (zip of .npy
    members). npz → identified as zip (no deep audit yet); it carries no
    pickle, so it must never be labelled pytorch-zip."""
    import zipfile

    p = tmp_path / "weights.npz"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("model_layers_0_weight.npy", b"\x93NUMPY\x01\x00fake")
        zf.writestr("model_layers_0_scales.npy", b"\x93NUMPY\x01\x00fake")
    fmt, detail = detect_format(str(p))
    assert fmt == "zip"


def test_bare_npy_magic(tmp_path):
    """A bare .npy (MLX single-array weights) is identified by its magic,
    not left 'unrecognized'. Bytes are never parsed, only the magic read."""
    p = tmp_path / "weights.npy"
    p.write_bytes(b"\x93NUMPY\x01\x00" + b"\x00" * 32)
    fmt, detail = detect_format(str(p))
    assert fmt == "npy"
    assert "MLX" in detail


def test_npz_collected_by_dir_scan(tmp_path):
    """Dir scans now see MLX weight containers instead of silently skipping
    them (identification only — no deep audit module for zip/npy yet)."""
    import zipfile

    d = tmp_path / "mlx-model"
    d.mkdir()
    with zipfile.ZipFile(d / "weights.npz", "w") as zf:
        zf.writestr("w.npy", b"\x93NUMPY")
    targets = collect_targets([str(d)])
    assert [os.path.basename(t) for t in targets] == ["weights.npz"]


def test_collect_targets_filters_and_dedupes(tmp_path, fx):
    # copy a few fixtures into a temp dir plus noise
    d = tmp_path / "store"
    d.mkdir()
    shutil.copyfile(fx("benign.gguf"), d / "a.gguf")
    shutil.copyfile(fx("benign.safetensors"), d / "b.safetensors")
    (d / "notes.txt").write_text("noise", encoding="utf-8")
    (d / ".git").mkdir()
    (d / ".git" / "junk.gguf").write_bytes(b"GGUF")  # skipped dir
    targets = collect_targets([str(d)])
    names = sorted(os.path.basename(t) for t in targets)
    assert names == ["a.gguf", "b.safetensors"]


def test_collect_targets_includes_text_surfaces(tmp_path, fx):
    """Mission 14: dir scans see .py / Modelfile* / .template / .system."""
    d = tmp_path / "repo"
    d.mkdir()
    shutil.copyfile(fx("benign_modeling.py"), d / "modeling_x.py")
    shutil.copyfile(fx("Modelfile_benign"), d / "Modelfile")
    shutil.copyfile(fx("evil_template.template"), d / "chat.template")
    (d / "system_prompt.system").write_text("be nice", encoding="utf-8")
    (d / "requirements.txt").write_text("torch\n", encoding="utf-8")  # noise
    targets = collect_targets([str(d)])
    names = sorted(os.path.basename(t) for t in targets)
    assert names == ["Modelfile", "chat.template", "modeling_x.py",
                     "system_prompt.system"]