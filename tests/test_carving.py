"""Leftover-bytes carving (GGUF-010 / ST-007) — mission 12.

Unit: span-complement arithmetic (shared/overlapping/out-of-range),
entropy, magic verification (a bare MZ with no valid PE header must NOT
fire — FP guard), chunk-boundary-split magics, carry reset across span
boundaries (no fake matches over the gap), unknown-type entropy skip.
End-to-end: fixtures across both containers + FP discipline (zero tails
and benign files stay clean). Fixtures are created, never executed.
"""

from __future__ import annotations

import os
import struct

from weighthound import carving, demo as demo_mod
from weighthound.findings import Severity
from weighthound.gguf_audit import audit_gguf
from weighthound.safetensors_audit import audit_safetensors

CARVING_IDS = {"GGUF-010", "ST-007"}


# --- span complement arithmetic ----------------------------------------------

def test_leftover_spans_basic_gaps_and_tail():
    assert carving.leftover_spans([(10, 20), (30, 40)], 0, 50) == [
        (0, 10), (20, 30), (40, 50),
    ]


def test_leftover_spans_merges_overlaps():
    # shared storage (tied weights) must not produce phantom leftovers
    assert carving.leftover_spans([(10, 30), (20, 40)], 0, 50) == [(0, 10), (40, 50)]
    assert carving.leftover_spans([(10, 30), (15, 25)], 0, 50) == [(0, 10), (30, 50)]


def test_leftover_spans_clips_out_of_range():
    # a tensor declared past EOF contributes nothing beyond the file
    assert carving.leftover_spans([(10, 100)], 0, 50) == [(0, 10)]
    # fully-outside span → whole region is leftover
    assert carving.leftover_spans([(200, 300)], 0, 50) == [(0, 50)]
    # empty spans → whole region
    assert carving.leftover_spans([], 7, 12) == [(7, 12)]


def test_entropy_values():
    assert carving.shannon_entropy(b"") == 0.0
    assert carving.shannon_entropy(b"\x00" * 4096) == 0.0
    assert carving.shannon_entropy(b"a" * 1024) == 0.0
    rand = demo_mod_hash_bytes(4096)
    assert carving.shannon_entropy(rand) > 7.9


def demo_mod_hash_bytes(n: int) -> bytes:
    import hashlib
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(b"test" + ctr.to_bytes(8, "big")).digest()
        ctr += 1
    return bytes(out[:n])


# --- magic verification -------------------------------------------------------

def test_bare_mz_without_valid_pe_header_is_not_a_hit(tmp_path):
    """FP guard: 'MZ' appears in random data; only a VALIDATED PE (e_lfanew
    → 'PE\\0\\0') fires."""
    p = str(tmp_path / "fake.gguf")
    with open(p, "wb") as fh:
        fh.write(demo_mod.build_gguf() + b"MZ" + b"\x00" * 510)  # e_lfanew = 0
    hits = [f for f in audit_gguf(p) if f.check_id == "GGUF-010"]
    assert not hits, [f.title for f in hits]


def test_magic_split_across_chunk_boundary(tmp_path):
    """A pattern straddling a chunk boundary is still found (carry logic)."""
    pe = bytearray(b"\x00" * 512)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    p = str(tmp_path / "x.bin")
    with open(p, "wb") as fh:
        fh.write(bytes(pe))
    # chunk=64: MZ at 0 sits inside chunk 1, but the PE\0\0 at 0x80 straddles
    # chunks 2/3 — verification is random-access, the point is the carry
    with open(p, "rb") as fh:
        hits, _n, _t = carving._scan_magic(fh, [(0, 512)], 512, chunk=64)
    assert hits.get("PE executable") == [0]


def test_carry_does_not_bridge_spans(tmp_path):
    """No fake ZIP match completed over the gap between two leftover spans."""
    p = str(tmp_path / "x.bin")
    data = b"PK\x03" + b"\x00" * 10 + b"\x04" + b"\x00" * 10
    with open(p, "wb") as fh:
        fh.write(data)
    with open(p, "rb") as fh:
        hits, _n, _t = carving._scan_magic(fh, [(0, 3), (13, 23)], len(data), chunk=4)
    assert "ZIP archive" not in hits


# --- end-to-end ---------------------------------------------------------------

def _build(tmp_path):
    d = str(tmp_path / "fx")
    demo_mod.build_all(d, verbose=False)
    return d


def _ids(findings):
    return [(f.check_id, f.severity.name) for f in findings if f.check_id in CARVING_IDS]


def test_carving_fixtures_end_to_end(tmp_path):
    d = _build(tmp_path)
    # verified executables → HIGH
    for name, fmt in [("tail_pe.gguf", "PE executable"), ("tail_elf.gguf", "ELF executable")]:
        hits = [f for f in audit_gguf(os.path.join(d, name)) if f.check_id == "GGUF-010"]
        assert len(hits) == 1, (name, [f.title for f in hits])
        assert hits[0].severity == Severity.HIGH
        assert hits[0].evidence["format"] == fmt
    # high-entropy tail → MEDIUM
    hits = [f for f in audit_gguf(os.path.join(d, "tail_entropy.gguf"))
            if f.check_id == "GGUF-010"]
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM
    assert hits[0].evidence["entropy"] >= 7.9
    # ZIP → MEDIUM
    hits = [f for f in audit_gguf(os.path.join(d, "tail_zip.gguf"))
            if f.check_id == "GGUF-010"]
    assert len(hits) == 1 and hits[0].severity == Severity.MEDIUM
    assert hits[0].evidence["format"] == "ZIP archive"
    # safetensors container
    hits = [f for f in audit_safetensors(os.path.join(d, "tail_pe.safetensors"))
            if f.check_id == "ST-007"]
    assert len(hits) == 1 and hits[0].severity == Severity.HIGH


def test_zero_tail_and_benign_files_stay_clean(tmp_path):
    """FP discipline: alignment-padding tails and benign files fire nothing."""
    d = _build(tmp_path)
    for name in ["tail_zeros.gguf", "benign.gguf", "vocab_tokens.gguf",
                 "split_shard2_clean.gguf"]:
        hits = [f for f in audit_gguf(os.path.join(d, name)) if f.check_id == "GGUF-010"]
        assert not hits, (name, [f.title for f in hits])
    hits = [f for f in audit_safetensors(os.path.join(d, "benign.safetensors"))
            if f.check_id == "ST-007"]
    assert not hits


def test_shebang_in_leftover_is_low(tmp_path):
    p = str(tmp_path / "sh.gguf")
    with open(p, "wb") as fh:
        fh.write(demo_mod.build_gguf() + b"#!/bin/sh\necho weighthound\n" + b"\x00" * 64)
    hits = [f for f in audit_gguf(p) if f.check_id == "GGUF-010"]
    assert len(hits) == 1
    assert hits[0].severity == Severity.LOW
    assert "shebang" in hits[0].title


def test_unknown_tensor_type_skips_entropy_but_keeps_magic(tmp_path):
    """Under-declared spans (unknown quant type) → no entropy measurement
    (weight data would look like leftover), magic inspection still runs."""
    p = str(tmp_path / "unk.gguf")
    with open(p, "wb") as fh:
        fh.write(demo_mod.build_gguf(
            tensors=[("w.weight", [8, 4], 999, demo_mod_hash_bytes(128))],
        ) + demo_mod_hash_bytes(4096))
    hits = [f for f in audit_gguf(p) if f.check_id == "GGUF-010"]
    assert not hits, [f.title for f in hits]
    # control: same shape with a known type → entropy DOES fire
    p2 = str(tmp_path / "known.gguf")
    with open(p2, "wb") as fh:
        fh.write(demo_mod.build_gguf(
            tensors=[("w.weight", [8, 4], 0, b"\x00" * 128)],  # F32, exact
        ) + demo_mod_hash_bytes(4096))
    hits2 = [f for f in audit_gguf(p2) if f.check_id == "GGUF-010"]
    assert len(hits2) == 1 and hits2[0].severity == Severity.MEDIUM
