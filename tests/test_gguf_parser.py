"""GGUF parser tests — structural, on synthetic fixtures only."""

from __future__ import annotations

import pytest

from weighthound.gguf_parser import GgufParseError, parse_gguf


def test_parse_benign(fx):
    g = parse_gguf(fx("benign.gguf"))
    assert g.version == 3
    assert g.kv["general.architecture"] == "llama"
    assert g.kv["general.alignment"] == 32
    assert len(g.tensors) == 1
    t = g.tensors[0]
    assert t.name == "token_embd.weight"
    assert t.dims == [8, 4]
    assert t.type_name == "F32"
    assert t.n_elems == 32
    assert t.exact_size() == 128  # 32 × 4 B
    assert t.offset == 0
    # data section must hold the tensor
    assert t.offset + t.exact_size() <= g.data_section_size


def test_parse_data_section_alignment(fx):
    g = parse_gguf(fx("benign.gguf"))
    assert g.data_offset % g.alignment == 0
    assert g.data_offset >= g.header_end_raw


def test_array_kv_roundtrip(fx):
    g = parse_gguf(fx("array_kv.gguf"))
    assert g.kv["tokenizer.bos_token_id"] == [0, 1, 2]
    assert g.kv["tokenizer.repo"] == ["a", "b"]


def test_truncated_raises(fx):
    with pytest.raises(GgufParseError):
        parse_gguf(fx("truncated.gguf"))


def test_overflow_offsets_parse_but_visible(fx):
    """The corrupt-offset fixture is structurally valid; the *values* are the
    anomaly — the parser must expose them faithfully, the audit flags them."""
    g = parse_gguf(fx("overflow_offsets.gguf"))
    assert len(g.tensors) == 1
    assert g.tensors[0].offset == 1 << 40  # deliberately absurd
    assert g.tensors[0].offset > g.data_section_size


def test_not_gguf_raises(fx):
    with pytest.raises(GgufParseError):
        parse_gguf(fx("not_a_model.txt"))


def test_type_table_pinned_to_current_enum():
    """Pinned 2026-12-26 against the owner's llama.cpp tree:
    ggml/include/ggml.h (enum ggml_type) + ggml/src/ggml-common.h (block
    static_asserts). REGRESSION GUARD: the pre-2024 enum had different ids
    (Q8_0=6, Q2_K=8, Q4_K=10…) — never restore it from memory.
    """
    from weighthound.gguf_parser import TENSOR_TYPE_NAMES, TensorInfo

    assert TENSOR_TYPE_NAMES[8] == "Q8_0"
    assert TENSOR_TYPE_NAMES[12] == "Q4_K"
    assert TENSOR_TYPE_NAMES[22] == "IQ2_S"
    assert TENSOR_TYPE_NAMES[23] == "IQ4_XS"
    assert TENSOR_TYPE_NAMES[30] == "BF16"

    assert TensorInfo("t", [256], 12, 0).exact_size() == 144   # Q4_K
    assert TensorInfo("t", [32], 8, 0).exact_size() == 34      # Q8_0
    assert TensorInfo("t", [256], 23, 0).exact_size() == 136   # IQ4_XS
    assert TensorInfo("t", [32], 5, 0).exact_size() is None    # id 5 removed

    # Empirical anchor: real quant shard 1, output.weight [2560×248320] id 8;
    # observed offset gap to the next tensor was exactly 675,430,400 B.
    t = TensorInfo("output.weight", [2560, 248320], 8, 0)
    assert t.exact_size() == 675_430_400