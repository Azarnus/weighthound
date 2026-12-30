"""Invisible-Unicode steganography detection (GGUF-009 / ST-006 / ONNX-006).

Classifier unit tests, false-positive discipline (legitimate emoji, Persian
ZWNJ, division-flag tags), evidence quality (tag runs decoded, hidden chars
escaped visibly), and end-to-end detection on the synthetic fixtures.
Fixtures are created, never executed (core law).
"""

from __future__ import annotations

import os

from weighthound import demo as demo_mod
from weighthound.findings import Severity
from weighthound.gguf_audit import audit_gguf
from weighthound.onnx_audit import audit_onnx
from weighthound.safetensors_audit import audit_safetensors
from weighthound.unicode_stego import classify_cp, scan_stego

_STEGO_IDS = {"GGUF-009", "ST-006", "ONNX-006"}


def _tags(payload: bytes) -> str:
    return "".join(chr(0xE0000 | b) for b in payload)


# --- classifier ------------------------------------------------------------

def test_classify_cp():
    assert classify_cp(0x202E) == ("override", "RLO")
    assert classify_cp(0xE0041) == ("tag", "U+E0041")  # 5 digits > U+FFFF
    assert classify_cp(0x2066) == ("bidi", "LRI")
    assert classify_cp(0x202C) == ("pdf", "PDF")
    assert classify_cp(ord("a")) is None
    assert classify_cp(0x200D) is None  # ZWJ: deliberately NOT flagged
    assert classify_cp(0x200C) is None  # ZWNJ (Persian): deliberately not


def test_clean_text_has_no_hits():
    for text in [
        "plain ascii metadata",
        "emoji: \U0001F468\u200D\U0001F469\u200D\U0001F467 family (ZWJ)",
        "\U0001F3F4" + _tags(b"gbeng") + " division flag (exempt)",
        "persian: \u0646\u06CC\u0645\u200C\u0641\u0627\u0635\u0644\u0647 (ZWNJ)",
        "中文 / 日本語 / 한국어 / עברית ohne Steuerzeichen",
        "",
    ]:
        assert scan_stego([("t", text)], "x", "GGUF-009") == [], repr(text)


# --- severity calibration + evidence ----------------------------------------

def test_rlo_high_pdf_low_with_visible_escaping():
    hits = scan_stego(
        [("tokenizer.chat_template", "hello \u202Eworld\u202C")], "f", "GGUF-009"
    )
    by_class = {h.evidence["class"]: h for h in hits}
    assert set(by_class) == {"override", "pdf"}
    assert by_class["override"].severity == Severity.HIGH
    assert by_class["pdf"].severity == Severity.LOW
    # the hidden character is made visible in the detail
    assert "‹U+202E›" in by_class["override"].detail
    assert "‹U+202C›" in by_class["pdf"].detail
    assert by_class["override"].check_id == "GGUF-009"


def test_isolates_are_medium_not_high():
    hits = scan_stego([("t", "a\u2066b\u2069c")], "x", "GGUF-009")
    assert [h.severity for h in hits] == [Severity.MEDIUM]
    assert hits[0].evidence["count"] == 2  # LRI + PDI grouped as one class


def test_tag_run_decoded_into_evidence():
    text = "card" + _tags(b"exfil data")
    hits = scan_stego([("description", text)], "x", "GGUF-009")
    assert len(hits) == 1
    assert hits[0].severity == Severity.HIGH
    assert hits[0].evidence["decoded"] == "exfil data"
    assert "exfil data" in hits[0].detail  # decoded payload stated outright


def test_division_flag_exempt_but_bare_tags_flagged():
    flag = "\U0001F3F4" + _tags(b"gbeng")
    assert scan_stego([("t", flag)], "x", "GGUF-009") == []
    # same tag run WITHOUT the black-flag prefix is a finding
    bare = _tags(b"gbeng")
    hits = scan_stego([("t", bare)], "x", "GGUF-009")
    assert len(hits) == 1 and hits[0].severity == Severity.HIGH


# --- end-to-end on the synthetic fixtures ------------------------------------

def _build(tmp_path):
    d = str(tmp_path / "fx")
    demo_mod.build_all(d, verbose=False)
    return d


def test_stego_fixtures_end_to_end(tmp_path):
    d = _build(tmp_path)
    # GGUF: RLO(+PDF) hidden in the chat template — exactly 2 findings
    # (override HIGH + pdf LOW); regression: a doubled sweep once showed
    # HIGH×2 in the demo verdict.
    g = [f for f in audit_gguf(os.path.join(d, "stego_bidi.gguf"))
         if f.check_id == "GGUF-009"]
    assert len(g) == 2, [f.title for f in g]
    assert {f.severity for f in g} == {Severity.HIGH, Severity.LOW}
    assert any("chat_template" in f.title for f in g)
    # GGUF: tag run in metadata, decoded
    g2 = [f for f in audit_gguf(os.path.join(d, "stego_tags.gguf"))
          if f.check_id == "GGUF-009"]
    assert len(g2) == 1 and g2[0].severity == Severity.HIGH
    assert g2[0].evidence["decoded"] == "exfil data"
    # safetensors: isolates in __metadata__ → MEDIUM
    s = [f for f in audit_safetensors(os.path.join(d, "stego_meta.safetensors"))
         if f.check_id == "ST-006"]
    assert len(s) == 1 and s[0].severity == Severity.MEDIUM
    # ONNX: RLO in doc_string → HIGH (+ LOW pdf)
    o = [f for f in audit_onnx(os.path.join(d, "stego_doc.onnx"))
         if f.check_id == "ONNX-006"]
    assert {f.severity for f in o} == {Severity.HIGH, Severity.LOW}


def test_benign_fixtures_stay_clean(tmp_path):
    """False-positive discipline: the data-table fixtures (vocab tokens with
    scary strings, split shards, benign metadata) must NOT trip the stego
    check — same exclusion rules as the URL sweeps."""
    d = _build(tmp_path)
    for name in ["benign.gguf", "vocab_tokens.gguf", "split_shard2_clean.gguf",
                 "array_kv.gguf"]:
        stego = [f for f in audit_gguf(os.path.join(d, name))
                 if f.check_id == "GGUF-009"]
        assert not stego, f"{name}: {[f.title for f in stego]}"
    stego = [f for f in audit_safetensors(os.path.join(d, "benign.safetensors"))
             if f.check_id == "ST-006"]
    assert not stego
    stego = [f for f in audit_onnx(os.path.join(d, "tiny.onnx"))
             if f.check_id == "ONNX-006"]
    assert not stego
