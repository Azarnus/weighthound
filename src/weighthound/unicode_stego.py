"""Invisible-Unicode steganography detection — shared across containers.

The attack class (published research: BiDi-override "Trojan-Source"-style
prompt injection, Unicode tag squattering): text that is invisible — or
nearly so — to a human reading a model file, but perfectly visible to the
AI consuming it. Hidden instructions in a chat template or metadata field
are obeyed by the agent and never seen by the reviewer.

What we flag (and why — see checks_meta.py for the per-container entries):

  tag        U+E0000..U+E007F  HIGH   — tag characters can spell arbitrary
                                        text (decoded into the evidence when
                                        the run maps to printable ASCII).
                                        EXEMPT: a tag run directly after
                                        U+1F3F4 (division-flag emoji, e.g.
                                        the England flag) — legitimate.
  override   U+202A/202B/202D/202E  HIGH — directional embedding/override
                                        (LRE/RLE/LRO/RLO): the classic
                                        Trojan-Source characters.
  bidi       U+2066..U+2069, U+200E, U+200F  MEDIUM — isolates + LR/RL
                                        marks: rare in metadata but CAN be
                                        legitimate RTL text → review, not
                                        proof.
  pdf        U+202C  LOW       — lone pop-directional: rendering artifact.

What we deliberately DO NOT flag (false-positive discipline — a check that
cries wolf on every family emoji and Persian text is noise, not signal):
  U+200B ZWSP, U+200C ZWNJ (Persian half-space), U+200D ZWJ (emoji:
  👨‍👩‍👧), U+FEFF BOM, variation selectors, soft hyphen. Legitimate
  usage is common for all of these.

The report makes the hidden VISIBLE: offending characters are rendered in
the finding detail as ‹U+202E›-style notation, so a reviewer sees exactly
where the payload sits.
"""

from __future__ import annotations

from typing import Iterable

from .findings import Finding, Severity

_TAG_LO, _TAG_HI = 0xE0000, 0xE007F
_TAG_CANCEL = 0xE007F
_TAG_ASCII_LO, _TAG_ASCII_HI = 0xE0020, 0xE007E
_FLAG_BLACK = 0x1F3F4  # 🏴 — division flags precede their tags

_OVERRIDES = {0x202A: "LRE", 0x202B: "RLE", 0x202D: "LRO", 0x202E: "RLO"}
_PDF = 0x202C
_BIDI = {
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
    0x200E: "LRM", 0x200F: "RLM",
}

_CLASS_SEVERITY = {"tag": Severity.HIGH, "override": Severity.HIGH,
                   "bidi": Severity.MEDIUM, "pdf": Severity.LOW}

_MAX_EVIDENCE_CHARS = 8  # per finding; the count field carries the total


def classify_cp(cp: int) -> tuple[str, str] | None:
    """Return (class, short-name) for a codepoint, or None if not flagged."""
    if _TAG_LO <= cp <= _TAG_HI:
        return "tag", f"U+{cp:04X}"
    if cp in _OVERRIDES:
        return "override", _OVERRIDES[cp]
    if cp == _PDF:
        return "pdf", "PDF"
    if cp in _BIDI:
        return "bidi", _BIDI[cp]
    return None


def _tag_runs(text: str) -> list[tuple[int, int]]:
    """[start, end) spans of consecutive tag characters."""
    runs: list[tuple[int, int]] = []
    i, n = 0, len(text)
    while i < n:
        if _TAG_LO <= ord(text[i]) <= _TAG_HI:
            j = i
            while j < n and _TAG_LO <= ord(text[j]) <= _TAG_HI:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    return runs


def _decode_tags(run: str) -> str:
    """Decode a tag run to its ASCII payload (E0020..E007E → chr); stop at
    the cancel tag. Language-tag codepoints (E0001..E001F) don't decode."""
    out: list[str] = []
    for ch in run:
        cp = ord(ch)
        if cp == _TAG_CANCEL:
            break
        if _TAG_ASCII_LO <= cp <= _TAG_ASCII_HI:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def _visible(text: str) -> str:
    """Escape flagged characters as ‹U+XXXX› so the hidden becomes visible."""
    out: list[str] = []
    for ch in text:
        hit = classify_cp(ord(ch))
        out.append(f"‹U+{ord(ch):04X}›" if hit else ch)
    return "".join(out)


def scan_stego(
    texts: Iterable[tuple[str, str]],
    file: str,
    check_id: str,
) -> list[Finding]:
    """Sweep (where, text) pairs; one finding per (text, character class).

    `where` is the human label used in the title (e.g. the GGUF KV key,
    'metadata', an ONNX field name). Callers pass only the fields they
    want swept — container-specific exclusion rules live with the caller.
    """
    findings: list[Finding] = []
    for where, text in texts:
        if not text:
            continue
        if text.isascii():
            continue  # fast path: every flagged codepoint is >= U+200E
        flagged = _tag_exempt_positions(text)
        hits: list[tuple[int, str, str, str]] = []  # (pos, char, class, name)
        for i, ch in enumerate(text):
            cp = ord(ch)
            hit = classify_cp(cp)
            if hit is None or i in flagged:
                continue
            hits.append((i, ch, hit[0], hit[1]))
        if not hits:
            continue
        # group by class, preserving first-seen order
        by_class: dict[str, list[tuple[int, str, str, str]]] = {}
        for h in hits:
            by_class.setdefault(h[2], []).append(h)
        for cls, group in by_class.items():
            names = sorted({g[3] for g in group})
            evidence: dict = {
                "where": where,
                "class": cls,
                "count": len(group),
                "chars": [
                    {"pos": p, "char": f"U+{ord(c):04X}", "name": n}
                    for p, c, _k, n in group[:_MAX_EVIDENCE_CHARS]
                ],
            }
            if cls == "tag":
                # decode the longest run in the group for the evidence
                best = ""
                for p, _c, _k, _n in group:
                    j = p
                    while j < len(text) and _TAG_LO <= ord(text[j]) <= _TAG_HI:
                        j += 1
                    d = _decode_tags(text[p:j])
                    if len(d) > len(best):
                        best = d
                if len(best) >= 4:
                    evidence["decoded"] = best
            detail = (
                f"{len(group)} invisible character(s) of class '{cls}' "
                f"({', '.join(names)}) in {where} — positions "
                f"{[p for p, _c, _k, _n in group[:_MAX_EVIDENCE_CHARS]]}"
            )
            if cls == "tag" and evidence.get("decoded"):
                detail += f"; decoded tag text: {evidence['decoded']!r}"
            detail += f"\nvisible form: {_visible(text)[:200]}"
            findings.append(
                Finding(
                    check_id=check_id,
                    severity=_CLASS_SEVERITY[cls],
                    title=f"{where}: invisible Unicode — {cls}×{len(group)}",
                    detail=detail,
                    file=file,
                    evidence=evidence,
                )
            )
    return findings


def _tag_exempt_positions(text: str) -> set[int]:
    """Positions inside tag runs that follow U+1F3F4 (division-flag emoji).

    🏴󠁧󠁢󠁥󠁮󠁧󠁿 (England) and friends are legitimate: black flag + tag
    letters. Without this exemption every division flag in a model card
    would be a finding.
    """
    exempt: set[int] = set()
    for start, end in _tag_runs(text):
        if start > 0 and ord(text[start - 1]) == _FLAG_BLACK:
            exempt.update(range(start, end))
    return exempt
