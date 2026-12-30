"""Leftover-bytes inspection — what no parser claims (mission 12).

A model file declares its structure: GGUF tensor infos carry offsets+sizes,
safetensors data_offsets bracket every tensor's bytes. Anything OUTSIDE
those declarations — the tail after the last tensor, gaps between tensors —
is read by no loader. That is where a smuggled executable hides: parsers
ignore it, and if anything repackages or mis-slices the file, the payload
resurfaces.

What we do (and do NOT do):

- We compute the COMPLEMENT of the declared tensor spans within the data
  region — the "leftover" bytes — and look for evidence of structure:
    * verified executable magic: PE (MZ + e_lfanew → "PE\\0\\0", not just
      "MZ"), ELF, Mach-O          → HIGH
    * verified archive magic: ZIP local header, 7z signature  → MEDIUM
    * a script shebang at the start of a leftover span        → LOW
    * Shannon entropy ≥ 7.0 bits/byte over ≥ 1 KiB of leftover
      (compressed/encrypted-looking filler)                   → MEDIUM
- We NEVER execute, load, or run anything found. Detection is byte
  inspection only (the core law).

Why entropy is measured ONLY on leftovers: real weight data is
high-entropy everywhere (floats and quantized blocks look random).
Measuring declared tensor data would flag every legitimate model.
Leftover bytes in real files are alignment padding (zeros) or absent —
high-entropy leftovers are the anomaly.

Known limits (also in checks_meta.py):
- Magic scan is capped at 32 MiB of leftover; entropy window at 8 MiB.
  Caps are reported in every finding's evidence when hit.
- Files with a tensor type whose exact size cannot be computed (unknown
  quantization) SKIP the entropy measurement — their spans would be
  under-declared (lower bound only), misclassifying weight data as
  leftover. Magic inspection still applies.
- GGUF inter-tensor gaps are alignment padding by design; they are part
  of the leftover complement and judged by the same magic/entropy rules
  (zeros never fire).
"""

from __future__ import annotations

import math
import struct
from collections import Counter

from .findings import Finding, Severity

CHUNK = 1 << 20            # magic-scan read chunk (1 MiB)
MAX_MAGIC_SCAN = 32 << 20  # cap: leftover bytes scanned for magic (32 MiB)
ENTROPY_WINDOW = 8 << 20   # cap: leftover bytes measured for entropy (8 MiB)
MIN_ENTROPY_BYTES = 1 << 10  # below 1 KiB leftover, entropy is meaningless
ENTROPY_THRESHOLD = 7.0      # bits/byte — compressed/encrypted-looking
MAX_EVIDENCE_POSITIONS = 8

# Mach-O magic values (32/64-bit, both endians, fat binaries)
_MACHO_MAGICS = {0xFEEDFACE, 0xFEEDFACF, 0xCFFAEDFE, 0xCEFAEDFE,
                 0xCAFEBABE, 0xBEBAFECA}


def merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Union of (start, end) intervals — overlapping/shared storage merges."""
    if not spans:
        return []
    ordered = sorted(spans)
    merged = [list(ordered[0])]
    for s, e in ordered[1:]:
        if s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return [(s, e) for s, e in merged]


def leftover_spans(
    spans: list[tuple[int, int]],
    region_start: int,
    region_end: int,
) -> list[tuple[int, int]]:
    """Complement of `spans` within [region_start, region_end).

    Spans are clipped to the region first (a declared tensor reaching past
    EOF contributes nothing beyond it). Result is sorted, non-adjacent.
    """
    clipped: list[tuple[int, int]] = []
    for s, e in spans:
        s = max(s, region_start)
        e = min(e, region_end)
        if e > s:
            clipped.append((s, e))
    out: list[tuple[int, int]] = []
    cursor = region_start
    for s, e in merge_spans(clipped):
        if s > cursor:
            out.append((cursor, s))
        cursor = max(cursor, e)
    if cursor < region_end:
        out.append((cursor, region_end))
    return out


def shannon_entropy(data: bytes) -> float:
    """Bits per byte (0.0..8.0). Zeros → 0.0; uniform random → ~8."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    total = 0.0
    for c in counts.values():
        p = c / n
        total -= p * math.log2(p)
    return total


# --- magic verification -----------------------------------------------------
# Verifiers do their own random-access seeks, so a magic split across a
# chunk boundary is confirmed correctly (pattern matching happens on the
# streamed buffer; confirmation on direct reads).

def _verify_pe(fh, pos: int, size: int) -> bool:
    """MZ at pos, then e_lfanew (u32-le at pos+0x3C) points at 'PE\\0\\0'."""
    if pos + 0x40 > size:
        return False
    fh.seek(pos + 0x3C)
    (lfanew,) = struct.unpack("<I", fh.read(4))
    if not (0x40 <= lfanew <= 0x1000) or pos + lfanew + 4 > size:
        return False
    fh.seek(pos + lfanew)
    return fh.read(4) == b"PE\x00\x00"


def _verify_elf(fh, pos: int, size: int) -> bool:
    if pos + 7 > size:
        return False
    fh.seek(pos + 4)
    head = fh.read(3)
    return head[0] in (1, 2) and head[1] in (1, 2) and head[2] == 1


def _verify_macho(fh, pos: int, size: int) -> bool:
    if pos + 4 > size:
        return False
    fh.seek(pos)
    raw = fh.read(4)
    return (struct.unpack(">I", raw)[0] in _MACHO_MAGICS
            or struct.unpack("<I", raw)[0] in _MACHO_MAGICS)


# (name, pattern, verifier-or-None, severity)
_MAGICS: list[tuple[str, bytes, object, Severity]] = [
    ("PE executable", b"MZ", _verify_pe, Severity.HIGH),
    ("ELF executable", b"\x7fELF", _verify_elf, Severity.HIGH),
    ("Mach-O executable", b"\xfe\xed\xfa\xce", _verify_macho, Severity.HIGH),
    ("Mach-O executable 64-bit", b"\xfe\xed\xfa\xcf", _verify_macho, Severity.HIGH),
    ("Mach-O executable 64-bit reversed", b"\xcf\xfa\xed\xfe", _verify_macho, Severity.HIGH),
    ("Mach-O fat binary", b"\xca\xfe\xba\xbe", _verify_macho, Severity.HIGH),
    ("Mach-O fat binary reversed", b"\xbe\xba\xfe\xca", _verify_macho, Severity.HIGH),
    ("ZIP archive", b"PK\x03\x04", None, Severity.MEDIUM),
    ("7z archive", b"7z\xbc\xaf\x27\x1c", None, Severity.MEDIUM),
]


def _scan_magic(
    fh,
    spans: list[tuple[int, int]],
    file_size: int,
    chunk: int = CHUNK,
    cap: int = MAX_MAGIC_SCAN,
) -> tuple[dict[str, list[int]], int, bool]:
    """Stream leftover spans; return (hits-by-format → positions, bytes_read, truncated).

    Chunked with a (max_pattern-1)-byte carry so a magic split across a
    chunk boundary is still found; positions are de-duplicated (the carry
    can re-reveal a pattern already counted).
    """
    hits: dict[str, list[int]] = {}
    read_total = 0
    truncated = False
    max_pat = max(len(p) for _n, p, _v, _s in _MAGICS)
    carry = b""
    carry_base = 0  # absolute file offset of carry[0]
    for s, e in spans:
        # carry resets per span: spans are non-contiguous (separated by
        # declared regions) — carrying bytes across a span boundary could
        # complete a FAKE pattern match over the gap
        carry = b""
        carry_base = s
        pos = s
        while pos < e:
            if read_total >= cap:
                truncated = True
                break
            want = min(e - pos, cap - read_total, chunk)
            fh.seek(pos)
            data = fh.read(want)
            if not data:
                break
            buf = carry + data
            for name, pat, verifier, _sev in _MAGICS:
                idx = buf.find(pat)
                while idx != -1:
                    abs_pos = carry_base + idx
                    if verifier is None or verifier(fh, abs_pos, file_size):
                        hits.setdefault(name, []).append(abs_pos)
                    idx = buf.find(pat, idx + 1)
            # carry the tail so the next chunk can complete a split magic
            take = min(len(data), max_pat - 1)
            carry = data[len(data) - take:]
            carry_base = pos + len(data) - take
            read_total += len(data)
            pos += len(data)
        if read_total >= cap:
            truncated = True
            break
    for name in hits:
        hits[name] = sorted(set(hits[name]))
    return hits, read_total, truncated


def _read_entropy_window(fh, leftover: list[tuple[int, int]]) -> tuple[bytes, int, bool]:
    chunks: list[bytes] = []
    n = 0
    truncated = False
    for s, e in leftover:
        if n >= ENTROPY_WINDOW:
            truncated = True
            break
        fh.seek(s)
        want = min(e - s, ENTROPY_WINDOW - n)
        data = fh.read(want)
        chunks.append(data)
        n += len(data)
    return b"".join(chunks), n, truncated


def audit_carving(
    fh,
    spans: list[tuple[int, int]],
    file_size: int,
    region_start: int,
    file: str,
    check_id: str,
    *,
    label: str = "data section",
    skip_entropy: bool = False,
) -> list[Finding]:
    """Full leftover inspection for one file. `fh` is an open binary handle.

    spans = absolute (start, end) ranges of declared tensor data.
    skip_entropy = spans may be under-declared (unknown tensor types) —
    magic inspection still runs, entropy does not.
    """
    findings: list[Finding] = []
    leftover = leftover_spans(spans, region_start, file_size)
    if not leftover:
        return findings
    total_leftover = sum(e - s for s, e in leftover)

    # --- script shebang at a leftover-span start (LOW) ---
    shebang_at: list[int] = []
    for s, e in leftover:
        if e - s >= 2:
            fh.seek(s)
            if fh.read(2) == b"#!":
                shebang_at.append(s)
    if shebang_at:
        findings.append(
            Finding(
                check_id=check_id,
                severity=Severity.LOW,
                title=f"{label}: script shebang in undeclared bytes",
                detail=f"'#!' at offset(s) {shebang_at[:MAX_EVIDENCE_POSITIONS]} — the "
                       "start of a leftover region looks like a script; no parser reads it",
                file=file,
                evidence={"positions": shebang_at[:MAX_EVIDENCE_POSITIONS],
                          "leftover_bytes": total_leftover},
            )
        )

    # --- magic scan ---
    hits, scanned, truncated = _scan_magic(fh, leftover, file_size)
    for name, positions in sorted(hits.items()):
        sev = next(m[3] for m in _MAGICS if m[0] == name)
        findings.append(
            Finding(
                check_id=check_id,
                severity=sev,
                title=f"{label}: {name} signature in undeclared bytes",
                detail=f"verified {name} structure at file offset(s) "
                       f"{positions[:MAX_EVIDENCE_POSITIONS]} — outside every declared "
                       "tensor range; no loader reads these bytes",
                file=file,
                evidence={"format": name,
                          "positions": positions[:MAX_EVIDENCE_POSITIONS],
                          "leftover_bytes": total_leftover,
                          "bytes_scanned": scanned,
                          "scan_truncated": truncated},
            )
        )

    # --- entropy (skipped when spans may be under-declared) ---
    if not skip_entropy and total_leftover >= MIN_ENTROPY_BYTES:
        sample, sample_n, ent_truncated = _read_entropy_window(fh, leftover)
        ent = shannon_entropy(sample)
        if ent >= ENTROPY_THRESHOLD:
            findings.append(
                Finding(
                    check_id=check_id,
                    severity=Severity.MEDIUM,
                    title=f"{label}: high-entropy undeclared bytes",
                    detail=f"{ent:.2f} bits/byte over {sample_n} B of leftover "
                           f"(threshold {ENTROPY_THRESHOLD}; {total_leftover} B total "
                           "leftover) — compressed/encrypted-looking filler where real "
                           "files hold alignment padding",
                    file=file,
                    evidence={"entropy": round(ent, 3), "bytes_measured": sample_n,
                              "leftover_bytes": total_leftover,
                              "window_truncated": ent_truncated},
                )
            )
    return findings
