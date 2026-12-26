"""Static HDF5 audit — superblock structure + string sweep.

HDF5 (.h5/.hdf5 — the Keras model family) is a structured binary format:
a superblock at a legal offset, then object headers, heaps, and data.
Malformed superblocks crash or confuse loaders; attributes and link names
are plain text and can carry URLs/commands. This module parses the
superblock per the published spec and sweeps strings. Nothing is executed.

Layouts pinned to the *HDF5 File Format Specification* (The HDF Group,
spec version 4.0, fetched 2026-12-26) AND cross-checked empirically the
same day against real files generated with h5py 3.16 / HDF5 2.0.0
(samples/probe-latest.h5 → superblock v0; samples/probe-v110.h5 → v2):

Superblock v0 (offsets relative to the signature):
    0-7   signature \\x89HDF\\r\\n\\x1a\\n
    8     superblock version (0)
    9     file free-space version (0)
    10    root group symbol table entry version (0)
    11    reserved
    12    shared header message format version (0)
    13    size of offsets (O)          [empirically 8]
    14    size of lengths (L)          [empirically 8]
    15    reserved
    16-17 group leaf node K
    18-19 group internal node K
    20-23 file consistency flags (4 bytes in v0/v1; spec: "reduced ... to
          1 byte" in v2 — empirically confirmed by field alignment)
    -- v1 inserts indexed-storage K + reserved here; NO empirical anchor
       was obtainable (neither h5py libver produces v1 with HDF5 2.0),
       so v1 files get version/size checks + string sweep only.
    v0 continues:
    24+0O base address                 [empirically 0]
    24+1O free-space info address      [empirically undefined = all-ones]
    24+2O end-of-file address          [empirically == file size, exact]
    24+3O driver info address          [empirically undefined]
    24+4O root group symbol table entry:
          +0   link name offset (L)    [empirically 0]
          +L   object header address (O) [empirically 0x60 → real v1
               object header `01 00 03 00 ...`]
          +L+O cache type (1), reserved, 16 B scratch pad

Superblock v2/v3 (empirically confirmed, probe-v110.h5):
    0-7   signature
    8     version (2 or 3; 3 = v2 + file-locking flags)
    9     size of offsets (O)
    10    size of lengths (L)
    11    file consistency flags (1 byte)
    12    base address (O)
    12+O  superblock extension address (O; undefined if none)
    12+2O end-of-file address (O)      [empirically == file size]
    12+3O root group object header address (O)
                                     [empirically 0x30 → "OHDR" v2 prefix]
    12+4O superblock checksum (4 B, Jenkins lookup3 — NOT verified here:
          the spec does not pin the exact covered byte range; documented
          limitation rather than a guess)

The superblock may legally start at 0, 512, 1024, 2048, ... (each a
multiple of two of the previous) — files wrapped in containers put it
there; we search those offsets.
"""

from __future__ import annotations

import os
import re

from .findings import Finding, Severity

SIGNATURE = b"\x89HDF\r\n\x1a\n"
VALID_SB_VERSIONS = {0, 1, 2, 3}
VALID_SIZE_FIELDS = {1, 2, 4, 8, 16}  # only 4/8 observed in the wild
SWEEP_CAP = 64 * 1024 * 1024  # string sweep covers at most this many bytes
SWEEP_CHUNK = 4 * 1024 * 1024
OVERLAP = 256  # carry-over so matches at chunk edges are not missed

URL_RE = re.compile(rb"https?://[^\s'\"<>]+")
SHELL_PIPE_RE = re.compile(rb"curl\s|wget\s|\|\s*sh\b|\|\s*bash\b|powershell")
B64_RE = re.compile(rb"[A-Za-z0-9+/]{160,}={0,2}")
PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{8,}")


def _find_signature(buf: bytes) -> int:
    """Signature offset per spec: 0, 512, 1024, 2048, ... (doubling)."""
    off = 0
    step = 512
    while off < len(buf) and off <= SWEEP_CAP:
        if buf[off:off + 8] == SIGNATURE:
            return off
        off += step
        step *= 2
    return -1


def _uint(buf: bytes, pos: int, size: int) -> int:
    return int.from_bytes(buf[pos:pos + size], "little", signed=False)


def _is_undefined(value: int, size: int) -> bool:
    return value == (1 << (8 * size)) - 1


def audit_h5(path: str, identity=None) -> list[Finding]:
    """Static audit of one HDF5 file. Superblock parsing only."""
    fmt = getattr(identity, "fmt", None) if identity is not None else None
    if fmt is not None and fmt != "hdf5":
        return []
    if fmt is None and not path.lower().endswith((".h5", ".hdf5")):
        return []

    findings: list[Finding] = []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            buf = fh.read(min(size, SWEEP_CAP + 1))
    except OSError as exc:
        return [Finding(check_id="HDF5-001", severity=Severity.HIGH,
                        title="cannot read file", detail=str(exc), file=path)]

    if size < 9:
        return [
            Finding(
                check_id="HDF5-001",
                severity=Severity.HIGH,
                title="file too small for an HDF5 superblock",
                detail=f"{size} B — signature alone needs 8 bytes plus a "
                       "version byte",
                file=path,
            )
        ]

    sb = _find_signature(buf)
    if sb < 0:
        return [
            Finding(
                check_id="HDF5-001",
                severity=Severity.HIGH,
                title="HDF5 signature not found at any legal superblock "
                      "offset",
                detail="expected \\x89HDF\\r\\n\\x1a\\n at 0, 512, 1024, "
                       "2048, ... — mislabelled, corrupted, or hostile "
                       "artifact",
                file=path,
            )
        ]

    # --- superblock version + size fields --------------------------------
    sb_version = buf[sb + 8]
    if sb_version not in VALID_SB_VERSIONS:
        findings.append(
            Finding(
                check_id="HDF5-002",
                severity=Severity.HIGH,
                title=f"unknown superblock version {sb_version}",
                detail="only 0, 1, 2, 3 are defined by the format spec",
                file=path,
                evidence={"superblock_version": sb_version},
            )
        )
        return findings  # nothing below is parseable safely

    if sb_version == 1:
        findings.append(
            Finding(
                check_id="HDF5-002",
                severity=Severity.INFO,
                title="superblock v1: address checks skipped",
                detail="rare legacy format with no empirical anchor "
                       "available; version/size checks and the string sweep "
                       "still applied",
                file=path,
            )
        )

    # Bounds: the size-of-offsets/lengths fields themselves must exist
    # (v0/v1: byte 14; v2/v3: byte 10 — 0-based from the signature).
    need = 15 if sb_version in (0, 1) else 11
    if sb + need > size:
        findings.append(
            Finding(
                check_id="HDF5-001",
                severity=Severity.HIGH,
                title="superblock truncated",
                detail=f"file is {size} B; superblock v{sb_version} needs at "
                       f"least {sb + need} B before its size fields",
                file=path,
            )
        )
        return findings

    if sb_version in (0, 1):
        off_size = buf[sb + 13]
        len_size = buf[sb + 14]
    else:
        off_size = buf[sb + 9]
        len_size = buf[sb + 10]

    for name, val in (("size of offsets", off_size), ("size of lengths", len_size)):
        if val not in VALID_SIZE_FIELDS:
            findings.append(
                Finding(
                    check_id="HDF5-003",
                    severity=Severity.MEDIUM,
                    title=f"implausible {name}: {val}",
                    detail="spec allows power-of-two sizes up to 16; only 4 "
                           "and 8 are observed in real files — other values "
                           "mean corruption or a hostile header",
                    file=path,
                    evidence={"field": name, "value": val},
                )
            )
            return findings  # all further offsets depend on these sizes

    if sb_version == 1:
        return _sweep(path, buf, size, findings)

    # --- address sanity ---------------------------------------------------
    if sb_version == 0:
        base = _uint(buf, sb + 24, off_size)
        eof = _uint(buf, sb + 24 + 2 * off_size, off_size)
        # root symbol table entry → object header address
        ste = sb + 24 + 4 * off_size
        root_hdr_pos = ste + len_size
        min_len = root_hdr_pos + off_size
        if min_len > size:
            findings.append(
                Finding(
                    check_id="HDF5-001",
                    severity=Severity.HIGH,
                    title="superblock truncated",
                    detail=f"v0 superblock needs {min_len} B but file is "
                           f"{size} B",
                    file=path,
                )
            )
            return findings
        root = _uint(buf, root_hdr_pos, off_size)
    else:  # 2 or 3
        base = _uint(buf, sb + 12, off_size)
        eof = _uint(buf, sb + 12 + 2 * off_size, off_size)
        root = _uint(buf, sb + 12 + 3 * off_size, off_size)
        if sb + 12 + 4 * off_size + 4 > size:
            findings.append(
                Finding(
                    check_id="HDF5-001",
                    severity=Severity.HIGH,
                    title="superblock truncated",
                    detail=f"v{sb_version} superblock needs "
                           f"{sb + 12 + 4 * off_size + 4} B but file is "
                           f"{size} B",
                    file=path,
                )
            )
            return findings

    if _is_undefined(eof, off_size):
        findings.append(
            Finding(
                check_id="HDF5-004",
                severity=Severity.MEDIUM,
                title="end-of-file address is undefined",
                detail="every bit set — the file declares no valid end; "
                       "truncation or a hand-built header",
                file=path,
            )
        )
    elif eof > size:
        findings.append(
            Finding(
                check_id="HDF5-004",
                severity=Severity.MEDIUM,
                title="end-of-file address beyond the actual file size",
                detail=f"declared EOF {eof} B, file is {size} B — truncated "
                       "download or hostile padding claim",
                file=path,
                evidence={"declared_eof": eof, "file_size": size},
            )
        )
    if eof < base:
        findings.append(
            Finding(
                check_id="HDF5-004",
                severity=Severity.HIGH,
                title="end-of-file address before base address",
                detail=f"EOF {eof} < base {base} — impossible layout",
                file=path,
            )
        )

    # root group object header address
    limit = eof if 0 < eof <= size else size
    if _is_undefined(root, off_size):
        findings.append(
            Finding(
                check_id="HDF5-005",
                severity=Severity.MEDIUM,
                title="root group object header address is undefined",
                detail="the entry point into the file's object graph points "
                       "nowhere",
                file=path,
            )
        )
    elif root < base or root >= limit:
        findings.append(
            Finding(
                check_id="HDF5-005",
                severity=Severity.HIGH,
                title="root group object header address outside the file",
                detail=f"address {root} not in [{base}, {limit}) — loader "
                       "will read garbage or crash",
                file=path,
                evidence={"root_address": root, "base": base, "limit": limit},
            )
        )

    return _sweep(path, buf, size, findings)


def _sweep(path: str, buf: bytes, size: int, findings: list[Finding]) -> list[Finding]:
    """URL / download-and-execute / long-base64 sweep over the first
    SWEEP_CAP bytes (metadata lives up front; chunked with carry-over so
    boundary matches are not missed).

    Patterns run only inside runs of printable ASCII: that is where
    attributes, link names, and JSON live, and it eliminates false
    positives from random binary data (float tensors, compressed chunks)
    that could otherwise contain a stray `| sh` byte sequence.
    """
    pos = 0
    carry = b""
    while pos < len(buf):
        chunk = buf[pos:pos + SWEEP_CHUNK]
        window = carry + chunk
        for run in PRINTABLE_RUN_RE.findall(window):
            for m in URL_RE.finditer(run):
                findings.append(
                    Finding(
                        check_id="HDF5-006",
                        severity=Severity.LOW,
                        title="URL string inside HDF5 file",
                        detail=f"{m.group(0)[:200]!r} — attributes and link "
                               "names are plain text; verify provenance",
                        file=path,
                        evidence={"url": m.group(0)[:200].decode("ascii", "replace")},
                    )
                )
            if SHELL_PIPE_RE.search(run):
                findings.append(
                    Finding(
                        check_id="HDF5-006",
                        severity=Severity.HIGH,
                        title="download-and-execute string inside HDF5 file",
                        detail="curl/wget/powershell or `| sh` pattern in "
                               "plain text — Keras-model attributes are a "
                               "known place to hide instructions",
                        file=path,
                    )
                )
            if B64_RE.search(run):
                findings.append(
                    Finding(
                        check_id="HDF5-006",
                        severity=Severity.INFO,
                        title="long base64-like blob inside HDF5 file",
                        detail="≥160 chars of base64 alphabet — possible "
                               "hidden payload; not proof of one",
                        file=path,
                    )
                )
        carry = window[-OVERLAP:] if len(window) >= OVERLAP else window
        pos += len(chunk)
        if len(chunk) < SWEEP_CHUNK:
            break
    if size > SWEEP_CAP:
        findings.append(
            Finding(
                check_id="HDF5-006",
                severity=Severity.INFO,
                title="string sweep capped",
                detail=f"file is {size} B; only the first {SWEEP_CAP} B were "
                       "swept (metadata lives up front)",
                file=path,
            )
        )
    # de-duplicate identical findings produced at chunk boundaries
    seen = set()
    out = []
    for f in findings:
        key = (f.check_id, f.title, str(f.evidence))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
