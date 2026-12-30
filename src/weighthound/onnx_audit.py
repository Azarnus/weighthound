"""Static ONNX audit — protobuf wire-format walk of a ModelProto.

ONNX files are serialized protobufs (onnx.proto, proto2 subset). There is
no magic number — identification is extension-based — so this module also
*validates the content*: a .onnx file whose bytes are not a parseable
ModelProto is itself a finding (mislabelled or hostile artifact).

Field numbers pinned to onnx/onnx `onnx.proto` (fetched 2026-12-26, main):
  ModelProto: 1=ir_version (int64)  2=producer_name  3=producer_version
              4=domain  5=model_version  6=doc_string  7=graph (GraphProto)
              8=opset_import (repeated OperatorSetIdProto)
              14=metadata_props (repeated StringStringEntryProto)
              20=training_info  25=functions  26=configuration
  OperatorSetIdProto: 1=domain (string)  2=version (int64)
  GraphProto:         2=name  10=doc_string  (only these two are swept)
  StringStringEntryProto: 1=key  2=value
  IR_VERSION enum max = 14 (2026-09-18); current opset ~22 (2026).

Empirical anchor (2026-12-26): real tiny-mnist.onnx (CNTK producer,
ir_version 7) begins `08 07 12 04 'CNTK' 1a 05 '2.5.1'` — matches the
proto exactly (field 1 varint, field 2 len-4, field 3 len-5).

Protobuf wire format (protobuf.dev encoding guide): tag = varint
(field_nr << 3 | wire_type); wire types 0=varint 1=fixed64 2=len-delim
5=fixed32 (3/4 = deprecated groups, never emitted by ONNX's proto2
subset). This is a parser — nothing is ever executed.
"""

from __future__ import annotations

import re

from .findings import Finding, Severity
from .unicode_stego import scan_stego

# Sanity headroom over the pinned maxima (IR_VERSION 14, opset ~22).
IR_VERSION_MAX = 50
OPSET_VERSION_MAX = 100
STRING_FIELD_CAP = 1 * 1024 * 1024  # sweep at most 1 MiB per string field

# Domains seen in the wild / spec ecosystem; anything else non-empty = INFO.
KNOWN_DOMAINS = {
    "",  # ai.onnx (the default operator set)
    "ai.onnx",
    "ai.onnx.ml",
    "ai.onnx.preview.training",
    "com.microsoft",
    "com.microsoft.cognitiveservices",
    "com.nvidia",
    "org.pytorch",
    "org.tensorflow",
    "ai.khronos",
}

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
SHELL_PIPE_RE = re.compile(r"curl\s|wget\s|\|\s*sh\b|\|\s*bash\b|powershell")
B64_RE = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")

# ModelProto string fields worth sweeping (field no -> name).
_STRING_FIELDS = {2: "producer_name", 3: "producer_version", 4: "domain",
                  6: "doc_string"}


class _WireError(ValueError):
    """Malformed protobuf wire data — caller turns it into a finding."""


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Read a protobuf varint at pos. Max 10 bytes (protobuf spec)."""
    result = 0
    shift = 0
    for i in range(10):
        if pos >= len(buf):
            raise _WireError("varint runs past end of data")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise _WireError("varint longer than 10 bytes")


def walk(buf: bytes, start: int, end: int, depth: int = 0):
    """Yield (field_no, wire_type, value) for one message's fields.

    value: int for varint/fixed wire types, (vstart, vend) byte-range for
    length-delimited. Raises _WireError on malformed input. No payload is
    ever copied wholesale — ranges only.
    """
    if depth > 3:
        return
    pos = start
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        field_no, wire = tag >> 3, tag & 7
        if field_no == 0:
            raise _WireError(f"field number 0 at offset {pos}")
        if wire == 0:
            value, pos = _read_varint(buf, pos)
        elif wire == 1:
            if pos + 8 > end:
                raise _WireError("fixed64 runs past end of message")
            value = int.from_bytes(buf[pos:pos + 8], "little")
            pos += 8
        elif wire == 2:
            length, pos = _read_varint(buf, pos)
            if length > end - pos:
                raise _WireError(
                    f"field {field_no}: length {length} exceeds message "
                    f"(truncated or hostile)"
                )
            value = (pos, pos + length)
            pos += length
        elif wire == 5:
            if pos + 4 > end:
                raise _WireError("fixed32 runs past end of message")
            value = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        else:
            raise _WireError(
                f"field {field_no}: wire type {wire} (deprecated group / "
                "invalid) — never valid in ONNX proto2 subset"
            )
        yield field_no, wire, value


def _sweep(text: str, file: str, where: str, findings: list[Finding]) -> None:
    findings.extend(scan_stego([(where, text)], file, "ONNX-006"))
    for m in URL_RE.finditer(text):
        findings.append(
            Finding(
                check_id="ONNX-004",
                severity=Severity.LOW,
                title=f"{where}: URL present",
                detail=f"{m.group(0)!r} — not malicious by itself; verify "
                       "provenance",
                file=file,
                evidence={"url": m.group(0)},
            )
        )
    if SHELL_PIPE_RE.search(text):
        findings.append(
            Finding(
                check_id="ONNX-004",
                severity=Severity.HIGH,
                title=f"{where}: download-and-execute string",
                detail=text[:200],
                file=file,
            )
        )
    if B64_RE.search(text):
        findings.append(
            Finding(
                check_id="ONNX-004",
                severity=Severity.INFO,
                title=f"{where}: long base64-like blob",
                detail="≥160 chars of base64 alphabet in a string field — "
                       "possible hidden payload; not proof of one",
                file=file,
            )
        )


def audit_onnx(path: str, identity=None) -> list[Finding]:
    """Static audit of one ONNX file. Parses the protobuf wire format only."""
    fmt = getattr(identity, "fmt", None) if identity is not None else None
    if fmt is not None and fmt != "onnx":
        return []
    if fmt is None and not path.lower().endswith(".onnx"):
        return []

    findings: list[Finding] = []
    try:
        import os

        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            buf = fh.read()
    except OSError as exc:
        return [Finding(check_id="ONNX-001", severity=Severity.HIGH,
                        title="cannot read file", detail=str(exc), file=path)]

    if size == 0:
        return [
            Finding(
                check_id="ONNX-001",
                severity=Severity.HIGH,
                title="empty file with .onnx extension",
                detail="no ModelProto content at all",
                file=path,
            )
        ]

    # --- top-level walk -------------------------------------------------
    ir_version: int | None = None
    opsets: list[tuple[str, int]] = []
    strings: list[tuple[str, str]] = []  # (where, text)
    truncated = False
    wire_err: _WireError | None = None

    try:
        for field_no, wire, value in walk(buf, 0, size):
            if field_no == 1 and wire == 0:
                ir_version = value
            elif field_no == 8 and wire == 2:
                # OperatorSetIdProto sub-message
                domain, version = "", None
                for sf, sw, sv in walk(buf, value[0], value[1], depth=1):
                    if sf == 1 and sw == 2:
                        domain = buf[sv[0]:sv[1]].decode("utf-8", "replace")
                    elif sf == 2 and sw == 0:
                        version = sv
                opsets.append((domain, version if version is not None else -1))
            elif field_no == 7 and wire == 2:
                # GraphProto: sweep name (2) and doc_string (10) only —
                # deeper fields are node/tensor binaries, not swept.
                for gf, gw, gv in walk(buf, value[0], value[1], depth=1):
                    if gf in (2, 10) and gw == 2:
                        t = buf[gv[0]:gv[1]][:STRING_FIELD_CAP]
                        try:
                            strings.append((f"graph.{'name' if gf == 2 else 'doc_string'}",
                                            t.decode("utf-8", "replace")))
                        except Exception:
                            pass
            elif field_no == 14 and wire == 2:
                # StringStringEntryProto: key (1), value (2)
                for mf, mw, mv in walk(buf, value[0], value[1], depth=1):
                    if mf in (1, 2) and mw == 2:
                        t = buf[mv[0]:mv[1]][:STRING_FIELD_CAP]
                        strings.append((f"metadata_props.{'key' if mf == 1 else 'value'}",
                                        t.decode("utf-8", "replace")))
            elif field_no in _STRING_FIELDS and wire == 2:
                t = buf[value[0]:value[1]][:STRING_FIELD_CAP]
                try:
                    strings.append((_STRING_FIELDS[field_no],
                                    t.decode("utf-8", "replace")))
                except Exception:
                    findings.append(
                        Finding(
                            check_id="ONNX-001",
                            severity=Severity.MEDIUM,
                            title=f"{_STRING_FIELDS[field_no]}: not valid UTF-8",
                            detail="string fields must be UTF-8 (proto2 "
                                   "`string` type) — invalid encoding is "
                                   "suspicious",
                            file=path,
                        )
                    )
    except _WireError as exc:
        wire_err = exc
    except RecursionError:
        wire_err = _WireError("nesting too deep")

    if wire_err is not None:
        msg = str(wire_err)
        if "exceeds message" in msg or "past end" in msg:
            findings.append(
                Finding(
                    check_id="ONNX-003",
                    severity=Severity.HIGH,
                    title="protobuf field runs past end of file — truncated "
                          "or hostile",
                    detail=f"{msg} (file is {size} B)",
                    file=path,
                    evidence={"error": msg, "file_size": size},
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="ONNX-001",
                    severity=Severity.HIGH,
                    title="file claims .onnx but is not a parseable protobuf "
                          "ModelProto",
                    detail=f"{msg} — mislabelled, corrupted, or hostile "
                           "artifact",
                    file=path,
                    evidence={"error": msg},
                )
            )
        return findings

    # --- ONNX-002: ir_version / opset sanity -----------------------------
    if ir_version is None:
        findings.append(
            Finding(
                check_id="ONNX-002",
                severity=Severity.MEDIUM,
                title="ir_version absent",
                detail="the spec says ModelProto.ir_version MUST be present "
                       "(field 1)",
                file=path,
            )
        )
    elif ir_version < 1 or ir_version > IR_VERSION_MAX:
        findings.append(
            Finding(
                check_id="ONNX-002",
                severity=Severity.MEDIUM,
                title=f"ir_version {ir_version} out of plausible range",
                detail=f"known IR_VERSION values run 1..14 (2017..2026); "
                       f"allowing headroom up to {IR_VERSION_MAX}",
                file=path,
                evidence={"ir_version": ir_version},
            )
        )
    if not opsets:
        findings.append(
            Finding(
                check_id="ONNX-002",
                severity=Severity.MEDIUM,
                title="no opset_import entry",
                detail="the spec says every ModelProto MUST declare at least "
                       "one operator set",
                file=path,
            )
        )
    for domain, version in opsets:
        if version > OPSET_VERSION_MAX:
            findings.append(
                Finding(
                    check_id="ONNX-002",
                    severity=Severity.MEDIUM,
                    title=f"opset version {version} out of plausible range",
                    detail=f"domain={domain!r}; current ONNX opsets are in "
                           f"the low 20s (2026), allowing headroom up to "
                           f"{OPSET_VERSION_MAX}",
                    file=path,
                    evidence={"domain": domain, "version": version},
                )
            )
        # --- ONNX-005: unusual domain (INFO) -----------------------------
        if domain and domain not in KNOWN_DOMAINS:
            findings.append(
                Finding(
                    check_id="ONNX-005",
                    severity=Severity.INFO,
                    title=f"unusual opset domain {domain!r}",
                    detail="not in the known domain set — legitimate for "
                           "vendor extensions, but worth a glance",
                    file=path,
                    evidence={"domain": domain},
                )
            )

    # --- ONNX-004: string sweep ------------------------------------------
    for where, text in strings:
        _sweep(text, path, where, findings)

    return findings
