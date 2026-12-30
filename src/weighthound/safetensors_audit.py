"""Static safetensors header audit.

safetensors cannot carry executable code by design (HF security audit,
Trail of Bits 2023) — the format stores tensors as typed data behind a JSON
header. So the threat surface here is *malformed or hidden data*: offsets
pointing outside the file (loader crashes / over-reads), unknown dtypes,
absurd shapes, and metadata strings carrying URLs or commands.

Header layout: u64-le header length | JSON header | tensor data.
"""

from __future__ import annotations

import json
import re
import struct

from .findings import Finding, Severity
from .carving import audit_carving
from .unicode_stego import scan_stego

MAX_HEADER = 64 * 1024 * 1024  # 64 MiB header cap (identify uses the same)
MAX_METADATA_BYTES = 64 * 1024  # >64 KiB of metadata = bloat / hidden payload

KNOWN_DTYPES = {
    "F64", "F32", "F16", "BF16",
    "I64", "I32", "I16", "I8",
    "U8", "U16", "U32", "U64",
    "BOOL",
    "F8_E4M3", "F8_E5M2", "E4M3", "E5M2",
}

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
SHELL_PIPE_RE = re.compile(r"curl\s|wget\s|\|\s*sh\b|\|\s*bash\b|powershell")


def _sweep_strings(obj, file: str, findings: list[Finding]) -> None:
    if isinstance(obj, str):
        findings.extend(scan_stego([("metadata", obj)], file, "ST-006"))
        for m in URL_RE.finditer(obj):
            findings.append(
                Finding(
                    check_id="ST-004",
                    severity=Severity.LOW,
                    title="metadata: URL present",
                    detail=f"{m.group(0)!r} — not malicious by itself; verify provenance",
                    file=file,
                    evidence={"url": m.group(0)},
                )
            )
        if SHELL_PIPE_RE.search(obj):
            findings.append(
                Finding(
                    check_id="ST-004",
                    severity=Severity.HIGH,
                    title="metadata: download-and-execute string",
                    detail=obj[:200],
                    file=file,
                )
            )
    elif isinstance(obj, dict):
        for v in obj.values():
            _sweep_strings(v, file, findings)
    elif isinstance(obj, list):
        for v in obj:
            _sweep_strings(v, file, findings)


def audit_safetensors(path: str, identity=None) -> list[Finding]:
    """Static audit of one safetensors file. Reads the header only."""
    fmt = getattr(identity, "fmt", None) if identity is not None else None
    if fmt is not None and fmt != "safetensors":
        return []
    if fmt is None and not path.lower().endswith(".safetensors"):
        return []

    findings: list[Finding] = []
    try:
        import os

        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(8)
            if len(head) < 8:
                return [
                    Finding(
                        check_id="ST-001",
                        severity=Severity.HIGH,
                        title="file too small for a safetensors header",
                        detail=f"{size} B",
                        file=path,
                    )
                ]
            (hlen,) = struct.unpack("<Q", head)
            if hlen == 0 or hlen > MAX_HEADER or 8 + hlen > size:
                return [
                    Finding(
                        check_id="ST-001",
                        severity=Severity.HIGH,
                        title="impossible header length",
                        detail=f"declared {hlen} B; file is {size} B "
                               "(truncation or hostile header)",
                        file=path,
                        evidence={"declared": hlen, "file_size": size},
                    )
                ]
            fh.seek(8)
            raw = fh.read(hlen)
    except OSError as exc:
        return [Finding(check_id="ST-001", severity=Severity.HIGH,
                        title="cannot read file", detail=str(exc), file=path)]

    try:
        header = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return [
            Finding(
                check_id="ST-001",
                severity=Severity.HIGH,
                title="header is not valid JSON",
                detail=f"{exc} — file claims safetensors layout but header is garbage "
                       "(could be a mislabelled or corrupted artifact)",
                file=path,
            )
        ]

    if not isinstance(header, dict):
        return [
            Finding(
                check_id="ST-002",
                severity=Severity.HIGH,
                title="header JSON is not an object",
                detail=f"top-level type {type(header).__name__}",
                file=path,
            )
        ]

    data_region_start = 8 + hlen
    data_region_end = size
    data_region_size = data_region_end - data_region_start
    intervals: list[tuple[int, int, str]] = []  # (start, end, key) for overlap pass

    metadata = header.get("__metadata__")
    if metadata is not None:
        meta_bytes = len(json.dumps(metadata).encode("utf-8"))
        if meta_bytes > MAX_METADATA_BYTES:
            findings.append(
                Finding(
                    check_id="ST-005",
                    severity=Severity.LOW,
                    title="bloated __metadata__",
                    detail=f"{meta_bytes} B of metadata (> {MAX_METADATA_BYTES} B cap) — "
                           "a place to hide payloads in plain sight",
                    file=path,
                    evidence={"metadata_bytes": meta_bytes},
                )
            )
        _sweep_strings(metadata, path, findings)

    for key, entry in header.items():
        if key == "__metadata__":
            continue
        if not isinstance(entry, dict):
            findings.append(
                Finding(
                    check_id="ST-002",
                    severity=Severity.HIGH,
                    title=f"tensor '{key}': entry is not an object",
                    detail=f"type {type(entry).__name__}",
                    file=path,
                )
            )
            continue

        dtype = entry.get("dtype")
        shape = entry.get("shape")
        offs = entry.get("data_offsets")

        if not isinstance(dtype, str) or dtype not in KNOWN_DTYPES:
            findings.append(
                Finding(
                    check_id="ST-003",
                    severity=Severity.LOW,
                    title=f"tensor '{key}': unknown dtype {dtype!r}",
                    detail="not in the known safetensors dtype set — may be a new "
                           "format extension or a mislabelled artifact",
                    file=path,
                    evidence={"dtype": dtype},
                )
            )

        if not isinstance(shape, list) or not all(isinstance(d, int) for d in shape):
            findings.append(
                Finding(
                    check_id="ST-004",
                    severity=Severity.MEDIUM,
                    title=f"tensor '{key}': malformed shape",
                    detail=f"shape={shape!r}",
                    file=path,
                )
            )
        else:
            if any(d < 0 for d in shape):
                findings.append(
                    Finding(
                        check_id="ST-004",
                        severity=Severity.HIGH,
                        title=f"tensor '{key}': negative dimension",
                        detail=f"shape={shape!r}",
                        file=path,
                    )
                )
            else:
                n = 1
                for d in shape:
                    n *= d
                if n > 1 << 48:
                    findings.append(
                        Finding(
                            check_id="ST-004",
                            severity=Severity.MEDIUM,
                            title=f"tensor '{key}': dimension product beyond 2^48",
                            detail=f"shape={shape!r} → {n} elements (CWE-190 class)",
                            file=path,
                            evidence={"shape": shape, "n_elems": n},
                        )
                    )

        if not isinstance(offs, list) or len(offs) != 2 or not all(
            isinstance(o, int) for o in offs
        ):
            findings.append(
                Finding(
                    check_id="ST-002",
                    severity=Severity.HIGH,
                    title=f"tensor '{key}': malformed data_offsets",
                    detail=f"data_offsets={offs!r}",
                    file=path,
                )
            )
            continue

        start, end = offs
        if start < 0 or end < start:
            findings.append(
                Finding(
                    check_id="ST-002",
                    severity=Severity.HIGH,
                    title=f"tensor '{key}': invalid data_offsets range",
                    detail=f"[{start}, {end}]",
                    file=path,
                )
            )
        elif end > data_region_size:
            findings.append(
                Finding(
                    check_id="ST-002",
                    severity=Severity.HIGH,
                    title=f"tensor '{key}': data_offsets beyond end of file",
                    detail=f"[{start}, {end}] but data region is only {data_region_size} B "
                           "— loader over-read or hidden trailing payload",
                    file=path,
                    evidence={"offsets": offs, "data_region": data_region_size},
                )
            )
        else:
            intervals.append((start, end, key))

    # True-overlap pass: order-independent (a shuffled-but-valid layout is
    # legal; two tensors claiming the same bytes is not).
    intervals.sort()
    run_end, run_key = -1, None
    for s, e, k in intervals:
        if run_key is not None and s < run_end:
            findings.append(
                Finding(
                    check_id="ST-002",
                    severity=Severity.MEDIUM,
                    title=f"tensor '{k}': data region overlaps '{run_key}'",
                    detail=f"[{s}, {e}] starts before '{run_key}' ends at {run_end} — "
                           "two tensors claim the same bytes",
                    file=path,
                )
            )
        if e > run_end:
            run_end, run_key = e, k

    # --- leftover-bytes carving (ST-007) ---
    # `intervals` holds the valid (start, end) ranges relative to the data
    # region (sorted above); shared/overlapping storage merges naturally in
    # the union. safetensors sizes are exact (data_offsets are explicit),
    # so the entropy measurement always applies here.
    carving_spans = [
        (data_region_start + s, data_region_start + e) for s, e, _k in intervals
    ]
    try:
        with open(path, "rb") as fh:
            findings.extend(audit_carving(
                fh, carving_spans, size, data_region_start, path, "ST-007",
                label="data region",
            ))
    except OSError:
        pass  # unreadable → identify/scan already reported the error

    return findings