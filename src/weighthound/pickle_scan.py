"""Static pickle scan — detect RCE payloads WITHOUT ever unpickling.

The pickle format can embed arbitrary code execution at load time (the
JFrog-2024 vector: ~100 malicious models on HF carrying reverse shells).
This module walks the opcode stream with stdlib `pickletools` — a *parser*,
never an executor — plus raw-byte heuristics. Nothing in here calls
pickle.load, torch.load, or any deserializer.

Threat model notes:
- `os.system` pickles as GLOBAL 'posix'/'system' on Linux but 'nt'/'system'
  on Windows (fixture disassembly 2026-12-26; both aliases confirmed by
  the first cross-platform CI run, 2026-12-29). The table and the
  exec-prefix rule cover both — the verdict on a file must never depend
  on the scanning host.
- Nested pickles (a pickle stream hidden inside a bytes operand) are a known
  detection-evasion trick; we detect and recurse (depth-capped).
- Zip containers (torch .bin/.pt) are read entry-by-entry into memory with
  pre-read size caps — a hostile central directory cannot make us allocate
  unboundedly, and nothing is ever extracted to disk.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Iterator

from .findings import Finding, Severity

MAX_PICKLE_ENTRY = 256 * 1024 * 1024  # per-entry scan cap (zip-bomb guard)
MAX_NESTED_DEPTH = 3
MAX_STREAMS = 64  # cap on concatenated streams (real-file lesson, 2026-12-26)

# --- dangerous globals: (module, name) → severity ---------------------------
# Curated, conservative. CRITICAL = direct code/command execution primitives;
# HIGH = network/file/FFI exfil-or-load vectors; MEDIUM = wrapper gadgets
# commonly abused to reach the CRITICAL/HIGH entries obliquely.
DANGEROUS_GLOBALS: dict[tuple[str, str], Severity] = {
    ("os", "system"): Severity.CRITICAL,
    ("os", "popen"): Severity.CRITICAL,
    ("os", "fork"): Severity.HIGH,
    ("os", "kill"): Severity.MEDIUM,
    ("os", "remove"): Severity.MEDIUM,
    ("os", "removedirs"): Severity.MEDIUM,
    ("posix", "system"): Severity.CRITICAL,
    ("posix", "fork"): Severity.HIGH,
    ("posix", "kill"): Severity.MEDIUM,
    ("posix", "execv"): Severity.CRITICAL,
    ("nt", "system"): Severity.CRITICAL,  # Windows alias of os.system (C3)
    ("subprocess", "Popen"): Severity.CRITICAL,
    ("builtins", "eval"): Severity.CRITICAL,
    ("builtins", "exec"): Severity.CRITICAL,
    ("builtins", "__import__"): Severity.CRITICAL,
    ("builtins", "compile"): Severity.HIGH,
    ("builtins", "open"): Severity.HIGH,
    ("io", "open"): Severity.HIGH,
    ("socket", "socket"): Severity.HIGH,
    ("urllib.request", "urlopen"): Severity.HIGH,
    ("urllib.request", "urlretrieve"): Severity.HIGH,
    ("shutil", "rmtree"): Severity.HIGH,
    ("ctypes", "CDLL"): Severity.HIGH,
    ("pickle", "loads"): Severity.HIGH,
    ("pickle", "load"): Severity.HIGH,
    ("operator", "attrgetter"): Severity.MEDIUM,
    ("functools", "partial"): Severity.MEDIUM,
    ("code", "InteractiveInterpreter"): Severity.MEDIUM,
}

# Whole-module = always hostile in a model artifact.
DANGEROUS_MODULES = {
    "subprocess": Severity.CRITICAL,
    "commands": Severity.CRITICAL,  # py2 legacy, still seen in the wild
    "pty": Severity.CRITICAL,
}

# os/posix/nt name prefixes that are execution primitives even if unlisted.
OS_EXEC_PREFIXES = ("exec", "spawn", "fork", "system", "popen")

# Globals expected in legitimate torch/numpy artifacts → no finding.
ALLOW_MODULE_PREFIXES = ("torch", "numpy", "collections", "copyreg", "_codecs")
ALLOW_EXACT = {
    ("collections", "OrderedDict"),
    ("collections", "defaultdict"),
    ("copyreg", "_reconstructor"),
}

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
SHELL_PIPE_RE = re.compile(r"curl\s|wget\s|\|\s*sh\b|\|\s*bash\b|powershell")
B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")


class PickleScanAbort(Exception):
    """Raised when a stream cannot be safely scanned (size, corruption)."""


def _is_nested_pickle(data: bytes) -> bool:
    return data[:1] == b"\x80" and data[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05") or \
        data[:4] == b"PK\x03\x04"


def _scan_one_stream(data: bytes, file: str, depth: int, entry: str) -> tuple[list[Finding], int | None]:
    """Walk ONE pickle byte stream (genops stops at the first STOP).

    Returns (findings, end_offset). end_offset is None when the stream is
    truncated/malformed and scanning could not complete.
    """
    import pickletools

    findings: list[Finding] = []
    str_stack: list[str] = []
    where = f"{file}{entry}" if entry else file
    end: int | None = None

    try:
        ops = list(pickletools.genops(io.BytesIO(data)))
    except (EOFError, ValueError, MemoryError, IndexError, AttributeError,
            KeyError, TypeError, OverflowError) as exc:
        findings.append(
            Finding(
                check_id="PICKLE-004",
                severity=Severity.INFO,
                title="pickle stream truncated or malformed",
                detail=f"{exc.__class__.__name__}: {exc} — scan stopped early; "
                       "a hostile stream may be designed to break parsers",
                file=where,
            )
        )
        return findings, None

    for info, arg, pos in ops:
        name = info.name

        if name == "STOP":
            end = pos + 1  # STOP is a 1-byte opcode; stream ends here
            break

        if name in ("BINUNICODE", "SHORT_BINUNICODE", "UNICODE", "BINUNICODE8"):
            if isinstance(arg, str):
                str_stack.append(arg)
                if len(str_stack) > 64:
                    str_stack = str_stack[-64:]
        elif name == "GLOBAL":
            # protocol ≤2: the operand ITSELF is "module name" (whitespace-
            # separated, possibly \n-terminated). Real-file lesson 2026-12-26
            # (tiny-distilbert): reading the string stack here instead yields
            # garbage like "?.distilbert...weight".
            s = (arg if isinstance(arg, str) else "").replace("\n", " ").strip()
            if " " in s:
                mod, fn = s.rsplit(" ", 1)
            elif len(str_stack) >= 2:
                mod, fn = str_stack[-2], str_stack[-1]
            else:
                mod, fn = s or "?", "?"
            findings.extend(_judge_global(mod, fn, where, pos))
            str_stack.clear()
        elif name == "STACK_GLOBAL":
            # protocol ≥4: module and name are the two most recent strings
            mod = str_stack[-2] if len(str_stack) >= 2 else "?"
            fn = str_stack[-1] if str_stack else "?"
            findings.extend(_judge_global(mod, fn, where, pos))
            str_stack.clear()
        elif name in ("INST", "OBJ"):
            # protocol 0/1: single "module name" operand (may contain \n)
            s = arg if isinstance(arg, str) else ""
            parts = s.replace("\n", " ").split()
            mod, fn = (parts[0], parts[1]) if len(parts) >= 2 else ("?", s)
            findings.extend(_judge_global(mod, fn, where, pos))
            str_stack.clear()
        elif name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
            if isinstance(arg, (bytes, bytearray)) and _is_nested_pickle(bytes(arg)):
                if depth < MAX_NESTED_DEPTH:
                    findings.append(
                        Finding(
                            check_id="PICKLE-002",
                            severity=Severity.LOW,
                            title="nested pickle stream inside bytes operand",
                            detail=f"{len(arg)} bytes at offset {pos} — nested pickles are "
                                   "a known detection-evasion trick; recursing (depth-capped)",
                            file=where,
                            evidence={"offset": pos, "size": len(arg)},
                        )
                    )
                    findings.extend(_scan_all_streams(bytes(arg), file, depth + 1, entry))
                else:
                    # Bounty B2 (2026-12-28): hitting the cap must be VISIBLE.
                    # Silently stopping would hide deeper payloads and break
                    # the tool's honesty contract (coverage gaps get reported).
                    findings.append(
                        Finding(
                            check_id="PICKLE-002",
                            severity=Severity.INFO,
                            title="nested pickle at depth cap — not inspected further",
                            detail=f"{len(arg)} bytes at offset {pos} — recursion "
                                   f"stopped at the depth cap ({MAX_NESTED_DEPTH}); "
                                   "pickles nested deeper than this are NOT scanned",
                            file=where,
                            evidence={"offset": pos, "size": len(arg), "depth": depth},
                        )
                    )
        elif isinstance(arg, str):
            # string-operand sweep (covers keys, values, anything textual)
            for m in URL_RE.finditer(arg):
                findings.append(
                    Finding(
                        check_id="PICKLE-003",
                        severity=Severity.LOW,
                        title="URL string inside pickle",
                        detail=f"{m.group(0)!r} at offset {pos}",
                        file=where,
                        evidence={"offset": pos, "url": m.group(0)},
                    )
                )
            if SHELL_PIPE_RE.search(arg):
                findings.append(
                    Finding(
                        check_id="PICKLE-003",
                        severity=Severity.HIGH,
                        title="download-and-execute string inside pickle",
                        detail=f"{arg[:160]!r} at offset {pos}",
                        file=where,
                        evidence={"offset": pos},
                    )
                )
            elif B64_BLOB_RE.search(arg):
                findings.append(
                    Finding(
                        check_id="PICKLE-003",
                        severity=Severity.INFO,
                        title="long base64-like string inside pickle",
                        detail=f"{len(arg)} chars at offset {pos} — could hide a payload",
                        file=where,
                        evidence={"offset": pos, "length": len(arg)},
                    )
                )

    return findings, end


def _scan_all_streams(data: bytes, file: str, depth: int = 0, entry: str = "") -> list[Finding]:
    """Scan potentially-concatenated pickle streams.

    Real-file lesson (2026-12-26, tiny-distilbert pytorch_model.bin): the
    file began with TWO small pickles (a huge integer, then 1001) before the
    real torch payload. genops stops at the first STOP, so a naive scan sees
    only stream 1 and misses everything after — a hostile file could hide its
    payload the same way. We resume after each STOP when the next byte starts
    a new PROTO stream; a stream-count cap bounds the work. Trailing
    non-pickle bytes (e.g. legacy torch raw storage data) end the scan.
    """
    findings: list[Finding] = []
    pos = 0
    count = 0
    while pos < len(data):
        count += 1
        if count > MAX_STREAMS:
            findings.append(
                Finding(
                    check_id="PICKLE-004",
                    severity=Severity.INFO,
                    title=f"more than {MAX_STREAMS} concatenated pickle streams",
                    detail="scan capped — payloads in later streams were not examined",
                    file=file,
                )
            )
            break
        sub, end = _scan_one_stream(data[pos:], file, depth, entry)
        findings.extend(sub)
        if end is None:
            break  # truncated/malformed — already reported by the sub-scan
        pos += end
        if pos < len(data) and data[pos : pos + 1] != b"\x80":
            break  # trailing non-PROTO data (raw tensor bytes etc.) — normal
    return findings


def _judge_global(mod: str, fn: str, where: str, pos: int) -> list[Finding]:
    out: list[Finding] = []
    key = (mod, fn)

    sev = DANGEROUS_GLOBALS.get(key)
    if sev is None and mod in DANGEROUS_MODULES:
        sev = DANGEROUS_MODULES[mod]
    if sev is None and (mod in ("os", "posix", "nt")) and fn.startswith(OS_EXEC_PREFIXES):
        sev = Severity.CRITICAL

    if sev is not None:
        out.append(
            Finding(
                check_id="PICKLE-001",
                severity=sev,
                title=f"dangerous global reference: {mod}.{fn}",
                detail=f"GLOBAL/STACK_GLOBAL at offset {pos} — loading this file would "
                       f"be able to call {mod}.{fn}",
                file=where,
                evidence={"module": mod, "name": fn, "offset": pos},
            )
        )
        return out

    if key in ALLOW_EXACT or mod.startswith(ALLOW_MODULE_PREFIXES):
        return out  # expected in legitimate torch/numpy artifacts

    out.append(
        Finding(
            check_id="PICKLE-001",
            severity=Severity.INFO,
            title=f"unusual global reference: {mod}.{fn}",
            detail=f"offset {pos} — not dangerous per se, not a known torch/numpy "
                   "artifact global either; verify provenance",
            file=where,
            evidence={"module": mod, "name": fn, "offset": pos},
        )
    )
    return out


def _scan_zip(path: str, file: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(path) as zf:
            for zi in zf.infolist():
                base = zi.filename.rsplit("/", 1)[-1]
                if not (base.endswith(".pkl") or base.endswith(".pickle") or base == "data.pkl"):
                    continue
                if zi.file_size > MAX_PICKLE_ENTRY:
                    findings.append(
                        Finding(
                            check_id="PICKLE-004",
                            severity=Severity.LOW,
                            title="pickle entry too large to scan safely",
                            detail=f"{zi.filename}: declared {zi.file_size} B > cap "
                                   f"{MAX_PICKLE_ENTRY} B — not scanned (zip-bomb guard)",
                            file=file,
                            evidence={"entry": zi.filename, "size": zi.file_size},
                        )
                    )
                    continue
                try:
                    data = zf.read(zi)  # into memory only; never extracted
                except (zipfile.BadZipFile, RuntimeError, MemoryError) as exc:
                    findings.append(
                        Finding(
                            check_id="PICKLE-004",
                            severity=Severity.MEDIUM,
                            title="pickle entry unreadable",
                            detail=f"{zi.filename}: {exc}",
                            file=file,
                        )
                    )
                    continue
                findings.extend(_scan_all_streams(data, file, 0, entry=f"::{zi.filename}"))
    except (zipfile.BadZipFile, NotImplementedError) as exc:
        # NotImplementedError: Python's zipfile refuses unknown extract
        # versions outright (bounty B3, 2026-12-28) — same handling as a
        # corrupt zip: a finding, never an aborted scan.
        findings.append(
            Finding(
                check_id="PICKLE-004",
                severity=Severity.HIGH,
                title="PK magic but zip unreadable",
                detail=str(exc),
                file=file,
            )
        )
    except OSError as exc:
        findings.append(
            Finding(
                check_id="PICKLE-004",
                severity=Severity.HIGH,
                title="cannot read file",
                detail=str(exc),
                file=file,
            )
        )
    return findings


def audit_pickle(path: str, identity=None) -> list[Finding]:
    """Full static scan of one pickle-based file. NEVER unpickles."""
    fmt = getattr(identity, "fmt", None) if identity is not None else None
    if fmt is not None and fmt not in ("pytorch-zip", "pickle"):
        return []
    if fmt is None:
        # unknown format: only proceed for pickle-ish extensions
        import os
        if not path.lower().endswith((".pkl", ".pt", ".pth", ".bin", ".ckpt")):
            return []

    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return []

    if head[:4] == b"PK\x03\x04":
        return _scan_zip(path, path)
    if head[:1] == b"\x80" and head[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
        import os
        size = os.path.getsize(path)
        if size > MAX_PICKLE_ENTRY:
            return [
                Finding(
                    check_id="PICKLE-004",
                    severity=Severity.LOW,
                    title="raw pickle too large to scan safely",
                    detail=f"{size} B > cap {MAX_PICKLE_ENTRY} B",
                    file=path,
                )
            ]
        with open(path, "rb") as fh:
            data = fh.read()
        return _scan_all_streams(data, path, 0, entry="")
    return []