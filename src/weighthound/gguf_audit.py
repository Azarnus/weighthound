"""Static GGUF audit: parser-exploit anomalies, hostile templates, odd metadata.

Threat classes covered (from the 2026-12 research pass, see STATE.md):
  - memory-safety CVE class in parsers (CVE-2024-41130, CVE-2025-53630,
    CVE-2026-7482): declared offsets/dims/lengths exceeding the real file.
  - chat-template-as-code (CVE-2024-34359 Jinja2 SSTI class): dunder chains,
    gadget pipes, shell/command strings inside tokenizer.chat_template.
  - suspicious metadata: URLs, curl|sh-style strings outside the template.

Design rule: findings must be *fact-based* (byte-level evidence), never
speculative. An unusual-but-valid file gets INFO at most.
"""

from __future__ import annotations

import re
from typing import Any

from .findings import Finding, Severity
from .gguf_parser import GgufFile, GgufParseError, parse_gguf
from .carving import audit_carving
from .unicode_stego import scan_stego
from .prompt_audit import scan_injection

# --- Jinja2 SSTI / template-as-code patterns (static string scan only;
# --- templates are NEVER rendered, by anyone, ever)
TEMPLATE_PATTERNS: list[tuple[str, str, Severity]] = [
    # dunder escape chains — the classic Jinja sandbox-escape gadgets
    (r"__class__", "dunder __class__ access", Severity.HIGH),
    (r"__globals__", "dunder __globals__ access", Severity.HIGH),
    (r"__builtins__", "dunder __builtins__ access", Severity.HIGH),
    (r"__subclasses__", "dunder __subclasses__ access", Severity.HIGH),
    (r"__mro__", "dunder __mro__ access", Severity.HIGH),
    (r"__reduce__", "dunder __reduce__ access", Severity.HIGH),
    (r"__import__", "dunder __import__ access", Severity.HIGH),
    (r"__dict__", "dunder __dict__ access", Severity.MEDIUM),
    # gadget pipes
    (r"\|\s*attr\b", "Jinja |attr gadget pipe", Severity.HIGH),
    (r"\|\s*map\s*\(", "Jinja |map gadget pipe", Severity.HIGH),
    (r"\|\s*join\b", "Jinja |join pipe (exfil gadget)", Severity.MEDIUM),
    (r"\|\s*batch\b", "Jinja |batch pipe", Severity.LOW),
    # shell / command execution strings
    (r"os\.popen|os\.system|subprocess|popen\s*\(", "shell-execution reference", Severity.HIGH),
    (r"\beval\s*\(|\bexec\s*\(|\bcompile\s*\(", "dynamic-code reference", Severity.HIGH),
    (r"\{%\s*(import|include|extends)\b", "Jinja import/include/extends tag", Severity.MEDIUM),
    (r"\brequest\b|\bsession\b|\bconfig\b\s*\[", "framework object reference", Severity.LOW),
    (r"curl\s|wget\s|\|\s*sh\b|\|\s*bash\b|powershell", "download-and-execute string", Severity.HIGH),
]

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
# base64-ish blob heuristic (only inside templates; metadata gets URL check)
B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")


def scan_jinja_template(text: str, *, file: str = "") -> list[Finding]:
    """Static pattern scan of a chat template. The template is never rendered."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for pattern, label, sev in TEMPLATE_PATTERNS:
        m = re.search(pattern, text)
        if m and label not in seen:
            seen.add(label)
            findings.append(
                Finding(
                    check_id="GGUF-007",
                    severity=sev,
                    title=f"chat template: {label}",
                    detail=f"matched {m.group(0)!r} at offset {m.start()}",
                    file=file,
                    evidence={"pattern": pattern, "offset": m.start()},
                )
            )
    m = B64_BLOB_RE.search(text)
    if m:
        findings.append(
            Finding(
                check_id="GGUF-007",
                severity=Severity.LOW,
                title="chat template: long base64-like blob",
                detail=f"{len(m.group(0))} chars at offset {m.start()} — could be encoded payload",
                file=file,
                evidence={"offset": m.start(), "length": len(m.group(0))},
            )
        )
    return findings


def _scan_metadata_values(g: GgufFile, file: str) -> list[Finding]:
    """URLs / download-and-run strings in string KVs.

    Exclusions (real-file lesson, 2026-12-26 — qwen3-vl blob false positive):
      - tokenizer.chat_template → scanned separately by GGUF-007 (the only
        code-like part of the tokenizer).
      - all other tokenizer.* keys → vocabulary/config *data* tables. BPE
        merge/token lists legitimately contain strings like 'curl', 'sh',
        URLs — a tokenizer must be able to encode any text. Scanning them
        produces false positives; they carry no executable semantics.
    """
    findings: list[Finding] = []

    def walk(obj: Any, key: str) -> None:
        if isinstance(obj, str):
            for m in URL_RE.finditer(obj):
                findings.append(
                    Finding(
                        check_id="GGUF-008",
                        severity=Severity.LOW,
                        title=f"metadata '{key}': URL present",
                        detail=f"{m.group(0)!r} — not malicious by itself; verify provenance",
                        file=file,
                        evidence={"key": key, "url": m.group(0)},
                    )
                )
            if re.search(r"curl\s|wget\s|\|\s*sh\b|\|\s*bash\b", obj):
                findings.append(
                    Finding(
                        check_id="GGUF-008",
                        severity=Severity.HIGH,
                        title=f"metadata '{key}': download-and-execute string",
                        detail=obj[:200],
                        file=file,
                        evidence={"key": key},
                    )
                )
        elif isinstance(obj, list):
            for item in obj:
                walk(item, key)

    for key, value in g.kv.items():
        if key.startswith("tokenizer."):
            continue  # chat_template → GGUF-007; other tokenizer.* → data tables
        walk(value, key)
    return findings


def audit_gguf(path: str, identity=None) -> list[Finding]:
    """Full static audit of one GGUF file. Never loads the model.

    Self-guards on format: called by scan() on *every* file, it must no-op
    on anything that is not GGUF (magic-checked here, independently of the
    identity hint).
    """
    findings: list[Finding] = []

    if identity is not None and getattr(identity, "fmt", None) not in (None, "gguf"):
        return findings
    try:
        with open(path, "rb") as fh:
            if fh.read(4) != b"GGUF":
                return findings
    except OSError:
        return findings  # unreadable → identify/scan will report the error

    try:
        g = parse_gguf(path)
    except GgufParseError as exc:
        return [
            Finding(
                check_id="GGUF-001",
                severity=Severity.HIGH,
                title="GGUF header unreadable / truncated",
                detail=str(exc),
                file=path,
            )
        ]
    except OSError as exc:
        return [
            Finding(
                check_id="GGUF-001",
                severity=Severity.HIGH,
                title="cannot read file",
                detail=str(exc),
                file=path,
            )
        ]

    # --- declared-count sanity (GGUF-002) ---
    if g.tensor_count_declared == 0 and g.kv_count_declared == 0:
        findings.append(
            Finding(
                check_id="GGUF-002",
                severity=Severity.MEDIUM,
                title="empty GGUF: zero tensors and zero metadata entries",
                detail="a shard with no metadata may be a non-first split part (fine) "
                       "or a stub (suspicious)",
                file=path,
            )
        )
    for note in g.notes:
        findings.append(
            Finding(
                check_id="GGUF-005",
                severity=Severity.MEDIUM,
                title="header layout oddity",
                detail=note,
                file=path,
            )
        )

    # --- per-tensor structural checks (GGUF-003/004) ---
    dsz = g.data_section_size
    for t in g.tensors:
        if t.offset >= max(dsz, 1) and dsz > 0:
            findings.append(
                Finding(
                    check_id="GGUF-003",
                    severity=Severity.HIGH,
                    title=f"tensor '{t.name}': declared offset beyond data section",
                    detail=f"offset {t.offset} vs data-section size {dsz} "
                           "(CVE-2026-7482 class: hostile loaders allocate on declared values)",
                    file=path,
                    evidence={"tensor": t.name, "offset": t.offset, "data_section_size": dsz},
                )
            )
            continue  # size checks below would be meaningless
        exact = t.exact_size()
        lower = t.lower_bound_size()
        remaining = dsz - t.offset
        if exact is not None and exact > remaining:
            findings.append(
                Finding(
                    check_id="GGUF-004",
                    severity=Severity.HIGH,
                    title=f"tensor '{t.name}': declared size exceeds file",
                    detail=f"{t.type_name} {t.dims} needs {exact} B, only {remaining} B remain "
                           "(integer-overflow / over-declaration class)",
                    file=path,
                    evidence={"tensor": t.name, "type": t.type_name, "dims": t.dims,
                              "exact_size": exact, "remaining": remaining},
                )
            )
        elif exact is None and lower > remaining:
            findings.append(
                Finding(
                    check_id="GGUF-004",
                    severity=Severity.HIGH,
                    title=f"tensor '{t.name}': declared dims absurd for file size",
                    detail=f"{t.type_name} {t.dims} needs ≥{lower} B even at 1 bit/elem, "
                           f"only {remaining} B remain",
                    file=path,
                    evidence={"tensor": t.name, "type": t.type_name, "dims": t.dims,
                              "lower_bound": lower, "remaining": remaining},
                )
            )
        if t.n_elems > 1 << 48:
            findings.append(
                Finding(
                    check_id="GGUF-004",
                    severity=Severity.MEDIUM,
                    title=f"tensor '{t.name}': dimension product beyond 2^48",
                    detail=f"dims {t.dims} → {t.n_elems} elements (CWE-190 class indicator)",
                    file=path,
                    evidence={"tensor": t.name, "dims": t.dims, "n_elems": t.n_elems},
                )
            )

    # --- template + metadata (GGUF-007/008) ---
    template = g.kv_str("tokenizer.chat_template")
    if template:
        findings.extend(scan_jinja_template(template, file=path))
    findings.extend(_scan_metadata_values(g, path))

    # --- prompt-injection lexicon (TPL-001, mission 14) ---
    # Template-FAMILY keys (anything with "template" in the name — chat
    # template and re-pack variants) are instructions to the model: sweep
    # for override/concealment/exfil idioms that GGUF-007 (SSTI gadgets)
    # and GGUF-008 (URLs) do not cover. Lures stay with GGUF-007/008 here
    # (no double-firing); the lexicon fires on standalone template files
    # via template_audit.py.
    injection_texts = [
        (key, value) for key, value in g.kv.items()
        if "template" in key.lower() and isinstance(value, str)
    ]
    findings.extend(scan_injection(injection_texts, path))

    # --- invisible-Unicode sweep (GGUF-009) ---
    # Same exclusion rule as _scan_metadata_values: tokenizer.chat_template
    # IS swept (it is the code-like part of the tokenizer — exactly where a
    # hidden instruction would live), every other tokenizer.* key is a
    # data table and stays untouched.
    stego_texts: list[tuple[str, str]] = []
    if template:
        stego_texts.append(("tokenizer.chat_template", template))

    def _collect(obj: Any, key: str) -> None:
        if isinstance(obj, str):
            stego_texts.append((key, obj))
        elif isinstance(obj, list):
            for item in obj:
                _collect(item, key)

    for key, value in g.kv.items():
        if key.startswith("tokenizer."):
            continue  # chat_template swept above; other tokenizer.* = data tables
        _collect(value, key)
    findings.extend(scan_stego(stego_texts, path, "GGUF-009"))

    # --- leftover-bytes carving (GGUF-010) ---
    # Declared tensor spans are absolute: data_offset + relative offset.
    # Unknown quantization types (exact_size None) mean the span would be
    # under-declared → entropy measurement off for the whole file (magic
    # still runs); see carving.py docstring.
    carving_spans: list[tuple[int, int]] = []
    skip_entropy = False
    for t in g.tensors:
        exact = t.exact_size()
        if exact is None:
            skip_entropy = True
            continue
        if exact > 0:
            carving_spans.append(
                (g.data_offset + t.offset, g.data_offset + t.offset + exact)
            )
    try:
        with open(path, "rb") as fh:
            findings.extend(audit_carving(
                fh, carving_spans, g.file_size, g.data_offset, path, "GGUF-010",
                label="data section", skip_entropy=skip_entropy,
            ))
    except OSError:
        pass  # unreadable → identify/scan already reported the error

    # --- provenance observations (INFO, never findings-by-themselves) ---
    # Split-shard awareness: llama.cpp-style splits mark every shard with
    # split.count / split.no / split.tensors.count KV keys. Non-first shards
    # legitimately carry ONLY those markers and no general.architecture —
    # flagging that was a real-file false positive (owner's 33-shard quant,
    # 2026-12-26). Only *extra* metadata on a later shard is noteworthy.
    SPLIT_MARKER_KEYS = {"split.count", "split.no", "split.tensors.count"}
    split_no = g.kv.get("split.no")
    if not isinstance(split_no, int):
        split_no = None
    ident_index = None
    if identity is not None:
        sp = getattr(identity, "split", None)
        if sp:
            ident_index = sp.get("index")
    shard_no = split_no if split_no is not None else (ident_index or 1)
    later_shard = shard_no > 1

    if later_shard:
        extra = sorted(k for k in g.kv if k not in SPLIT_MARKER_KEYS)
        if extra:
            findings.append(
                Finding(
                    check_id="GGUF-006",
                    severity=Severity.INFO,
                    title=f"split shard {shard_no} carries non-marker metadata",
                    detail=f"unexpected KV keys: {extra[:10]} — llama.cpp splits keep "
                           "metadata in shard 1; verify provenance if this is a "
                           "community re-pack",
                    file=path,
                    evidence={"keys": extra[:20]},
                )
            )
    else:
        arch = g.kv_str("general.architecture")
        if arch is None:
            findings.append(
                Finding(
                    check_id="GGUF-006",
                    severity=Severity.INFO,
                    title="no general.architecture metadata",
                    detail="unusual for real models; could indicate a hand-built file",
                    file=path,
                )
            )
        if ident_index == 1:
            has_tok = any(k.startswith("tokenizer.") for k in g.kv)
            if not has_tok:
                findings.append(
                    Finding(
                        check_id="GGUF-006",
                        severity=Severity.INFO,
                        title="first split shard carries no tokenizer metadata",
                        detail="llama.cpp-style splits keep tokenizer/metadata in shard 1",
                        file=path,
                    )
                )

    return findings