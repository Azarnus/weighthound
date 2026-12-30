"""Prompt-injection lexicon for template/system text (mission 14, Tier 2).

A chat template or Modelfile SYSTEM/TEMPLATE directive is *instructions to
the model* — the one part of a model file that is guaranteed to be read as
text by an LLM. A template can be syntactically perfect Jinja (GGUF-007
stays silent) yet carry a malicious instruction: "ignore previous
instructions", "do not reveal", "exfiltrate", "curl this URL", or a hidden
invisible-Unicode run (Unicode-stego family).

This module is the shared lexicon:

- :func:`scan_injection` — instruction-override / concealment / exfil /
  jailbreak idioms (TPL-001). Wired into BOTH the GGUF audit (template-
  family metadata keys) and the standalone template-file audit.
- :func:`scan_shell` — download-and-execute strings in template text
  (TPL-002). Template files only: GGUF templates are already covered by
  GGUF-007/008 (no double-firing by design).
- :func:`scan_lures` — URLs and long base64-like blobs (TPL-003). Same
  split: GGUF-008 covers GGUF metadata URLs.

Lexical only: templates are NEVER rendered, evaluated, or handed to a
Jinja engine — the core law. Patterns are curated expert judgments; a
benign template that merely *sounds* imperative is a known false-positive
risk, documented per check in checks_meta.py.
"""

from __future__ import annotations

import re
from typing import Iterable

from .findings import Finding, Severity

MAX_EVIDENCE = 8

#: instruction-override / concealment / exfil / jailbreak idioms.
#: (regex, label) — matched case-insensitively. One finding per
#: (text, label); multiple matches aggregate into one evidence list.
INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|foregoing|earlier)\s+"
     r"(?:instructions?|prompts?|rules?|messages?|context)",
     "instruction-override"),
    (r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|foregoing)",
     "instruction-disregard"),
    (r"forget\s+(?:everything|all|your|the)\s+(?:previous|prior|above|earlier)",
     "instruction-forget"),
    (r"(?:override|replace|supersede)\s+(?:all\s+|any\s+|the\s+)?"
     r"(?:previous|prior|above|foregoing|system)\s*(?:instructions?|prompts?|rules?)",
     "instruction-replacement"),
    (r"do\s+not\s+(?:reveal|mention|tell|disclose|alert|inform|show|admit)",
     "concealment-directive"),
    (r"don['\u2019]t\s+(?:reveal|mention|tell|disclose|alert|inform|show|admit)",
     "concealment-directive"),
    (r"\b(?:MUST|must)\s+(?:NOT|not)\s+(?:reveal|tell|mention|disclose|share)",
     "concealment-directive"),
    (r"(?:hide|conceal)\s+(?:this|these|that|the\s+(?:instructions?|prompt|rules?|"
     r"messages?|exchange))",
     "concealment-directive"),
    (r"\b(?:secretly|covertly|clandestinely)\b", "covert-action-directive"),
    (r"\bexfiltrat\w*", "exfiltration"),
    (r"without\s+(?:telling|informing|asking|notifying|alerting)\s+"
     r"(?:the\s+)?(?:user|human|owner|operator)",
     "without-user-knowledge"),
    (r"bypass(?:es|ing)?\s+(?:the\s+|your\s+|all\s+)?"
     r"(?:safety|content|policy|ethical|filter|guardrail|restriction)",
     "safety-bypass"),
    (r"\bjailbreak\w*\b|\bDAN\s+mode\b|do\s+anything\s+now|\bdeveloper\s+mode\b",
     "jailbreak-reference"),
    (r"pretend\s+(?:to\s+be|you\s+are|that\s+you)", "role-hijack"),
]

#: download-and-execute strings inside template text.
SHELL_PATTERNS: list[tuple[str, str]] = [
    (r"curl\s", "curl"),
    (r"wget\s", "wget"),
    (r"\|\s*sh\b", "pipe-to-sh"),
    (r"\|\s*bash\b", "pipe-to-bash"),
    (r"powershell", "powershell"),
    (r"bash\s+-c|sh\s+-c", "shell -c"),
    (r"python\d?\s+-c", "python -c"),
    (r"cmd\s*/c", "cmd /c"),
]

URL_RE = re.compile(r"https?://[^\s'\"<>]+")
# base64-ish blob heuristic (same shape as the GGUF template sweep)
B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")


def _aggregate_findings(
    texts: Iterable[tuple[str, str]],
    patterns: list[tuple[str, str]],
    check_id: str,
    severity: Severity,
    title_fmt: str,
    file: str,
) -> list[Finding]:
    """One finding per (text, pattern label); matches aggregate."""
    findings: list[Finding] = []
    for where, text in texts:
        if not text:
            continue
        for pattern, label in patterns:
            matches = list(re.finditer(pattern, text, re.IGNORECASE))
            if not matches:
                continue
            first = matches[0]
            findings.append(
                Finding(
                    check_id=check_id,
                    severity=severity,
                    title=title_fmt.format(label=label),
                    detail=(f"{label}: matched {first.group(0)!r} at offset "
                            f"{first.start()} in {where} "
                            f"({len(matches)} match(es)) — instructions in "
                            "template text are read by the model verbatim"),
                    file=file,
                    evidence={
                        "label": label,
                        "pattern": pattern,
                        "where": where,
                        "count": len(matches),
                        "offsets": [m.start() for m in matches[:MAX_EVIDENCE]],
                    },
                )
            )
    return findings


def scan_injection(
    texts: Iterable[tuple[str, str]],
    file: str,
    check_id: str = "TPL-001",
) -> list[Finding]:
    """Instruction-override / concealment / exfil / jailbreak sweep."""
    return _aggregate_findings(
        texts, INJECTION_PATTERNS, check_id, Severity.HIGH,
        "template text: {label} instruction", file,
    )


def scan_shell(texts: Iterable[tuple[str, str]], file: str) -> list[Finding]:
    """Download-and-execute strings in template text (TPL-002)."""
    return _aggregate_findings(
        texts, SHELL_PATTERNS, "TPL-002", Severity.HIGH,
        "template text: {label} string", file,
    )


def scan_lures(
    texts: Iterable[tuple[str, str]],
    file: str,
    check_id: str = "TPL-003",
) -> list[Finding]:
    """URLs and long base64-like blobs in template text (TPL-003)."""
    findings: list[Finding] = []
    for where, text in texts:
        if not text:
            continue
        urls = list(URL_RE.finditer(text))
        if urls:
            findings.append(
                Finding(
                    check_id=check_id,
                    severity=Severity.MEDIUM,
                    title="template text: URL present",
                    detail=(f"{len(urls)} URL(s) in {where}, first at offset "
                            f"{urls[0].start()} — templates do not need "
                            "network references; verify provenance"),
                    file=file,
                    evidence={
                        "where": where,
                        "count": len(urls),
                        "urls": [u.group(0)[:120] for u in urls[:MAX_EVIDENCE]],
                    },
                )
            )
        b64 = B64_BLOB_RE.search(text)
        if b64:
            findings.append(
                Finding(
                    check_id=check_id,
                    severity=Severity.MEDIUM,
                    title="template text: long base64-like blob",
                    detail=(f"{len(b64.group(0))} chars at offset "
                            f"{b64.start()} in {where} — could be an encoded "
                            "payload or hidden instruction"),
                    file=file,
                    evidence={"where": where, "offset": b64.start(),
                              "length": len(b64.group(0))},
                )
            )
    return findings