"""Static audit of Ollama prompt files (mission 14, Tier 2).

Threat surface: TEMPLATE / SYSTEM directives are the one part of a model
file guaranteed to be fed to the model as instructions. A hostile
Modelfile (or ``.template`` / ``.system`` file shipped next to weights)
can carry prompt injection — "ignore previous instructions",
concealment directives, exfiltration lures — or hidden invisible-Unicode
runs, while looking like a perfectly ordinary model definition.

What is audited (lexical only — templates are NEVER rendered):

- ``Modelfile*`` (any case): TEMPLATE / SYSTEM directive values are
  extracted lexically (triple-quoted blocks and single-line values) and
  swept for injection idioms (TPL-001), download-and-execute strings
  (TPL-002), and lures — URLs / long base64 blobs (TPL-003).
- ``*.template`` / ``*.system``: the whole file IS the template text —
  same sweeps, no directive parsing needed.
- Invisible-Unicode steganography (TPL-004) is swept over the WHOLE file
  content (a hidden run can sit in any line, directive or comment).

Known limits (also in checks_meta.py):
- Directive extraction is lexical and simple: exotic Modelfile syntax
  (heredocs, escaped quotes) may evade extraction — the whole-file stego
  sweep still applies, and injection inside an UNEXTRACTED directive is
  a documented gap.
- TPL-002/003 fire on template FILES only: GGUF templates are covered by
  GGUF-007/008 (shell strings + metadata URLs) and would double-fire.
  TPL-001 (injection) fires on BOTH — GGUF template keys included.
- The lexicon is curated expert judgment, not a guarantee: a malicious
  template phrased outside every pattern stays invisible. This closes
  the published-attack-class gap (instruction-override templates), not
  the whole space.
"""

from __future__ import annotations

import os
import re

from .findings import Finding, Severity
from .prompt_audit import scan_injection, scan_lures, scan_shell
from .unicode_stego import scan_stego

# TEMPLATE/SYSTEM with a triple-quoted value:  TEMPLATE """..."""
_TRIPLE_RE = re.compile(r'(?ms)^[ \t]*(TEMPLATE|SYSTEM)[ \t]+"""(.*?)"""')
# single-line values: TEMPLATE "...", TEMPLATE '...', or TEMPLATE <bare>
_ONELINE_RE = re.compile(
    r"""(?m)^[ \t]*(TEMPLATE|SYSTEM)[ \t]+(?:"([^"]*)"|'([^']*)'|([^\n#]+?))[ \t]*$"""
)


def extract_template_texts(content: str) -> list[tuple[str, str]]:
    """(label, text) pairs of TEMPLATE/SYSTEM values found in a Modelfile.

    Triple-quoted blocks are extracted first; single-line matches inside
    one of their spans are skipped (the block already owns those lines).
    """
    out: list[tuple[str, str]] = []
    spans: list[tuple[int, int]] = []
    for m in _TRIPLE_RE.finditer(content):
        out.append((m.group(1).lower(), m.group(2)))
        spans.append((m.start(), m.end()))
    for m in _ONELINE_RE.finditer(content):
        if any(s <= m.start() < e for s, e in spans):
            continue  # inside a triple-quoted block already extracted
        value = m.group(2) or m.group(3) or m.group(4) or ""
        if value.strip():
            out.append((m.group(1).lower(), value))
    return out


def is_template_file(path: str) -> bool:
    """Name-based gate: Modelfile* prefix, or .template/.system extension."""
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    return name.startswith("modelfile") or ext in (".template", ".system")


def audit_template(path: str, identity=None) -> list[Finding]:
    """Full static audit of one prompt file. Never renders anything."""
    if identity is not None and getattr(identity, "fmt", None) not in (None, "template"):
        return []
    if not is_template_file(path):
        return []
    try:
        with open(path, "rb") as fh:
            content = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return []  # unreadable → identify/scan already reported the error

    findings: list[Finding] = []
    name = os.path.basename(path)

    if is_template_file(path) and not os.path.splitext(name)[1] in (".template", ".system"):
        # Modelfile: directive values only (FROM/PARAMETER never reach the model)
        texts = extract_template_texts(content)
    else:
        label = "system" if name.endswith(".system") else "template"
        texts = [(label, content)]

    findings.extend(scan_injection(texts, path))
    findings.extend(scan_shell(texts, path))
    findings.extend(scan_lures(texts, path))

    # stego over the WHOLE file: a hidden run can sit in any line
    findings.extend(scan_stego([(name, content)], path, "TPL-004"))
    return findings