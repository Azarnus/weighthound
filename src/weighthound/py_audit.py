"""Lexical audit of Python source files (mission 14, Tier 2).

Threat surface: Hugging Face repos routinely ship ``.py`` files
(``modeling_*.py``, ``configuration_*.py``) that HF loaders EXECUTE when
the user passes ``trust_remote_code=True``. That is a first-class attack
vector: a malicious repo ships Python that runs on load. weighthound
audits those files WITHOUT importing, compiling-to-bytecode, or running
anything — the stdlib ``tokenize`` module reads the token stream only
(a parser, never an executor — the same discipline as the pickle audit's
``pickletools`` walk).

What is detected (curated tables, documented per check in checks_meta):

- PY-001 CRITICAL  shell/exec primitives: os.system, os.popen,
  os.execv*/exec*l*/spawn*, pty.spawn, commands.getoutput*
- PY-002 CRITICAL  download-and-execute: a network primitive AND an
  execution sink in the same file (the dropper shape: fetch, then run)
- PY-003 CRITICAL  execution of decoded bytes: a decode primitive
  (base64/codecs/marshal/pickle/binascii/bytes.fromhex) AND an exec sink
- PY-004 HIGH      subprocess usage (attribute chains, from-imports)
- PY-005 HIGH      dynamic code / sandbox-escape idioms: exec/eval/
  compile/__import__/importlib with NON-literal arguments; dunder
  traversal (__builtins__, __globals__, __subclasses__, __mro__,
  __class__); globals()[ / vars()[ ; code.InteractiveConsole
- PY-006 HIGH      persistence-path writes: a file-write primitive plus
  a persistence path string (.bashrc, authorized_keys, /etc/cron, …)
- PY-007 MEDIUM    bare exec/eval/compile with a LITERAL argument
  (suspicious in model repos; not impossible elsewhere)
- PY-008 MEDIUM    source not fully parseable (tokenize error, null
  bytes, or beyond the 64 MiB audit cap) — audit incomplete, say so

Design notes:
- Token-level matching, not regex-over-text: strings and comments never
  fire. That is the FP discipline — a modeling file mentioning "eval"
  inside a docstring stays clean.
- Co-occurrence granularity for the combo checks (PY-002/003/006): the
  pieces can sit anywhere in the file; obfuscation that separates them
  does not defeat detection, it IS the detection.
- Literal ``__import__("os")`` is EXEMPT (a static lazy import, seen in
  legitimate code); a non-literal one is PY-005.
- Plain ``import subprocess`` (no usage) is not flagged — usage is.
- Calibrated for MODEL-REPO Python: scanning a general code directory
  will flag dual-use tooling (documented in the registry limits).
"""

from __future__ import annotations

import io
import os
import re
import tokenize

from .findings import Finding, Severity

MAX_SOURCE = 64 << 20  # 64 MiB: beyond this, say "not audited" (PY-008)
MAX_EVIDENCE = 8

#: direct code-execution primitives (dotted chains)
SHELL_EXEC_CHAINS = {
    "os.system", "os.popen",
    "os.execv", "os.execve", "os.execvp",
    "os.execl", "os.execlp", "os.execlpe",
    "os.spawnl", "os.spawnlp", "os.spawnv", "os.spawnvp",
    "os.spawnve", "os.spawnvep",
    "pty.spawn",
    "commands.getoutput", "commands.getstatusoutput",
}

#: network primitives (exact chains or prefix match)
NET_EXACT = {"urllib2.urlopen", "urllib2.Request"}
NET_PREFIXES = (
    "urllib.request.", "urllib.", "requests.", "httpx.", "aiohttp.",
    "http.client.", "socket.",
)

#: decode-to-bytes primitives (payload staging)
DECODE_CHAINS = {
    "base64.b64decode", "base64.b16decode", "base64.b32decode",
    "base64.standard_b64decode", "base64.urlsafe_b64decode",
    "base64.decodebytes", "base64.a85decode",
    "codecs.decode", "bytes.fromhex",
    "marshal.loads", "pickle.loads",
    "binascii.a2b_hex", "binascii.a2b_base64", "binascii.a2b_uu",
    "binascii.a2b_qp", "binascii.unhexlify",
}

#: file-write primitives (PY-006 co-occurrence)
WRITE_CHAINS = {
    "open", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move",
    "os.rename", "os.replace", "os.symlink", "os.link",
}

#: persistence / autostart / secret-store path fragments
PERSIST_RE = re.compile(
    r"\.bashrc|\.bash_profile|\.zshrc|\.profile|authorized_keys"
    r"|/etc/cron|crontab|LaunchAgents|LaunchDaemons|rc\.local|\.ssh[/\\]",
    re.IGNORECASE,
)

#: dunder names that only appear in sandbox-escape / introspection attacks
DUNDER_NAMES = {"__builtins__", "__globals__", "__subclasses__", "__mro__", "__class__"}

#: from <module> import <names> — dangerous members per module
DANGER_FROM = {
    "os": {"system", "popen", "execv", "execve", "execvp", "execl", "execlp",
           "execlpe", "spawnl", "spawnlp", "spawnv", "spawnvp", "spawnve",
           "spawnvep"},
    "subprocess": {"Popen", "run", "call", "check_call", "check_output"},
    "pty": {"spawn"},
    "commands": {"getoutput", "getstatusoutput"},
    "base64": {"b64decode", "b16decode", "b32decode", "standard_b64decode",
               "urlsafe_b64decode", "decodebytes", "a85decode"},
    "codecs": {"decode"},
    "pickle": {"loads"},
    "marshal": {"loads"},
    "binascii": {"a2b_hex", "a2b_base64", "a2b_uu", "a2b_qp", "unhexlify"},
    "urllib.request": {"urlopen", "urlretrieve", "URLopener"},
    "http.client": {"HTTPConnection", "HTTPSConnection"},
    "socket": {"create_connection", "create_server"},
    "requests": {"get", "post", "put", "delete", "head", "request"},
}

_SINK_EXEC_NAMES = {"exec", "eval", "__import__", "importlib.import_module"}


def _is_fstring(token_string: str) -> bool:
    """True for f-strings: prefix before the first quote contains 'f'."""
    m = re.search(r"[\"']", token_string)
    prefix = token_string[:m.start()] if m else token_string
    return "f" in prefix.lower()


def _unquote(token_string: str) -> str:
    """Strip prefix + quotes from a STRING token (best-effort)."""
    m = re.search(r"[\"']", token_string)
    return token_string[m.end():].rstrip("\"'") if m else token_string


def _tokenize(text: str) -> tuple[list, bool]:
    """(tokens, failed) — tokens are (type, string, row) triples.

    Tokenization failure (unclosed constructs, bad indentation, syntax
    errors) yields the tokens collected BEFORE the error: the rest of
    the file is still auditable, and PY-008 reports the gap.
    """
    tokens: list = []
    failed = False
    try:
        gen = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in gen:
            tokens.append((tok.type, tok.string, tok.start[0]))
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
        failed = True
    return tokens, failed


def _chain_at(tokens: list, i: int) -> tuple[str, int]:
    """Maximal dotted chain starting at NAME token i → (chain, last_row)."""
    parts = [tokens[i][1]]
    j = i
    n = len(tokens)
    while (j + 2 < n and tokens[j + 1][0] == tokenize.OP
           and tokens[j + 1][1] == "." and tokens[j + 2][0] == tokenize.NAME):
        parts.append(tokens[j + 2][1])
        j += 2
    return ".".join(parts), tokens[j][2]


def _first_arg(tokens: list, after: int):
    """First meaningful token after the '(' that follows position `after`.

    Returns (type, string) or None when there is no argument.
    """
    n = len(tokens)
    if after >= n or not (tokens[after][0] == tokenize.OP and tokens[after][1] == "("):
        return None
    k = after + 1
    while k < n and tokens[k][0] in (tokenize.NL, tokenize.COMMENT,
                                     tokenize.INDENT, tokenize.NEWLINE):
        k += 1
    if k >= n:
        return None
    if tokens[k][0] == tokenize.OP and tokens[k][1] == ")":
        return None
    return tokens[k][0], tokens[k][1]


def audit_python(path: str, identity=None) -> list[Finding]:
    """Full lexical audit of one .py file. Never imports or executes."""
    if identity is not None and getattr(identity, "fmt", None) not in (None, "python"):
        return []
    if os.path.splitext(path)[1].lower() != ".py":
        return []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return []  # unreadable → identify/scan already reported the error

    if size > MAX_SOURCE:
        return [
            Finding(
                check_id="PY-008",
                severity=Severity.MEDIUM,
                title="Python source too large for the lexical audit",
                detail=(f"{size} B exceeds the {MAX_SOURCE >> 20} MiB audit cap — "
                        "the file was NOT inspected"),
                file=path,
                evidence={"size": size, "cap": MAX_SOURCE},
            )
        ]

    had_nulls = b"\x00" in data
    if had_nulls:
        data = data.replace(b"\x00", b"")
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    except (SyntaxError, UnicodeError, ValueError):
        encoding = "utf-8"
    text = data.decode(encoding, errors="replace")

    tokens, tok_failed = _tokenize(text)
    n = len(tokens)

    # --- category accumulation ---------------------------------------------
    shell: list[tuple[str, int]] = []       # (chain, row)
    net: list[tuple[str, int]] = []
    decode: list[tuple[str, int]] = []
    subprocess_use: list[tuple[str, int]] = []
    sinks: list[tuple[str, int]] = []       # execution sinks (combo basis)
    dynamic: list[tuple[str, int]] = []     # non-literal exec/eval/import
    literal: list[tuple[str, int]] = []     # literal exec/eval/compile
    dunder: list[tuple[str, int]] = []
    dyn_index: list[tuple[str, int]] = []   # globals()[ / vars()[
    console: list[tuple[str, int]] = []
    write_prims: list[tuple[str, int]] = []
    persist: list[tuple[int, str]] = []     # (row, fragment)

    fstring_start = getattr(tokenize, "FSTRING_START", -1)

    # token-wise sweep FIRST: dunder names and globals()[/vars()[ must be
    # seen even inside consumed dotted chains (self.__class__.__mro__ ...)
    for idx, (ttype, tstr, row) in enumerate(tokens):
        if ttype != tokenize.NAME:
            continue
        if tstr in DUNDER_NAMES:
            dunder.append((tstr, row))
        if (tstr in ("globals", "vars") and idx + 2 < n
                and tokens[idx + 1][0] == tokenize.OP and tokens[idx + 1][1] == "("
                and tokens[idx + 2][0] == tokenize.OP and tokens[idx + 2][1] == "["):
            dyn_index.append((tstr + "()[", row))

    i = 0
    while i < n:
        ttype, tstr, row = tokens[i]

        if ttype == tokenize.NAME:
            # from <module> import <names>
            if tstr == "from" and i + 1 < n and tokens[i + 1][0] == tokenize.NAME:
                j = i + 1
                mod_parts = [tokens[j][1]]
                j += 1
                while (j + 1 < n and tokens[j][0] == tokenize.OP
                       and tokens[j][1] == "." and tokens[j + 1][0] == tokenize.NAME):
                    mod_parts.append(tokens[j + 1][1])
                    j += 2
                if j < n and tokens[j][0] == tokenize.NAME and tokens[j][1] == "import":
                    j += 1
                    mod = ".".join(mod_parts)
                    names: list[str] = []
                    while j < n and tokens[j][0] in (tokenize.NAME, tokenize.OP):
                        if tokens[j][0] == tokenize.OP:
                            if tokens[j][1] == "*":
                                names.append("*")
                        else:
                            names.append(tokens[j][1])
                        j += 1
                    danger = DANGER_FROM.get(mod)
                    if danger and ("*" in names or any(nm in danger for nm in names)):
                        hit = "*" if "*" in names else ",".join(
                            sorted(nm for nm in names if nm in danger))
                        _classify_from_import(mod, hit, row,
                                              shell, net, decode, subprocess_use, sinks)
                i = j
                continue

            # dotted chain — but NOT the target of an `import` statement:
            # `import subprocess` / `import urllib.request` are imports, not
            # usage (documented: usage is what fires)
            prev = tokens[i - 1] if i > 0 else None
            if (prev is not None and prev[0] == tokenize.NAME
                    and prev[1] == "import"):
                j = i
                nn = n
                while (j + 2 < nn and tokens[j + 1][0] == tokenize.OP
                       and tokens[j + 1][1] == "." and tokens[j + 2][0] == tokenize.NAME):
                    j += 2
                i = j + 1
                continue

            dotted, last_row = _chain_at(tokens, i)
            j = i
            nn = n
            while (j + 2 < nn and tokens[j + 1][0] == tokenize.OP
                   and tokens[j + 1][1] == "." and tokens[j + 2][0] == tokenize.NAME):
                j += 2

            if dotted in SHELL_EXEC_CHAINS:
                shell.append((dotted, last_row))
                sinks.append((dotted, last_row))
            elif dotted in DECODE_CHAINS:
                decode.append((dotted, last_row))
            elif dotted in NET_EXACT or dotted.startswith(NET_PREFIXES):
                net.append((dotted, last_row))
            elif dotted == "subprocess" or dotted.startswith("subprocess."):
                subprocess_use.append((dotted, last_row))
                sinks.append((dotted, last_row))
            elif dotted == "code.InteractiveConsole":
                console.append((dotted, last_row))
            elif dotted in WRITE_CHAINS:
                write_prims.append((dotted, last_row))
            elif dotted in _SINK_EXEC_NAMES or dotted == "compile":
                arg = _first_arg(tokens, j + 1)
                if arg is not None:
                    atype, astr = arg
                    if (atype == fstring_start or atype == tokenize.STRING
                            and _is_fstring(astr)
                            or atype in (tokenize.NAME, tokenize.OP, tokenize.NUMBER)):
                        # computed argument → dynamic (PY-005)
                        dynamic.append((dotted, row))
                    elif atype == tokenize.STRING and dotted != "__import__":
                        # literal exec/eval/compile(...) → PY-007; literal
                        # __import__("os") is a static lazy import — exempt
                        literal.append((dotted, row))
                    # no-arg reference (eval used as a value) → not classified
                if dotted in ("exec", "eval", "__import__", "importlib.import_module"):
                    sinks.append((dotted, last_row))
            i = j + 1
            continue

        if ttype == tokenize.STRING:
            frag = PERSIST_RE.search(_unquote(tstr))
            if frag:
                persist.append((row, frag.group(0)))

        i += 1

    # --- findings -----------------------------------------------------------
    findings: list[Finding] = []

    def ev(items, key="matches"):
        return {key: [{"match": m, "line": r} for m, r in items[:MAX_EVIDENCE]],
                "count": len(items)}

    if shell:
        findings.append(Finding(
            check_id="PY-001", severity=Severity.CRITICAL,
            title="shell/exec primitive in Python source",
            detail=("direct code-execution primitive(s): "
                    + ", ".join(sorted({m for m, _ in shell})[:4])
                    + " — this file runs commands if it is ever executed "
                      "(trust_remote_code=True loads it)"),
            file=path, evidence=ev(shell),
        ))
    if net and sinks:
        findings.append(Finding(
            check_id="PY-002", severity=Severity.CRITICAL,
            title="download-and-execute pattern (network + execution sink)",
            detail=("network primitive(s) "
                    + ", ".join(sorted({m for m, _ in net})[:3])
                    + " AND execution sink(s) "
                    + ", ".join(sorted({m for m, _ in sinks})[:3])
                    + " in the same file — the dropper shape: fetch, then run"),
            file=path,
            evidence={"network": [{"match": m, "line": r} for m, r in net[:MAX_EVIDENCE]],
                      "sinks": [{"match": m, "line": r} for m, r in sinks[:MAX_EVIDENCE]]},
        ))
    if decode and sinks:
        findings.append(Finding(
            check_id="PY-003", severity=Severity.CRITICAL,
            title="execution of decoded bytes (decode + exec sink)",
            detail=("decode primitive(s) "
                    + ", ".join(sorted({m for m, _ in decode})[:3])
                    + " AND execution sink(s) "
                    + ", ".join(sorted({m for m, _ in sinks})[:3])
                    + " — encoded payloads decoded into code is attack-only"),
            file=path,
            evidence={"decode": [{"match": m, "line": r} for m, r in decode[:MAX_EVIDENCE]],
                      "sinks": [{"match": m, "line": r} for m, r in sinks[:MAX_EVIDENCE]]},
        ))
    if subprocess_use:
        findings.append(Finding(
            check_id="PY-004", severity=Severity.HIGH,
            title="subprocess usage in Python source",
            detail=("subprocess primitive(s): "
                    + ", ".join(sorted({m for m, _ in subprocess_use})[:4])
                    + " — model-repo Python has no legitimate need to spawn "
                      "processes; verify provenance"),
            file=path, evidence=ev(subprocess_use),
        ))
    if dynamic or dunder or dyn_index or console:
        items = dynamic + dunder + dyn_index + console
        findings.append(Finding(
            check_id="PY-005", severity=Severity.HIGH,
            title="dynamic code / sandbox-escape idioms",
            detail=("non-literal exec/eval/compile/import, dunder traversal, "
                    "or dynamic-attribute indexing — computed code and "
                    "sandbox-escape gadgets are attack-only in model repos"),
            file=path, evidence=ev(items),
        ))
    if write_prims and persist:
        findings.append(Finding(
            check_id="PY-006", severity=Severity.HIGH,
            title="persistence-path write in Python source",
            detail=("file-write primitive(s) "
                    + ", ".join(sorted({m for m, _ in write_prims})[:3])
                    + " together with persistence/secret path fragment(s) "
                    + ", ".join(sorted({p for _, p in persist})[:4])
                    + " — autostart/credential tampering is attack-only"),
            file=path,
            evidence={"writes": [{"match": m, "line": r} for m, r in write_prims[:MAX_EVIDENCE]],
                      "paths": [{"line": r, "fragment": p} for r, p in persist[:MAX_EVIDENCE]]},
        ))
    if literal:
        findings.append(Finding(
            check_id="PY-007", severity=Severity.MEDIUM,
            title="bare eval/exec/compile with literal argument",
            detail=("literal-argument dynamic-code call(s): "
                    + ", ".join(sorted({m for m, _ in literal})[:4])
                    + " — suspicious in model-repo Python; review by hand"),
            file=path, evidence=ev(literal),
        ))
    if tok_failed or had_nulls:
        why = []
        if tok_failed:
            why.append("tokenizer stopped early (unclosed construct / syntax error)")
        if had_nulls:
            why.append("null bytes present (encoding trick or binary padding)")
        findings.append(Finding(
            check_id="PY-008", severity=Severity.MEDIUM,
            title="Python source not fully parseable — audit incomplete",
            detail=("; ".join(why)
                    + " — the token stream ended before EOF, so parts of the "
                      "file were not auditable"),
            file=path,
            evidence={"tokens_collected": n, "null_bytes": had_nulls},
        ))
    return findings


def _classify_from_import(
    mod: str, hit: str, row: int,
    shell, net, decode, subprocess_use, sinks,
) -> None:
    """Route a dangerous `from <mod> import <names>` into categories."""
    entry = (f"{mod}:{hit}", row)
    danger = DANGER_FROM.get(mod, set())
    names = {hit} if hit == "*" else {x.strip() for x in hit.split(",")}
    if names & danger and mod in ("os", "pty", "commands"):
        shell.append(entry)
        sinks.append(entry)
    elif mod == "subprocess":
        subprocess_use.append(entry)
        sinks.append(entry)
    elif mod in ("base64", "codecs", "pickle", "marshal", "binascii"):
        decode.append(entry)
    elif mod in ("urllib.request", "http.client", "socket", "requests"):
        net.append(entry)