"""weighthound CLI.

Subcommands:
  identify  — format/size/SHA-256 of model files
  scan      — full static audit through the registered audit modules

Exit codes (ClamAV-style): 0 clean, 1 findings >= MEDIUM, 2 scan error.
"""

from __future__ import annotations

import argparse
import sys
from typing import Callable

from . import __version__
from .findings import Finding, ScanResult, Severity, dump_json, exit_code_for, results_to_json
from .identify import Identity, build_identity, collect_targets

# Audit modules register here as they land (M02: gguf ✓, M03: pickle ✓ +
# safetensors ✓). Signature: (path: str, identity: Identity) -> list[Finding]
from .gguf_audit import audit_gguf
from .pickle_scan import audit_pickle
from .safetensors_audit import audit_safetensors

AUDITS: list[Callable[[str, Identity], list[Finding]]] = [
    audit_gguf,
    audit_pickle,
    audit_safetensors,
]


def _scan_file(path: str, hash_mode: str) -> ScanResult:
    result = ScanResult(path=path)
    try:
        ident = build_identity(path, hash_mode=hash_mode)
        result.identity = ident.to_dict()
    except OSError as exc:
        result.error = f"identify failed: {exc}"
        return result

    for audit in AUDITS:
        try:
            result.findings.extend(audit(path, ident))
        except Exception as exc:  # a broken audit must not kill the scan
            result.findings.append(
                Finding(
                    check_id=f"{audit.__module__}.crash",
                    severity=Severity.INFO,
                    title=f"audit module crashed: {exc.__class__.__name__}",
                    detail=str(exc),
                    file=path,
                )
            )
    return result


def cmd_identify(args: argparse.Namespace) -> int:
    hash_mode = "off" if args.no_hash else ("force" if args.hash else "auto")
    results = []
    for path in collect_targets(args.paths):
        r = ScanResult(path=path)
        try:
            r.identity = build_identity(path, hash_mode=hash_mode).to_dict()
        except OSError as exc:
            r.error = str(exc)
        results.append(r)

    if args.json:
        import json

        flat = [
            {"path": r.path, **(r.identity or {})} if r.identity else {"path": r.path, "error": r.error}
            for r in results
        ]
        print(json.dumps(flat, indent=2))
    else:
        for r in results:
            i = r.identity or {}
            print(f"{r.path}")
            print(f"  format : {i.get('format') or 'unknown'}  ({i.get('detail', '')})")
            print(f"  size   : {i.get('size_bytes', '?')} bytes")
            if i.get("split"):
                print(f"  split  : shard {i['split']['index']}/{i['split']['total']}")
            print(f"  sha256 : {i.get('sha256') or '(not computed)'}")
            if r.error:
                print(f"  ERROR  : {r.error}")
    return exit_code_for(results)


def cmd_scan(args: argparse.Namespace) -> int:
    hash_mode = "force" if args.hash else "off"
    targets = collect_targets(args.paths)
    results = [_scan_file(p, hash_mode) for p in targets]

    from .report import render_console

    if not args.quiet:
        print(render_console(results, quiet=args.quiet))
    if args.out:
        import os

        parent = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(parent, exist_ok=True)
        dump_json(results_to_json(results, __version__), args.out)
        if not args.quiet:
            print(f"report written: {args.out}")
    if args.json:
        import json

        print(json.dumps(results_to_json(results, __version__), indent=2))
    return exit_code_for(results)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="weighthound",
        description="Static auditor for open-weight model files — never loads or executes models.",
    )
    p.add_argument("--version", action="version", version=f"weighthound {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    idp = sub.add_parser("identify", help="detect format/size/SHA-256 of model files")
    idp.add_argument("paths", nargs="+", help="files or directories")
    g = idp.add_mutually_exclusive_group()
    g.add_argument("--hash", action="store_true", help="force SHA-256 on every file")
    g.add_argument("--no-hash", action="store_true", help="never hash")
    idp.add_argument("--json", action="store_true", help="machine-readable output")
    idp.set_defaults(func=cmd_identify)

    sp = sub.add_parser("scan", help="full static audit")
    sp.add_argument("paths", nargs="+", help="files or directories")
    sp.add_argument("--hash", action="store_true", help="also compute SHA-256 (slow on big files)")
    sp.add_argument("--out", help="write JSON report to this path")
    sp.add_argument("--json", action="store_true", help="print JSON report to stdout")
    sp.add_argument("-q", "--quiet", action="store_true", help="one line per finding")
    sp.set_defaults(func=cmd_scan)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"weighthound error: {exc}", file=sys.stderr)
        return 2