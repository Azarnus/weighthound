"""weighthound CLI.

Subcommands:
  identify      — format/size/SHA-256 of model files
  scan          — full static audit through the registered audit modules
  demo          — 60-second self-demo on synthetic fixtures (never executed)
  ollama-verify — re-hash Ollama store blobs against manifest digests
  scan-repo     — fetch a Hugging Face repo, verify declared LFS hashes, audit
  explain       — why a check exists and why its severity (catalog on demand)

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
# safetensors ✓, M05: onnx ✓ + hdf5 ✓, M14: python ✓ + template ✓).
# Signature: (path: str, identity: Identity) -> list[Finding]
from .gguf_audit import audit_gguf
from .h5_audit import audit_h5
from .onnx_audit import audit_onnx
from .pickle_scan import audit_pickle
from .py_audit import audit_python
from .safetensors_audit import audit_safetensors
from .template_audit import audit_template

AUDITS: list[Callable[[str, Identity], list[Finding]]] = [
    audit_gguf,
    audit_pickle,
    audit_safetensors,
    audit_onnx,
    audit_h5,
    audit_python,
    audit_template,
]


def _scan_file(path: str, hash_mode: str) -> ScanResult:
    result = ScanResult(path=path)
    try:
        ident = build_identity(path, hash_mode=hash_mode)
        result.identity = ident.to_dict()
    except OSError as exc:
        result.error = f"identify failed: {exc}"
        return result
    except Exception as exc:
        # Bounty B3 defense-in-depth (2026-12-28): hostile input can raise
        # anything. Record the file as an error and keep scanning the rest
        # instead of aborting the whole run.
        result.error = f"identify failed: {exc.__class__.__name__}: {exc}"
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
        except Exception as exc:
            # bounty B3 defense-in-depth: never abort `identify` on hostile input
            r.error = f"{exc.__class__.__name__}: {exc}"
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


def _write_html_report(path: str, results: list, extra: dict | None = None, quiet: bool = False) -> None:
    import os

    from .report import render_html

    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(results, __version__, extra=extra))
    if not quiet:
        print(f"html report written: {path}")


def _write_outputs(args: argparse.Namespace, results: list) -> None:
    import json
    import os

    from .report import render_markdown

    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(parent, exist_ok=True)
        dump_json(results_to_json(results, __version__), args.out)
        if not getattr(args, "quiet", False):
            print(f"report written: {args.out}")
    md_path = getattr(args, "md", None)
    if md_path:
        parent = os.path.dirname(os.path.abspath(md_path))
        os.makedirs(parent, exist_ok=True)
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(results, __version__))
        if not getattr(args, "quiet", False):
            print(f"markdown report written: {md_path}")
    html_path = getattr(args, "html", None)
    if html_path:
        _write_html_report(html_path, results, quiet=getattr(args, "quiet", False))
    if getattr(args, "json", False):
        print(json.dumps(results_to_json(results, __version__), indent=2))


def cmd_scan(args: argparse.Namespace) -> int:
    hash_mode = "force" if args.hash else "off"
    targets = collect_targets(args.paths)
    results = [_scan_file(p, hash_mode) for p in targets]

    from .report import render_console

    if not args.quiet:
        print(render_console(results, quiet=args.quiet))
    _write_outputs(args, results)
    return exit_code_for(results)


def cmd_demo(args: argparse.Namespace) -> int:
    """60-second self-demo: generate the synthetic fixture set in a temp
    dir, scan a representative subset, print verdicts.

    The fixtures are inert bytes — created, never executed (core law).
    Exit code 0 means the demo ran; the detections ARE the demonstration,
    so malicious-fixture findings never make this exit 1.
    """
    import os
    import shutil
    import tempfile

    from . import demo as demo_mod

    tmp = tempfile.mkdtemp(prefix="weighthound-demo-")
    try:
        written = demo_mod.build_all(tmp, verbose=False)
        print("weighthound demo — synthetic fixtures: created, NEVER executed.")
        print(f"generated {len(written)} inert fixtures in a temp dir; "
              f"scanning {len(demo_mod.DEMO_PICKS)} representative ones:\n")
        sev_names = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "INFO"}
        for name in demo_mod.DEMO_PICKS:
            path = os.path.join(tmp, name)
            if not os.path.exists(path):
                continue  # drift guard; test_demo pins DEMO_PICKS ⊆ build_all
            result = _scan_file(path, "off")
            fmt = (result.identity or {}).get("format") or "?"
            if result.error:
                verdict = f"ERROR ({result.error})"
            else:
                counts: dict[int, int] = {}
                for f in result.findings:
                    counts[int(f.severity)] = counts.get(int(f.severity), 0) + 1
                verdict = " ".join(
                    f"{sev_names[s]}×{counts[s]}" for s in sorted(counts, reverse=True)
                ) if counts else "clean"
            print(f"  {name:<26} {fmt:<13} {verdict}")
        print("\nnothing was loaded or executed — the payloads above are inert bytes.")
        print("every check explained: weighthound explain   |   "
              "full audit: weighthound scan <file>")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_ollama_verify(args: argparse.Namespace) -> int:
    import os

    from .ollama_verify import verify_store
    from .report import render_console, render_markdown

    store = args.store or os.environ.get("OLLAMA_MODELS") or os.path.expanduser("~/.ollama/models")
    try:
        results, summary = verify_store(store, only=args.model, progress=not args.quiet)
    except FileNotFoundError as exc:
        print(f"weighthound error: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(render_console(results, quiet=args.quiet))
        print(
            f"store: {store} — models checked: {summary.models_checked}, "
            f"layers hashed: {summary.layers_checked}, orphan blobs: {summary.blobs_orphaned}"
        )
    if args.out:
        dump_json(
            {
                "tool": "weighthound",
                "tool_version": __version__,
                "command": "ollama-verify",
                "store_summary": summary.to_dict(),
                **results_to_json(results, __version__),
            },
            args.out,
        )
        if not args.quiet:
            print(f"report written: {args.out}")
    if args.md:
        import os as _os

        parent = _os.path.dirname(_os.path.abspath(args.md))
        _os.makedirs(parent, exist_ok=True)
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(
                render_markdown(
                    results, __version__,
                    extra={"store": summary.store,
                           "models_checked": summary.models_checked,
                           "layers_hashed": summary.layers_checked,
                           "orphan_blobs": summary.blobs_orphaned},
                )
            )
        if not args.quiet:
            print(f"markdown report written: {args.md}")
    if args.html:
        _write_html_report(
            args.html, results,
            extra={"store": summary.store,
                   "models_checked": summary.models_checked,
                   "layers_hashed": summary.layers_checked,
                   "orphan_blobs": summary.blobs_orphaned},
            quiet=args.quiet,
        )
    return exit_code_for(results)


def cmd_scan_repo(args: argparse.Namespace) -> int:
    import os

    from . import hf_repo
    from .identify import human_size
    from .report import render_console, render_markdown

    token = os.environ.get("HF_TOKEN") or None
    try:
        if args.list:
            files = hf_repo.fetch_listing(args.repo, args.revision, token)
            total = sum(f.size for f in files if f.size)
            print(f"{args.repo} @ {args.revision} — {len(files)} files, {human_size(total)}")
            for f in sorted(files, key=lambda f: f.path):
                size = human_size(f.size) if f.size else "?"
                declared = (f.sha256[:16] + "…") if f.sha256 else "(no LFS sha256)"
                print(f"  {f.path}  [{size}]  {declared}")
            return 0

        results, summary = hf_repo.scan_repo(
            args.repo,
            revision=args.revision,
            token=token,
            max_download_mb=args.max_download_mb,
            include=args.include,
            exclude=args.exclude,
            range_scan_enabled=not args.no_range_scan,
            progress=not args.quiet,
            scan_one=lambda p: _scan_file(p, "off"),
        )
    except hf_repo.RepoError as exc:
        print(f"weighthound error: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(render_console(results, quiet=args.quiet))
        print(
            f"repo: {summary.repo}@{summary.revision} — files: {summary.files_total}, "
            f"downloaded: {summary.files_downloaded}, "
            f"range-proxied: {summary.files_range_proxied}, "
            f"hashes verified: {summary.files_verified}, "
            f"skipped: {summary.files_skipped}, unverifiable: {summary.files_unverifiable}"
        )
        if summary.files_total and not summary.files_downloaded:
            if summary.files_range_proxied:
                print(
                    f"NOTE: nothing was fully downloaded, but {summary.files_range_proxied} "
                    f"file(s) were range-proxied (head+tail windows inspected, middle not "
                    f"fetched, hash not verifiable — see REPO-005)."
                )
            else:
                print(
                    f"WARNING: nothing was downloaded or scanned (all files over the "
                    f"{args.max_download_mb} MB cap or filtered). Raise --max-download-mb to inspect them."
                )
    if args.out:
        dump_json(
            {
                "tool": "weighthound",
                "tool_version": __version__,
                "command": "scan-repo",
                "repo_summary": summary.to_dict(),
                **results_to_json(results, __version__),
            },
            args.out,
        )
        if not args.quiet:
            print(f"report written: {args.out}")
    if args.md:
        import os as _os

        parent = _os.path.dirname(_os.path.abspath(args.md))
        _os.makedirs(parent, exist_ok=True)
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(
                render_markdown(
                    results, __version__,
                    extra={"repo": summary.repo, "revision": summary.revision,
                           "files_total": summary.files_total,
                           "files_downloaded": summary.files_downloaded,
                           "files_range_proxied": summary.files_range_proxied,
                           "hashes_verified": summary.files_verified,
                           "files_skipped": summary.files_skipped,
                           "unverifiable (no published LFS sha256)": summary.files_unverifiable},
                )
            )
        if not args.quiet:
            print(f"markdown report written: {args.md}")
    if args.html:
        _write_html_report(
            args.html, results,
            extra={"repo": summary.repo, "revision": summary.revision,
                   "files_total": summary.files_total,
                   "files_downloaded": summary.files_downloaded,
                   "hashes_verified": summary.files_verified,
                   "files_skipped": summary.files_skipped,
                   "unverifiable (no published LFS sha256)": summary.files_unverifiable},
            quiet=args.quiet,
        )
    if args.json:
        import json

        print(json.dumps({"repo_summary": summary.to_dict(),
                          **results_to_json(results, __version__)}, indent=2))
    return exit_code_for(results)


def cmd_explain(args: argparse.Namespace) -> int:
    """Print check rationale: catalog (no args) or full blocks (with ids)."""
    from .checks_meta import CHECKS, FAMILY_ORDER, family_key

    ids = [c.strip().upper() for c in args.check_ids if c.strip()]

    if not ids:
        print("weighthound check catalog "
              "— full rationale: weighthound explain <CHECK-ID>\n")
        current = None
        for cid in sorted(CHECKS, key=family_key):
            meta = CHECKS[cid]
            if meta.family != current:
                current = meta.family
                print(f"  [{current}]")
            print(f"    {meta.check_id:<12} {meta.name}")
        print(f"\n  {len(CHECKS)} checks across {len(FAMILY_ORDER)} families. "
              "Severities: CRITICAL/HIGH/MEDIUM fail the scan (exit 1); "
              "LOW/INFO are advisory and never fail it.")
        return 0

    unknown: list[str] = []
    for cid in ids:
        meta = CHECKS.get(cid)
        if meta is None:
            unknown.append(cid)
            continue
        print(f"{meta.check_id} — {meta.name}  [{meta.family}]")
        print(f"  What:  {meta.what}")
        print(f"  Why:   {meta.why}")
        if meta.limits:
            print(f"  Limits: {meta.limits}")
        print()

    if unknown:
        for cid in unknown:
            print(f"unknown check: {cid}", file=sys.stderr)
        print("run 'weighthound explain' with no arguments for the catalog",
              file=sys.stderr)
        return 2
    return 0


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
    sp.add_argument("--md", help="write Markdown report to this path")
    sp.add_argument("--html", help="write self-contained HTML report to this path")
    sp.add_argument("--json", action="store_true", help="print JSON report to stdout")
    sp.add_argument("-q", "--quiet", action="store_true", help="one line per finding")
    sp.set_defaults(func=cmd_scan)

    dm = sub.add_parser(
        "demo",
        help="60-second self-demo: synthetic fixtures generated + scanned (never executed)",
    )
    dm.set_defaults(func=cmd_demo)

    ov = sub.add_parser(
        "ollama-verify",
        help="verify Ollama store blobs against manifest digests (read-only)",
    )
    ov.add_argument("--store", help="ollama models dir (default: $OLLAMA_MODELS or ~/.ollama/models)")
    ov.add_argument("--model", help="only verify this model (NAME or NAME:TAG)")
    ov.add_argument("--out", help="write JSON report to this path")
    ov.add_argument("--md", help="write Markdown report to this path")
    ov.add_argument("--html", help="write self-contained HTML report to this path")
    ov.add_argument("-q", "--quiet", action="store_true")
    ov.set_defaults(func=cmd_ollama_verify)

    sr = sub.add_parser(
        "scan-repo",
        help="fetch a Hugging Face model repo, verify declared LFS hashes, audit",
    )
    sr.add_argument("repo", help="HF repo id, e.g. 'sshleifer/tiny-distilbert-base-cased-distilled-squad'")
    sr.add_argument("--revision", default="main", help="git revision / branch / tag (default: main)")
    sr.add_argument("--list", action="store_true", help="print the file inventory and download nothing")
    sr.add_argument(
        "--max-download-mb", type=int, default=64,
        help="download+scan files up to this size (default 64; 0 = no cap — can be huge)",
    )
    sr.add_argument("--include", action="append", metavar="GLOB", help="only these files (fnmatch; repeatable)")
    sr.add_argument("--exclude", action="append", metavar="GLOB", help="skip these files (fnmatch; repeatable)")
    sr.add_argument(
        "--no-range-scan", action="store_true",
        help="disable range-lite: over-cap GGUF/safetensors files are skipped "
             "instead of inspected via head+tail windows (default: range-lite ON)",
    )
    sr.add_argument("--out", help="write JSON report to this path")
    sr.add_argument("--md", help="write Markdown report to this path")
    sr.add_argument("--html", help="write self-contained HTML report to this path")
    sr.add_argument("--json", action="store_true", help="print JSON report to stdout")
    sr.add_argument("-q", "--quiet", action="store_true")
    sr.set_defaults(func=cmd_scan_repo)

    ex = sub.add_parser(
        "explain",
        help="why a check exists and why its severity (e.g. 'explain GGUF-008')",
    )
    ex.add_argument(
        "check_ids", nargs="*", metavar="CHECK-ID",
        help="check ids to explain (no args = print the full catalog)",
    )
    ex.set_defaults(func=cmd_explain)
    return p


def _harden_stdio() -> None:
    """Never crash on consoles that cannot encode our glyphs.

    Legacy Windows consoles (cp1252/cp850 codepages) raise
    UnicodeEncodeError on characters like `→`. Reconfiguring with
    errors="replace" degrades them to `?` instead of killing the scan.
    UTF-8 streams (Windows Terminal, most Linux/macOS setups) are
    unaffected. File outputs always use explicit encoding="utf-8".
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass  # not a TextIOWrapper (exotic capture harnesses)


def main(argv: list[str] | None = None) -> int:
    _harden_stdio()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"weighthound error: {exc}", file=sys.stderr)
        return 2