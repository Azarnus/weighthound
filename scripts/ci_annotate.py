#!/usr/bin/env python3
"""CI helper: turn a failed test run into anonymously-readable annotations.

GitHub job logs are sign-in-gated even on public repos (the logs API
returns 403 for anonymous callers; the website shows "Sign in to view
logs"). Check-run *annotations* and *output*, by contrast, are anonymously
readable via the public API and shown on the run page. This script parses
the output files written by `.github/workflows/ci.yml` (`pytest.log`,
`smoke.log`) and publishes the failure details as a check run, so a red
matrix leg is debuggable without log access.

Schema notes (per the Checks API docs, verified 2026-12-29):
- every annotation REQUIRES path, start_line, end_line, annotation_level,
  message — annotations without a resolvable source location are moved to
  output.text instead of being sent invalid (v1 of this script omitted
  end_line and its POST was rejected with 422);
- output.summary and output.text are the reliable channels (max 65535).

Two-stage POST: if the full payload is rejected for any reason, a minimal
check run (name/head_sha/status/conclusion/output only) is posted carrying
the API's own error — so a publisher failure is itself readable without
log access.

Best-effort by design: any problem prints a note and exits 0 — the job is
already red; this must never change that conclusion or mask the failure.

Usage (normally from CI, where the workflow supplies the env vars):
    python scripts/ci_annotate.py [--dry-run]

Environment:
    GH_TOKEN             token with checks:write (CI: ${{ github.token }})
    GITHUB_REPOSITORY    owner/repo
    GITHUB_SHA           head commit the check run is attached to
    JOB_NAME             human label of the matrix leg (e.g. "windows-latest / py3.11")

--dry-run prints the payload instead of posting it; no env vars needed.
Stdlib only — same rule as the product.
"""

from __future__ import annotations

import json
import locale
import os
import platform
import re
import sys
import urllib.error
import urllib.request

MAX_ANNOTATIONS = 25
MAX_TITLE = 200
MAX_MESSAGE = 1500
MAX_SUMMARY = 20000
MAX_TEXT = 60000

# pytest traceback block headers: "_________ test_name _________"
# (also matches "____ ERROR at setup of test_name ____").
_BLOCK_RE = re.compile(r"^_{5,}\s*(.+?)\s*_{5,}\s*$")
# source location inside a traceback: "tests/test_cli.py:41: UnicodeDecodeError"
_LOC_RE = re.compile(r"^(tests/\S+\.py):(\d+):")
# a test path inside a short-summary line: "FAILED tests/test_cli.py::test_x - ..."
_SUMMARY_LOC_RE = re.compile(r"((?:tests|scripts)/\S+\.py)::")


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def parse_failures(text: str) -> tuple[list[dict], list[str], str]:
    """Return (blocks, summary_lines, final_line) from pytest output.

    A *block* is one failed/errored test's traceback section: its header
    name, the `E ...` exception lines inside it, and the source location
    of the first frame that points into tests/ (if any).
    """
    blocks: list[dict] = []
    current: dict | None = None
    summary_lines: list[str] = []
    final_line = ""
    for line in text.splitlines():
        m = _BLOCK_RE.match(line)
        if m:
            current = {"name": m.group(1).strip(), "errs": [], "path": None, "line": None}
            blocks.append(current)
            continue
        if current is not None:
            if line.startswith("E "):
                current["errs"].append(line.strip())
            elif current["path"] is None:
                loc = _LOC_RE.match(line)
                if loc:
                    current["path"] = loc.group(1)
                    current["line"] = int(loc.group(2))
        if line.startswith(("FAILED ", "ERROR ")):
            summary_lines.append(line.strip())
    lines = [l for l in text.splitlines() if l.strip()]
    if lines:
        final_line = lines[-1].strip()
    return blocks, summary_lines, final_line


def _annotation(path: str, line: int, title: str, message: str) -> dict:
    """A schema-valid annotation: path/start_line/end_line are REQUIRED."""
    return {
        "path": path,
        "start_line": line,
        "end_line": line,
        "annotation_level": "failure",
        "title": title[:MAX_TITLE],
        "message": message[:MAX_MESSAGE],
    }


def build_payload(pytest_log: str | None, smoke_log: str | None, job: str) -> dict:
    env_info = (
        f"runner env: python {platform.python_version()} on {platform.system()} "
        f"{platform.release()} ({platform.machine()}) | "
        f"locale.getpreferredencoding(False)={locale.getpreferredencoding(False)} | "
        f"utf8_mode={sys.flags.utf8_mode}"
    )

    annotations: list[dict] = []
    notes: list[str] = []

    if pytest_log is None:
        notes.append("pytest.log not found — the suite step never ran "
                     "(an earlier step failed; see job logs for that step).")
    else:
        blocks, summary_lines, final_line = parse_failures(pytest_log)
        notes = [l for l in pytest_log.splitlines() if l.strip()][:2]
        if final_line:
            notes.append(f"pytest final line: {final_line}")

        for blk in blocks[:MAX_ANNOTATIONS]:
            short = next((s for s in summary_lines if blk["name"].split()[-1] in s), "")
            msg = "\n".join(p for p in (short, *blk["errs"]) if p) or "(no E-lines captured)"
            path = blk["path"]
            line = blk["line"] or 1
            if path is None and short:
                m = _SUMMARY_LOC_RE.search(short)
                if m:
                    path, line = m.group(1), 1
            if path is None:
                # no resolvable location -> cannot send a valid annotation;
                # the information goes to output.text instead
                notes.append(f"[no source location] {blk['name']}: {msg[:300]}")
                continue
            annotations.append(_annotation(path, line, blk["name"], msg))

        if not blocks:
            for s in summary_lines[:MAX_ANNOTATIONS]:
                m = _SUMMARY_LOC_RE.search(s)
                if not m:
                    notes.append(s[:300])
                    continue
                annotations.append(_annotation(
                    m.group(1), 1, s.split(" - ")[0], s))
            if not summary_lines:
                notes.append("no FAILED/ERROR blocks or summary lines parsed — "
                             "the log tail is in output.text below")

    smoke_tail = ""
    if smoke_log is not None:
        smoke_lines = [l for l in smoke_log.splitlines() if l.strip()]
        if smoke_lines:
            notes.append(f"smoke.log last line: {smoke_lines[-1][:200]}")
            smoke_tail = "\n".join(smoke_lines[-40:])

    if not annotations:
        notes.append(f"(no source-annotatable failures parsed; {len(notes)} note(s) "
                     "and the log tails are in output.text)")

    n = len(annotations)
    title = (f"{n} failure annotation(s) ({job})" if n
             else f"CI failure details ({job})")
    text_parts = [env_info, *notes]
    if pytest_log:
        text_parts.append("--- pytest.log tail ---\n" + pytest_log[-6000:])
    if smoke_tail:
        text_parts.append("--- smoke.log tail ---\n" + smoke_tail[-2000:])
    return {
        "name": f"CI failure details ({job})",
        "status": "completed",
        "conclusion": "failure",
        "output": {
            "title": title[:MAX_TITLE],
            "summary": ("\n".join(notes))[:MAX_SUMMARY],
            "text": ("\n".join(text_parts))[:MAX_TEXT],
            "annotations": annotations,
        },
    }


def _post(payload: dict, token: str, repo: str) -> int:
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/check-runs",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status


def main() -> int:
    try:
        dry = "--dry-run" in sys.argv
        job = os.environ.get("JOB_NAME", "ci")
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        sha = os.environ.get("GITHUB_SHA", "")
        token = os.environ.get("GH_TOKEN", "")
        payload = build_payload(_read("pytest.log"), _read("smoke.log"), job)
        if dry or not (token and repo and sha):
            print(json.dumps(payload, indent=2)[:8000])
            if not dry:
                print("(nothing posted: missing GH_TOKEN/GITHUB_REPOSITORY/"
                      "GITHUB_SHA or --dry-run given)", file=sys.stderr)
            return 0
        payload["head_sha"] = sha
        try:
            status = _post(payload, token, repo)
            print(f"annotation check-run published (HTTP {status}, "
                  f"{len(payload['output']['annotations'])} annotation(s))")
        except urllib.error.HTTPError as first:
            # Stage 2: if the full payload is rejected, post a minimal
            # check run carrying the API's own error — a publisher
            # failure must not itself be invisible.
            body = ""
            try:
                body = first.read().decode("utf-8", "replace")[:600]
            except Exception:
                pass
            minimal = {k: payload[k] for k in ("name", "status", "conclusion")}
            minimal["head_sha"] = sha
            minimal["output"] = {
                "title": f"annotation publisher rejected ({job})",
                "summary": (f"full check-run POST failed: HTTP {first.code} "
                            f"{first.reason}\nAPI body: {body}\n\n"
                            + payload["output"]["summary"])[:MAX_SUMMARY],
            }
            try:
                status = _post(minimal, token, repo)
                print(f"minimal fallback published (HTTP {status}); "
                      f"original rejection: HTTP {first.code} {body[:300]}")
            except Exception as second:
                print(f"WARNING: both publish attempts failed: "
                      f"{first!r} then {second!r}", file=sys.stderr)
    except Exception as exc:  # best-effort: never fail the job further
        print(f"WARNING: could not publish annotations: {exc!r}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())