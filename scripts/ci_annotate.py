#!/usr/bin/env python3
"""CI helper: turn a failed test run into anonymously-readable annotations.

GitHub job logs are sign-in-gated even on public repos (the logs API
returns 403 for anonymous callers; the website shows "Sign in to view
logs"). Check-run *annotations*, by contrast, are anonymously readable
via the public API and shown on the run page. This script parses the
output files written by `.github/workflows/ci.yml` (`pytest.log`,
`smoke.log`) and publishes the failure details as a check run with
annotations, so a red matrix leg is debuggable without log access.

Best-effort by design: any problem (missing log, API error, missing
token) prints a note and exits 0 — the job is already red; this must
never change that conclusion or mask the real failure.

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
import urllib.request

MAX_ANNOTATIONS = 25
MAX_TITLE = 200
MAX_MESSAGE = 1500

# pytest traceback block headers: "_________ test_name _________"
# (also matches "____ ERROR at setup of test_name ____").
_BLOCK_RE = re.compile(r"^_{5,}\s*(.+?)\s*_{5,}\s*$")
# source location inside a traceback: "tests/test_cli.py:41: UnicodeDecodeError"
_LOC_RE = re.compile(r"^(tests/\S+\.py):(\d+):")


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


def build_payload(pytest_log: str | None, smoke_log: str | None, job: str) -> dict:
    env_info = (
        f"runner env: python {platform.python_version()} on {platform.system()} "
        f"{platform.release()} ({platform.machine()}) | "
        f"locale.getpreferredencoding(False)={locale.getpreferredencoding(False)} | "
        f"utf8_mode={sys.flags.utf8_mode}"
    )

    annotations: list[dict] = []
    notes: list[str] = []
    blocks: list[dict] = []
    summary_lines: list[str] = []
    final_line = ""

    if pytest_log is None:
        notes.append("pytest.log not found — the suite step never ran "
                     "(an earlier step failed; see job logs for that step).")
    else:
        blocks, summary_lines, final_line = parse_failures(pytest_log)
        head = [l for l in pytest_log.splitlines() if l.strip()][:2]
        notes.extend(head)
        if final_line:
            notes.append(f"pytest final line: {final_line}")

        for blk in blocks[:MAX_ANNOTATIONS]:
            # prefer the short-summary line (concise exception) for this test
            short = next((s for s in summary_lines if blk["name"].split()[-1] in s), "")
            msg_parts = [p for p in (short, *blk["errs"]) if p]
            message = "\n".join(msg_parts)[:MAX_MESSAGE] or "(no E-lines captured)"
            ann = {
                "path": blk["path"],
                "start_line": blk["line"],
                "annotation_level": "failure",
                "title": blk["name"][:MAX_TITLE],
                "message": message,
            }
            annotations.append({k: v for k, v in ann.items() if v is not None})

        if not blocks and summary_lines:
            # failures parsed only from the short summary (no tracebacks)
            for s in summary_lines[:MAX_ANNOTATIONS]:
                annotations.append({
                    "annotation_level": "failure",
                    "title": s.split(" - ")[0][:MAX_TITLE],
                    "message": s[:MAX_MESSAGE],
                })
        if not blocks and not summary_lines:
            notes.append("test suite parsed clean (no FAILED/ERROR blocks) — "
                         "the job failure is in a later step.")

    if smoke_log is not None:
        smoke_lines = [l for l in smoke_log.splitlines() if l.strip()]
        if smoke_lines:
            notes.append(f"smoke.log: {smoke_lines[-1].strip()[:200]}")
        # if pytest parsed clean, surface the smoke tail as the annotation
        if not annotations and smoke_lines:
            annotations.append({
                "annotation_level": "failure",
                "title": f"CLI smoke test failed ({job})"[:MAX_TITLE],
                "message": "\n".join(smoke_lines[-40:])[:MAX_MESSAGE],
            })

    if not annotations:
        annotations.append({
            "annotation_level": "warning",
            "title": f"no failure details parsed ({job})",
            "message": "\n".join(notes)[:MAX_MESSAGE] or "see job logs (sign-in required)",
        })

    n = len([a for a in annotations if a.get("annotation_level") == "failure"])
    title = f"{n} failure detail(s) published ({job})"[:MAX_TITLE] if n else f"CI failure details ({job})"
    summary = "\n".join(notes)[:4000] + f"\n\n{env_info}"
    return {
        "name": f"CI failure details ({job})",
        "status": "completed",
        "conclusion": "failure",
        "output": {"title": title, "summary": summary, "annotations": annotations},
    }


def main() -> int:
    try:
        dry = "--dry-run" in sys.argv
        job = os.environ.get("JOB_NAME", "ci")
        repo = os.environ.get("GITHUB_REPOSITORY", "")
        sha = os.environ.get("GITHUB_SHA", "")
        token = os.environ.get("GH_TOKEN", "")
        payload = build_payload(_read("pytest.log"), _read("smoke.log"), job)
        if dry or not (token and repo and sha):
            print(json.dumps(payload, indent=2)[:6000])
            if not dry:
                print("(dry output: missing GH_TOKEN/GITHUB_REPOSITORY/GITHUB_SHA "
                      "or --dry-run given — nothing posted)", file=sys.stderr)
            return 0
        payload["head_sha"] = sha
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
            print(f"annotation check-run published (HTTP {resp.status})")
    except Exception as exc:  # best-effort: never fail the job further
        print(f"WARNING: could not publish annotations: {exc!r}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())