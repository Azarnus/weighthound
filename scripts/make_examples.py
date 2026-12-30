#!/usr/bin/env python3
"""Generate the committed examples/ reports (mission 11, phase A).

Two sections:
  examples/benign/      — reports of REAL Hugging Face repos, scanned
                          first and committed ONLY if the verdict is
                          clean. The MANIFEST pins the repo, the exact
                          commit sha (via the HF API at generation
                          time), and every file's declared LFS sha256.
  examples/detections/  — one report pair per detection class, from the
                          synthetic fixtures (created, NEVER executed —
                          the core law applies here too).

Volatile fields are normalized so `tests/test_examples.py` can
regenerate and diff byte-for-byte:
  - JSON "generated_at"  -> "<normalized>"
  - MD   "- **Date:**"   -> "<normalized>"
  - absolute temp paths  -> stable labels ("fixtures/<name>", "repo/<name>")

Usage:
  python scripts/make_examples.py [--skip-benign]

The benign section needs network (HF API + downloads); the detections
section is fully offline. tests/test_examples.py only exercises the
offline part — network regeneration is a maintainer action.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
EXAMPLES = os.path.join(ROOT, "examples")

#: One detection example per detection class — covers all five format
#: families, every severity tier, and the Unicode-stego check.
DETECTIONS = [
    "rce.pkl",                # CRITICAL pickle RCE (__reduce__ → os.system)
    "nested_pickle.bin",      # pickle stream hidden inside a bytes operand
    "hostile_template.gguf",  # Jinja2 SSTI gadget pipe in chat_template
    "url_metadata.gguf",      # download lure / URL in metadata (LOW)
    "stego_bidi.gguf",        # BiDi override hidden in chat_template
    "stego_tags.gguf",        # tag-character run spelling 'exfil data'
    "tail_pe.gguf",           # synthetic PE structure smuggled in the tail
    "injection.gguf",         # prompt-injection instruction in chat_template
    "py_dropper.py",          # trust_remote_code dropper: fetch + decode + exec
    "Modelfile_evil",         # Modelfile: injection + curl|sh + exfil URL
    "evil_meta.safetensors",  # URL lure in __metadata__
    "bad_offsets.safetensors",  # tensor offsets beyond end of file
    "onnx_evil_meta.onnx",    # download-and-execute in doc_string
    "evil_url.h5",            # download-and-execute in HDF5 payload
]

#: Real repos for the benign section. Verified small (< 1 MiB each) and
#: CLEAN at generation time; the script refuses to commit a non-clean
#: verdict. Revision is pinned at generation time from the API's commit
#: sha and recorded in examples/MANIFEST.json.
BENIGN_REPOS = [
    ("sshleifer/tiny-distilbert-base-cased-distilled-squad",
     "tiny distilled squad model — pytorch-zip + HDF5 + tokenizer files, "
     "0.75 MiB total"),
]

_DATE_JSON_RE = re.compile(r'"generated_at":\s*"[^"]*"')
_DATE_MD_RE = re.compile(r"^- \*\*Date:\*\* .*$", re.M)


def _run_scan(args: list[str], expect: set[int]) -> None:
    r = subprocess.run([sys.executable, "-m", "weighthound", *args],
                       capture_output=True, text=True)
    if r.returncode not in expect:
        raise RuntimeError(
            f"weighthound {' '.join(args[:2])} exited {r.returncode} "
            f"(expected one of {sorted(expect)}):\n{r.stdout}\n{r.stderr}"
        )


#: Separator variants for prefix stripping. Windows reports store paths
#: with '\\' (and JSON-escaped as '\\\\' in raw text) — a raw-text
#: replace keyed on os.sep alone never matched on Windows (defect C5:
#: CI 4/4 windows legs failed the regen-diff). Stripping is
#: separator-aware and runs on the PARSED object (real backslashes), so
#: it behaves identically on any host OS.
_SEPS = ("\\", "/", os.sep)


def _strip_prefixes(text: str, strips: list[tuple[str, str]]) -> str:
    for prefix, replacement in strips:
        if not prefix:
            continue  # str.replace("", x) would interleave x everywhere
        for sep in _SEPS:
            text = text.replace(prefix + sep, replacement)
        text = text.replace(prefix, replacement)
    return text


def _normalize_obj(obj, strips: list[tuple[str, str]]):
    if isinstance(obj, str):
        return _strip_prefixes(obj, strips)
    if isinstance(obj, dict):
        return {k: _normalize_obj(v, strips) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_obj(v, strips) for v in obj]
    return obj


def normalize_report_json(raw: str, strips: list[tuple[str, str]]) -> str:
    """Make a JSON report byte-stable — parse-first (defect C5 fix).

    Parsing turns JSON-escaped backslashes into real ones, so prefix
    stripping works on any host OS. Re-serialized with the EXACT
    settings findings.dump_json uses (indent=2, ensure_ascii=False,
    trailing newline) so regenerated output is byte-identical to the
    committed example.
    """
    doc = json.loads(raw)
    doc["generated_at"] = "<normalized>"
    doc = _normalize_obj(doc, strips)
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def normalize_report_text(text: str, strips: list[tuple[str, str]]) -> str:
    """Make a markdown report byte-stable: normalize date + temp paths."""
    text = _DATE_JSON_RE.sub('"generated_at": "<normalized>"', text)
    text = _DATE_MD_RE.sub("- **Date:** <normalized>", text)
    return _strip_prefixes(text, strips)


def generate_detections() -> dict[str, str]:
    """Build the synthetic fixtures, scan each, return {relpath: content}.

    Pure function over (fixtures, code) — no network, no writes outside
    a temp dir. tests/test_examples.py imports this and diffs the result
    against the committed examples/detections/.
    """
    from weighthound import demo as demo_mod

    work = tempfile.mkdtemp(prefix="weighthound-examples-")
    fx_dir = os.path.join(work, "fixtures")
    try:
        demo_mod.build_all(fx_dir, verbose=False)
        out: dict[str, str] = {}
        for name in DETECTIONS:
            stem = os.path.splitext(name)[0]
            jpath = os.path.join(work, f"{stem}.report.json")
            mpath = os.path.join(work, f"{stem}.report.md")
            # 0 (only LOW/INFO findings, e.g. url_metadata.gguf) or 1
            # (>= MEDIUM) are both valid; 2 = scan error = failure. The
            # actual exit code is recorded in the MANIFEST — the test
            # asserts reports against it.
            _run_scan(["scan", os.path.join(fx_dir, name),
                       "--out", jpath, "--md", mpath, "-q"], expect={0, 1})
            strips = [(fx_dir, "fixtures/"), (work, "")]
            with open(jpath, encoding="utf-8") as fh:
                out[f"detections/{stem}.report.json"] = normalize_report_json(fh.read(), strips)
            with open(mpath, encoding="utf-8") as fh:
                out[f"detections/{stem}.report.md"] = normalize_report_text(fh.read(), strips)
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _repo_commit_sha(repo: str) -> str:
    url = f"https://huggingface.co/api/models/{repo}"
    with urllib.request.urlopen(url, timeout=20) as r:
        return json.load(r)["sha"]


def _repo_listing(repo: str, revision: str) -> list[dict]:
    url = f"https://huggingface.co/api/models/{repo}?blobs=true&revision={revision}"
    with urllib.request.urlopen(url, timeout=20) as r:
        data = json.load(r)
    files = []
    for s in data.get("siblings", []):
        lfs = s.get("lfs") or {}
        files.append({
            "path": s["rfilename"],
            "size": s.get("size"),
            "lfs_sha256": lfs.get("sha256") if isinstance(lfs, dict) else None,
        })
    return sorted(files, key=lambda f: f["path"])


def generate_benign() -> tuple[dict[str, str], list[dict]]:
    """Scan the curated real repos; return ({relpath: content}, manifest
    entries). REFUSES to produce output if any verdict is not clean."""
    out: dict[str, str] = {}
    entries: list[dict] = []
    for repo, note in BENIGN_REPOS:
        sha = _repo_commit_sha(repo)
        listing = _repo_listing(repo, sha)
        work = tempfile.mkdtemp(prefix="weighthound-examples-")
        try:
            jpath = os.path.join(work, "report.json")
            mpath = os.path.join(work, "report.md")
            # exit 0 required: the repo must be CLEAN or we do not ship it
            _run_scan(["scan-repo", repo, "--revision", sha,
                       "--out", jpath, "--md", mpath, "-q"], expect={0})
            with open(jpath, encoding="utf-8") as fh:
                raw = fh.read()
            # The report paths are repo-relative already (scan_repo stores
            # f.path, never the temp download dir) — only dates need
            # normalizing here.
            strips: list[tuple[str, str]] = []
            slug = repo.replace("/", "__")
            out[f"benign/{slug}.report.json"] = normalize_report_json(raw, strips)
            with open(mpath, encoding="utf-8") as fh:
                out[f"benign/{slug}.report.md"] = normalize_report_text(fh.read(), strips)
            entries.append({
                "repo": repo,
                "pinned_revision": sha,
                "pinned_via": "HF API commit sha at generation time",
                "note": note,
                "verdict": "clean",
                "files": listing,
                "report_json": f"benign/{slug}.report.json",
                "report_md": f"benign/{slug}.report.md",
            })
            print(f"benign: {repo} @ {sha[:12]} — CLEAN, {len(listing)} files")
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return out, entries


def _detection_entry(name: str, stem: str, report_json: str) -> dict:
    """Manifest entry for one detection example, filled from the generated
    report itself (exit code + fired check ids) — the committed reports
    and the manifest can never silently disagree."""
    doc = json.loads(report_json) if report_json else {}
    check_ids = sorted({
        f["check_id"]
        for fl in doc.get("files", [])
        for f in fl.get("findings", [])
    })
    return {
        "report_json": f"detections/{stem}.report.json",
        "report_md": f"detections/{stem}.report.md",
        "fixture": name,
        "exit_code": doc.get("summary", {}).get("exit_code"),
        "check_ids": check_ids,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--skip-benign", action="store_true",
                    help="regenerate detections only (offline)")
    args = ap.parse_args(argv)

    reports = generate_detections()
    manifest_benign: list[dict] = []
    if args.skip_benign:
        # preserve the committed benign entries — regenerating them needs
        # network, and --skip-benign must not erase them (it once wrote
        # "benign": [] over the committed MANIFEST)
        existing = os.path.join(EXAMPLES, "MANIFEST.json")
        if os.path.exists(existing):
            with open(existing, encoding="utf-8") as fh:
                manifest_benign = json.load(fh).get("benign", [])
    else:
        b_reports, manifest_benign = generate_benign()
        reports.update(b_reports)

    from weighthound import __version__
    import datetime

    manifest = {
        "generated": datetime.date.today().isoformat(),
        "tool_version": __version__,
        "how_to_regenerate": "python scripts/make_examples.py  (detections "
                             "are offline; benign needs network)",
        "determinism": "reports are byte-stable after normalization "
                       "(dates + temp paths); tests/test_examples.py "
                       "regenerates and diffs the detection section",
        "benign": manifest_benign,
        "detections": {
            stem: _detection_entry(name, stem, reports.get(f"detections/{stem}.report.json", ""))
            for name in DETECTIONS
            for stem in [os.path.splitext(name)[0]]
        },
    }
    reports["MANIFEST.json"] = json.dumps(manifest, indent=2) + "\n"

    for relpath, content in reports.items():
        dest = os.path.join(EXAMPLES, relpath)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        print(f"wrote examples/{relpath}")
    print(f"done — {len(reports)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
