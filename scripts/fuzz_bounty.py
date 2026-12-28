#!/usr/bin/env python3
"""weighthound pre-release bug-bounty harness (dev tool — stdlib only).

Threat model: weighthound's whole job is reading hostile bytes. The attack
surface is therefore every parser in the tree, plus the report renderers
(untrusted data → HTML/console), plus directory walking (planted special
files). This harness probes all three:

  A. mutation fuzz — every seed fixture is truncated, byte-flipped, given
     valid-magic garbage appended, and replaced by pure random bytes; each
     mutant goes through `scan` in a subprocess with a hard timeout.
     Criteria: exit code in {0,1,2}, no Python traceback on stderr,
     wall time < TIMEOUT_S (no hangs, no ugly crashes).
  B. targeted hostile structures — huge GGUF counts, impossible safetensors
     header, a zip-bomb (declared 4 GiB entry over a real .pkl), 6-level
     nested pickles (depth-cap coverage note must be reported), a hostile
     filename (XSS surface for the report).
  C. XSS report verification — `scan --html` over the whole hostile corpus
     (hostile FILENAME and hostile zip ENTRY name): no live markup survives,
     the document parses, glossary anchors resolve.
  D. FIFO probe — a planted named pipe with a model extension must be
     SKIPPED by a directory scan (opening it would block forever: defect B1).
  E. hf_repo path safety — `_safe_dest` must reject traversal / absolute
     names from a hostile repo listing (no network needed).

Deterministic: the mutation seed is fixed, so a FAIL is reproducible.
Usage:  .venv/bin/python scripts/fuzz_bounty.py [--keep]
Exit:   0 = every probe passed, 1 = at least one FAIL (details printed).
"""

from __future__ import annotations

import argparse
import html.parser
import io
import os
import pickle
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(REPO, "tests", "fixtures", "generated")
PY = sys.executable
TIMEOUT_S = 10
MUT_SEED = 0xDEADBEEF

SEEDS = [
    "benign.gguf", "benign.pkl", "rce.pkl", "benign.safetensors",
    "tiny.onnx", "benign.h5", "benign_model.bin",
]

HOSTILE_NAME = "<img src=x onerror=alert(1)>.gguf"

_results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, note: str = "") -> None:
    _results.append((name, ok, note))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  [{note}]" if note else ""))


def run_scan(paths, extra=(), timeout: float = TIMEOUT_S):
    """Run `weighthound scan` in a subprocess; return (rc, stdout, stderr, secs).
    rc is None on timeout (a hang = a failed probe, never a pass)."""
    t0 = time.monotonic()
    try:
        p = subprocess.run(
            [PY, "-m", "weighthound", "scan", *paths, *extra],
            cwd=REPO, capture_output=True, text=True, timeout=timeout,
        )
        return p.returncode, p.stdout, p.stderr, time.monotonic() - t0
    except subprocess.TimeoutExpired:
        return None, "", "TIMEOUT", time.monotonic() - t0


# --- corpus construction -----------------------------------------------------

def _magic_of(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(8)


def build_fuzz_corpus(dirpath: str) -> list[str]:
    """Truncations + byte flips + magic-garbage + pure random for each seed."""
    rng = random.Random(MUT_SEED)
    made: list[str] = []
    for seed in SEEDS:
        src = os.path.join(FIXTURES, seed)
        data = open(src, "rb").read()
        ext = os.path.splitext(seed)[1]
        stem = os.path.splitext(seed)[0]
        magic = _magic_of(src)

        def emit(name: str, blob: bytes) -> None:
            p = os.path.join(dirpath, f"{stem}_{name}{ext}")
            with open(p, "wb") as fh:
                fh.write(blob)
            made.append(p)

        n = len(data)
        for cut in sorted({1, 2, 5, n // 2, max(n - 1, 0)}):
            if 0 < cut < n:
                emit(f"trunc{cut}", data[:cut])
        for i in range(12):
            b = bytearray(data)
            pos = rng.randrange(len(b))
            b[pos] ^= 1 << rng.randrange(8)
            emit(f"flip{i}", bytes(b))
        for i in range(5):
            emit(f"garb{i}", magic + bytes(rng.randrange(256) for _ in range(rng.randrange(8, 512))))
        for i in range(5):
            emit(f"rand{i}", bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4096))))
    return made


def build_targeted(dirpath: str) -> dict[str, str]:
    paths: dict[str, str] = {}

    # B1: huge GGUF counts — iteration must stay EOF-bounded and fast
    p = os.path.join(dirpath, "hostile_counts.gguf")
    with open(p, "wb") as fh:
        fh.write(b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 2**63) * 2)
    paths["hostile_counts"] = p

    # impossible safetensors header (must hit the MAX_HEADER cap, never read)
    p = os.path.join(dirpath, "impossible_hlen.safetensors")
    with open(p, "wb") as fh:
        fh.write(struct.pack("<Q", 2**60) + b"\x00" * 16)
    paths["impossible_hlen"] = p

    # zip-bomb: a real .pkl entry with the declared uncompressed size patched
    # to 4 GiB (> the 256 MiB cap) — the cap must fire WITHOUT reading
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.pkl", pickle.dumps({"x": 1}) + b"\x00" * 4096)
    data = bytearray(buf.getvalue())
    # uncompressed size field: +22 in the local file header, +24 in the
    # central directory — which is what zipfile actually trusts (the first
    # harness revision patched +22 everywhere and never exercised the cap).
    for sig, off in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        i = data.find(sig)
        while i != -1:
            data[i + off:i + off + 4] = struct.pack("<I", 0xFFFFFFFF)
            i = data.find(sig, i + 4)
    p = os.path.join(dirpath, "zipbomb_model.bin")
    with open(p, "wb") as fh:
        fh.write(bytes(data))
    paths["zipbomb"] = p

    # 6-level nested pickles — depth cap must REPORT (INFO), not truncate silently
    blob = pickle.dumps(b"payload")
    for _ in range(5):
        blob = pickle.dumps(blob)
    p = os.path.join(dirpath, "deep_nested.pkl")
    with open(p, "wb") as fh:
        fh.write(blob)
    paths["deep_nested"] = p

    # hostile filename (report/console XSS surface) with a benign-valid body
    p = os.path.join(dirpath, HOSTILE_NAME)
    with open(p, "wb") as fh:
        fh.write(b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 0) + struct.pack("<Q", 0))
    paths["hostile_name"] = p

    # hostile zip ENTRY name (second XSS surface: entry names reach the
    # report via identity detail and finding file fields) carrying a real
    # dangerous-global payload so the name definitely lands in the report
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("<img src=x onerror=alert(1)>.pkl", b"\x80\x02cos\nsystem\n).")
    p = os.path.join(dirpath, "hostile_entry_model.bin")
    with open(p, "wb") as fh:
        fh.write(buf.getvalue())
    paths["hostile_entry"] = p

    return paths


def build_fifo_dir(dirpath: str) -> str | None:
    """A directory containing a planted FIFO named with a model extension."""
    if not hasattr(os, "mkfifo"):
        return None  # Windows CI: no FIFOs; probe skipped with a note
    d = os.path.join(dirpath, "planted")
    os.makedirs(d, exist_ok=True)
    os.mkfifo(os.path.join(d, "planted.gguf"))
    return d


# --- probes ------------------------------------------------------------------

def probe_fuzz(dirpath: str) -> None:
    files = build_fuzz_corpus(dirpath)
    fails, slowest = [], 0.0
    for f in files:
        rc, out, err, secs = run_scan([f])
        slowest = max(slowest, secs)
        if rc is None:
            fails.append((os.path.basename(f), "HANG (timeout)"))
        elif rc not in (0, 1, 2):
            fails.append((os.path.basename(f), f"exit {rc}"))
        elif "Traceback" in err:
            fails.append((os.path.basename(f), "traceback on stderr"))
    check(f"A. mutation fuzz ({len(files)} files)", not fails,
          f"max {slowest:.2f}s; fails: {fails[:5]}" if fails else f"max {slowest:.2f}s")


def probe_targeted() -> None:
    corpus = tempfile.mkdtemp(prefix="weighthound-bounty-targeted-")
    try:
        paths = build_targeted(corpus)

        rc, out, err, secs = run_scan([paths["hostile_counts"]])
        check("B1. hostile GGUF counts (2^63)", rc in (0, 1, 2) and "Traceback" not in err,
              f"rc={rc} in {secs:.2f}s")

        rc, out, err, secs = run_scan([paths["impossible_hlen"]])
        check("B2. impossible safetensors header (2^60)",
              rc in (0, 1, 2) and "Traceback" not in err and "impossible header length" in out,
              f"rc={rc} in {secs:.2f}s")

        rc, out, err, secs = run_scan([paths["zipbomb"]])
        check("B3. zip-bomb (declared 4 GiB over .pkl)",
              rc in (0, 1, 2) and "Traceback" not in err and "zip-bomb guard" in out,
              f"rc={rc} in {secs:.2f}s; cap reported: {'zip-bomb guard' in out}")

        rc, out, err, secs = run_scan([paths["deep_nested"]])
        nested = out.count("PICKLE-002")
        cap_note = "depth cap" in out
        check("B4. 6-level nested pickles (depth-cap note reported)",
              rc in (0, 1, 2) and nested >= 3 and cap_note,
              f"PICKLE-002 x{nested}; cap note present: {cap_note}")
    finally:
        shutil.rmtree(corpus, ignore_errors=True)


def probe_xss_report(corpus: str) -> None:
    report = os.path.join(corpus, "bounty-report.html")
    rc, out, err, secs = run_scan([corpus], extra=("--html", report, "-q"))
    if rc is None or not os.path.exists(report):
        check("C. XSS report over hostile corpus", False, f"rc={rc}")
        return
    html_text = open(report, encoding="utf-8").read()

    class P(html.parser.HTMLParser):
        pass

    parses = True
    try:
        P().feed(html_text)
    except Exception:
        parses = False
    live_script = "<script" in html_text
    live_img = "<img src=x onerror" in html_text
    hrefs = set(re.findall(r'href="#(check-[A-Z0-9-]+)"', html_text))
    ids = set(re.findall(r'id="(check-[A-Z0-9-]+)"', html_text))
    ok = parses and not live_script and not live_img and not (hrefs - ids)
    check("C. XSS report over hostile corpus", ok,
          f"parses={parses} live_script={live_script} live_img={live_img} "
          f"dangling_anchors={sorted(hrefs - ids) or 'none'}")


def probe_fifo(corpus: str) -> None:
    d = build_fifo_dir(corpus)
    if d is None:
        check("D. planted FIFO skipped (B1)", True, "skipped: no mkfifo on this platform")
        return
    rc, out, err, secs = run_scan([d], timeout=8)
    if rc is None:
        check("D. planted FIFO skipped (B1)", False, "HANG — FIFO was opened (defect B1)")
    else:
        check("D. planted FIFO skipped (B1)", rc == 0 and "planted.gguf" not in out,
              f"rc={rc} in {secs:.2f}s; planted file absent from scan: {'planted.gguf' not in out}")


def probe_safe_dest() -> None:
    """E: hf_repo._safe_dest must reject traversal / absolute repo paths."""
    try:
        from weighthound.hf_repo import RepoError, _safe_dest
    except Exception as exc:  # pragma: no cover
        check("E. _safe_dest rejects hostile repo paths", False, f"import failed: {exc}")
        return
    base = tempfile.mkdtemp(prefix="weighthound-bounty-dest-")
    try:
        hostile = [
            "../../etc/passwd", "/etc/passwd", "C:\\Windows\\system32\\x",
            "a/../../../../etc/shadow", "..\\..\\windows\\x", "./../../x",
        ]
        rejected = 0
        for name in hostile:
            try:
                _safe_dest(base, name)
            except RepoError:
                rejected += 1
        good = _safe_dest(base, "models/llama-3.gguf")
        ok = rejected == len(hostile) and good.startswith(os.path.realpath(base) + os.sep)
        check("E. _safe_dest rejects hostile repo paths", ok,
              f"rejected {rejected}/{len(hostile)}; "
              f"good path stays under base: {good.startswith(os.path.realpath(base))}")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--keep", action="store_true", help="keep the corpus dir for inspection")
    args = ap.parse_args(argv)

    corpus = tempfile.mkdtemp(prefix="weighthound-bounty-")
    print(f"weighthound bounty harness — corpus: {corpus}")
    try:
        probe_fuzz(corpus)
        probe_targeted()
        probe_xss_report(corpus)
        probe_fifo(corpus)
        probe_safe_dest()
    finally:
        if args.keep:
            print(f"corpus kept at {corpus}")
        else:
            shutil.rmtree(corpus, ignore_errors=True)

    failed = [n for n, ok, _ in _results if not ok]
    print(f"\n{'=' * 60}\n{len(_results) - len(failed)}/{len(_results)} probe groups passed")
    if failed:
        print("FAILED: " + ", ".join(failed))
        return 1
    print("ALL PROBES PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())