"""Hugging Face repo scanning — the "scan before you trust" workflow.

Fetches a repo's file inventory from the HF API (which declares each file's
size and, for LFS files, its SHA-256), downloads files up to a size cap into
a throwaway temp dir, **verifies every download against its declared hash**,
and runs the static audit pipeline on what came down.

Never loads or executes anything: files are downloaded byte-for-byte and
inspected by the same static audits as ``weighthound scan``. Downloads land
in ``tempfile.mkdtemp`` and are always removed; nothing is ever written next
to the user's models.

Stdlib only: urllib for HTTP, hashlib for verification, fnmatch for filters.

API shape pinned empirically 2026-12-27 (see docs/handoffs/mission-07):
``GET https://huggingface.co/api/models/<repo>?blobs=true&revision=<ref>``
returns ``{"siblings": [{"rfilename", "size", "blobId", "lfs": {"sha256",
"size", "pointerSize"}}, ...]}``; ``lfs`` is present only for LFS-tracked
files. Download URL: ``https://huggingface.co/<repo>/resolve/<rev>/<path>``.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import range_scan
from .findings import Finding, ScanResult, Severity

API_URL = "https://huggingface.co/api/models/{repo}"
RESOLVE_URL = "https://huggingface.co/{repo}/resolve/{revision}/{path}"
CHUNK = 1024 * 1024  # 1 MiB


class RepoError(Exception):
    """Fatal repo-level failure (not found, gated, network down).

    Raised out of :func:`fetch_listing` / :func:`scan_repo`; the CLI turns it
    into exit code 2. Per-file problems are findings, not exceptions.
    """


@dataclass
class RepoFile:
    """One file in a repo, as declared by the HF API."""

    path: str                  # repo-relative name (rfilename)
    size: int | None = None    # declared bytes (None if the API omitted it)
    sha256: str | None = None  # declared LFS sha256 (None for non-LFS files)
    blob_id: str | None = None

    @property
    def is_lfs(self) -> bool:
        return self.sha256 is not None


@dataclass
class RepoSummary:
    repo: str
    revision: str
    files_total: int = 0
    bytes_total: int = 0
    files_downloaded: int = 0
    files_verified: int = 0      # LFS files whose sha256 matched the declared one
    files_skipped: int = 0       # over the size cap or filtered out
    files_unverifiable: int = 0  # downloaded, but no declared sha256 to check
    files_range_proxied: int = 0  # over-cap files inspected via head+tail windows
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "repo": self.repo,
            "revision": self.revision,
            "files_total": self.files_total,
            "bytes_total": self.bytes_total,
            "files_downloaded": self.files_downloaded,
            "files_verified": self.files_verified,
            "files_skipped": self.files_skipped,
            "files_unverifiable": self.files_unverifiable,
            "files_range_proxied": self.files_range_proxied,
            "errors": self.errors,
        }


# --- HTTP layer (module-level so tests can monkeypatch it) ----------------

def _headers(token: str | None) -> dict[str, str]:
    h = {"User-Agent": "weighthound (static model auditor)"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _http_error(url: str, exc: urllib.error.HTTPError) -> RepoError:
    if exc.code == 404:
        return RepoError(f"not found (404): {url}")
    if exc.code in (401, 403):
        return RepoError(
            f"access denied ({exc.code}) — the repo may be gated or private. "
            "Set HF_TOKEN to a token with access."
        )
    return RepoError(f"HTTP {exc.code} from {url}")


def _http_get_json(url: str, token: str | None = None) -> dict:
    req = urllib.request.Request(url, headers=_headers(token))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise _http_error(url, exc) from exc
    except urllib.error.URLError as exc:
        raise RepoError(f"network error reaching Hugging Face: {exc.reason}") from exc


def _http_download(url: str, dest: str, token: str | None = None) -> int:
    req = urllib.request.Request(url, headers=_headers(token))
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
            shutil.copyfileobj(resp, fh, CHUNK)
    except urllib.error.HTTPError as exc:
        raise _http_error(url, exc) from exc
    except urllib.error.URLError as exc:
        raise RepoError(f"network error: {exc.reason}") from exc
    return os.path.getsize(dest)


# --- listing ---------------------------------------------------------------

def parse_listing(payload: dict) -> list[RepoFile]:
    """Turn an HF API response into RepoFile records (tolerant of shape drift)."""
    files: list[RepoFile] = []
    for sib in payload.get("siblings") or []:
        if not isinstance(sib, dict):
            continue
        name = sib.get("rfilename")
        if not name or not isinstance(name, str):
            continue
        lfs = sib.get("lfs")
        sha = lfs.get("sha256") if isinstance(lfs, dict) else None
        files.append(
            RepoFile(
                path=name,
                size=sib.get("size") if isinstance(sib.get("size"), int) else None,
                sha256=sha if isinstance(sha, str) else None,
                blob_id=sib.get("blobId") if isinstance(sib.get("blobId"), str) else None,
            )
        )
    return files


def fetch_listing(repo: str, revision: str = "main", token: str | None = None) -> list[RepoFile]:
    url = API_URL.format(repo=urllib.parse.quote(repo))
    url += f"?blobs=true&revision={urllib.parse.quote(revision)}"
    return parse_listing(_http_get_json(url, token))


# --- selection + safety ----------------------------------------------------

def select_files(
    files: list[RepoFile],
    include: list[str] | None,
    exclude: list[str] | None,
    max_bytes: int,
) -> tuple[list[RepoFile], list[tuple[RepoFile, str]]]:
    """Split files into (to_download, [(skipped, reason), ...])."""
    selected: list[RepoFile] = []
    skipped: list[tuple[RepoFile, str]] = []
    for f in files:
        if include and not any(fnmatch.fnmatch(f.path, p) for p in include):
            skipped.append((f, "filtered out (no --include match)"))
        elif exclude and any(fnmatch.fnmatch(f.path, p) for p in exclude):
            skipped.append((f, "filtered out (--exclude match)"))
        elif max_bytes and f.size is not None and f.size > max_bytes:
            skipped.append((f, f"over the {max_bytes // (1024 * 1024)} MB download cap"))
        else:
            selected.append(f)
    return selected, skipped


def _safe_dest(base: str, name: str) -> str:
    """Resolve ``name`` under ``base``, rejecting path traversal / absolute paths.

    A hostile repo listing could name a file ``../../etc/cron`` or ``/etc/...``;
    we refuse anything that escapes the temp dir rather than write outside it
    (absolute paths are rejected outright, not silently relocated).
    """
    cleaned = name.replace("\\", "/")
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise RepoError(f"unsafe path in repo listing (absolute path): {name!r}")
    base_real = os.path.realpath(base)
    candidate = os.path.realpath(os.path.join(base_real, cleaned))
    if candidate != base_real and not candidate.startswith(base_real + os.sep):
        raise RepoError(f"unsafe path in repo listing (escapes target dir): {name!r}")
    return candidate


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def _resolve_url(repo: str, revision: str, path: str) -> str:
    return RESOLVE_URL.format(
        repo=urllib.parse.quote(repo),
        revision=urllib.parse.quote(revision),
        path=urllib.parse.quote(path, safe="/"),
    )


# --- orchestration ---------------------------------------------------------

def scan_repo(
    repo: str,
    *,
    revision: str = "main",
    token: str | None = None,
    max_download_mb: int = 64,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    range_scan_enabled: bool = True,
    progress: bool = False,
    scan_one,
) -> tuple[list[ScanResult], RepoSummary]:
    """List → filter → download → verify → audit one HF repo.

    ``scan_one(path) -> ScanResult`` is the injected per-file scanner (the CLI
    passes its ``_scan_file``), which keeps this module free of any import of
    the audit registry and of ``cli``. Returns (results, summary).

    Over-cap GGUF/safetensors files get a **range-lite** second chance
    (mission 13): head+tail windows are fetched via HTTP Range and
    assembled into a declared-size proxy that goes through the same
    audits — partial inspection instead of a blind-spot skip, with the
    limits reported (REPO-005 INFO, ``range_scan`` identity meta,
    ``files_range_proxied`` counter). Pass ``range_scan_enabled=False``
    for the old skip-everything behavior.
    """
    files = fetch_listing(repo, revision, token)
    summary = RepoSummary(repo=repo, revision=revision)
    summary.files_total = len(files)
    summary.bytes_total = sum(f.size for f in files if f.size)

    max_bytes = max_download_mb * 1024 * 1024 if max_download_mb else 0
    selected, skipped = select_files(files, include, exclude, max_bytes)

    results: list[ScanResult] = []
    tmp = tempfile.mkdtemp(prefix="weighthound-repo-")
    try:
        # Skipped files: one INFO finding each, so the report shows exactly what
        # was NOT inspected. INFO never affects the exit code. Over-cap
        # GGUF/safetensors files get a range-lite second chance first (mission
        # 13): head+tail windows instead of a blind-spot skip.
        for f, reason in skipped:
            if (range_scan_enabled and f.size and "cap" in reason
                    and range_scan.range_applicable(f.path)):
                if _try_range_proxy(f, repo, revision, token, tmp,
                                    scan_one, summary, results):
                    continue
            r = ScanResult(path=f.path)
            detail = f"{f.size} B" if f.size is not None else "size unknown"
            if "cap" in reason:
                detail += "; rerun with a larger --max-download-mb to inspect it"
                if not range_scan.range_applicable(f.path):
                    detail += (" — range inspection does not apply to this format "
                               "(full-file audit required)")
            r.findings.append(
                Finding(
                    check_id="REPO-004",
                    severity=Severity.INFO,
                    title=f"not downloaded — {reason}",
                    detail=detail,
                    file=f.path,
                    evidence={"declared_size": f.size, "declared_sha256": f.sha256},
                )
            )
            results.append(r)
            summary.files_skipped += 1
        for f in selected:
            try:
                dest = _safe_dest(tmp, f.path)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                _http_download(_resolve_url(repo, revision, f.path), dest, token)
            except RepoError as exc:
                # download failure OR a hostile/traversal filename — report and
                # keep going; one bad file must not abort the whole repo scan.
                r = ScanResult(path=f.path)
                r.findings.append(
                    Finding(
                        check_id="REPO-003",
                        severity=Severity.MEDIUM,
                        title="could not download file",
                        detail=str(exc),
                        file=f.path,
                    )
                )
                results.append(r)
                summary.errors.append(f"{f.path}: {exc}")
                continue
            summary.files_downloaded += 1

            # Content audit via the injected scanner (identity: format + size;
            # hashing is skipped here because we hash below for verification).
            r = scan_one(dest)
            r.path = f.path  # report the repo-relative path, not the temp path
            if r.identity is not None:
                r.identity["path"] = f.path

            # Integrity: size, then SHA-256 against the declared LFS hash.
            actual_size = os.path.getsize(dest)
            if f.size is not None and actual_size != f.size:
                r.findings.append(
                    Finding(
                        check_id="REPO-002",
                        severity=Severity.HIGH,
                        title="size mismatch vs Hugging Face metadata",
                        detail=f"declared {f.size} B, downloaded {actual_size} B",
                        file=f.path,
                        evidence={"declared": f.size, "actual": actual_size},
                    )
                )
            if f.sha256:
                actual = _sha256_file(dest)
                if r.identity is not None:
                    r.identity["sha256"] = actual  # authoritative, from the bytes
                if actual != f.sha256:
                    r.findings.append(
                        Finding(
                            check_id="REPO-001",
                            severity=Severity.CRITICAL,
                            title="SHA-256 MISMATCH vs declared LFS hash — possible tampering",
                            detail=(
                                f"Hugging Face declares sha256:{f.sha256[:16]}… but the "
                                f"downloaded file hashes to sha256:{actual[:16]}…. The file "
                                "you are about to trust is NOT the file the repo publishes."
                            ),
                            file=f.path,
                            evidence={"declared": f.sha256, "actual": actual},
                        )
                    )
                else:
                    summary.files_verified += 1
            else:
                summary.files_unverifiable += 1  # non-LFS file: nothing to verify against
            results.append(r)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return results, summary


def _try_range_proxy(
    f: RepoFile,
    repo: str,
    revision: str,
    token: str | None,
    tmp: str,
    scan_one,
    summary: RepoSummary,
    results: list,
) -> bool:
    """Range-lite (mission 13): head+tail windows → declared-size proxy → audit.

    Returns True when the file was proxied and scanned (the caller ``continue``s);
    False when a window could not be fetched (the caller falls back to the plain
    skip). Never raises: a range failure degrades to a skip, it does not abort
    the repo scan — one bad file must not kill the run (same discipline as the
    download path).
    """
    try:
        url = _resolve_url(repo, revision, f.path)
        size = f.size or 0
        head = range_scan.fetch_window(
            url, 0, min(range_scan.HEAD_WINDOW, size) - 1, token)
        if head is None:
            return False
        tail = b""
        ranged = True
        if size > len(head):
            tail = range_scan.fetch_window(
                url, max(0, size - range_scan.TAIL_WINDOW), size - 1, token)
            if tail is None:
                tail = b""       # server ignored Range: head-only proxy
                ranged = False
        dest = _safe_dest(tmp, f.path)  # same traversal protection as downloads
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        # sparse on-disk proxy: the zero-filled middle is a file hole —
        # ~8 MiB of real bytes for a file of any declared size (mission 13)
        range_scan.write_proxy(dest, size, head, tail)
    except (RepoError, OSError):
        return False

    try:
        r = scan_one(dest)
    except Exception as exc:  # injected scanner misbehaving: record, don't abort
        r = ScanResult(path=f.path)
        r.error = f"scan failed: {exc.__class__.__name__}: {exc}"
    r.path = f.path
    meta = {
        "declared_size": size,
        "head_bytes": len(head),
        "tail_bytes": len(tail),
        "server_supported_range": ranged,
        "lfs_verified": False,  # partial bytes can never verify an LFS hash
    }
    if r.identity is not None:
        r.identity["path"] = f.path
        r.identity["range_scan"] = meta
    detail = (
        f"fetched head {len(head)} B + tail {len(tail)} B of the declared "
        f"{size} B via HTTP Range and audited the reconstruction; the middle "
        "was not fetched (it sits inside declared tensor spans). LFS sha256 "
        "cannot be verified from partial bytes — this file was NOT "
        "hash-verified."
    )
    if not ranged:
        detail += (" The server did not honour Range requests: the tail window "
                   "is unavailable, so only header structures were inspected.")
    r.findings.append(
        Finding(
            check_id="REPO-005",
            severity=Severity.INFO,
            title="range-proxied inspection — partial bytes, hash NOT verifiable",
            detail=detail,
            file=f.path,
            evidence=meta,
        )
    )
    results.append(r)
    summary.files_range_proxied += 1
    return True