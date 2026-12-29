"""HF repo scanning tests — fully offline.

The HTTP layer (``_http_get_json`` / ``_http_download``) is monkeypatched, so
nothing here touches the network and the suite stays deterministic. The
end-to-end test drives the real audit pipeline (``cli._scan_file``) over a
real benign fixture that is "downloaded" by the fake transport.
"""

from __future__ import annotations

import hashlib
import os

import pytest

from weighthound import cli, hf_repo
from weighthound.findings import Severity, exit_code_for


def _scan(path):
    """The same per-file scanner the CLI injects (identity + audits, no hash)."""
    return cli._scan_file(path, "off")


# --- parse_listing ---------------------------------------------------------

def test_parse_listing_reads_lfs_and_sizes():
    payload = {
        "siblings": [
            {"rfilename": ".gitattributes", "blobId": "abc", "size": 345},
            {"rfilename": "model.gguf", "blobId": "def", "size": 1000,
             "lfs": {"sha256": "a" * 64, "size": 1000, "pointerSize": 131}},
            {"rfilename": "junk", "size": "not-an-int", "lfs": {"sha256": 123}},
        ]
    }
    files = hf_repo.parse_listing(payload)
    assert [f.path for f in files] == [".gitattributes", "model.gguf", "junk"]
    assert files[0].sha256 is None and files[0].size == 345
    assert files[1].sha256 == "a" * 64 and files[1].is_lfs
    # malformed values are tolerated (dropped), not crashes
    assert files[2].size is None and files[2].sha256 is None


def test_parse_listing_tolerates_missing_siblings():
    assert hf_repo.parse_listing({}) == []
    assert hf_repo.parse_listing({"siblings": None}) == []


# --- select_files ----------------------------------------------------------

def test_select_files_size_cap_and_filters():
    files = [
        hf_repo.RepoFile("small.gguf", size=10),
        hf_repo.RepoFile("big.gguf", size=500),
        hf_repo.RepoFile("readme.md", size=5),
        hf_repo.RepoFile("sub/other.bin", size=5),
    ]
    sel, skip = hf_repo.select_files(files, include=None, exclude=None, max_bytes=100)
    assert {f.path for f in sel} == {"small.gguf", "readme.md", "sub/other.bin"}
    assert [(f.path, r) for f, r in skip] == [("big.gguf", "over the 0 MB download cap")]

    sel, skip = hf_repo.select_files(files, include=["*.gguf"], exclude=None, max_bytes=0)
    assert {f.path for f in sel} == {"small.gguf", "big.gguf"}  # include wins, no cap

    sel, skip = hf_repo.select_files(files, include=None, exclude=["*.md"], max_bytes=0)
    assert "readme.md" not in {f.path for f in sel}


def test_select_files_max_bytes_zero_means_no_cap():
    files = [hf_repo.RepoFile("huge.bin", size=10**12)]
    sel, skip = hf_repo.select_files(files, None, None, max_bytes=0)
    assert len(sel) == 1 and not skip


# --- _safe_dest (path traversal) -------------------------------------------

def test_safe_dest_rejects_traversal_and_absolute(tmp_path):
    base = os.path.realpath(str(tmp_path))
    assert hf_repo._safe_dest(base, "model.gguf") == os.path.join(base, "model.gguf")
    # component-wise join: _safe_dest normalizes through realpath, so on
    # Windows the expectation must be built per-component too — joining the
    # "sub/dir/..." string verbatim would keep forward slashes there (C3)
    assert hf_repo._safe_dest(base, "sub/dir/model.gguf") == os.path.join(base, "sub", "dir", "model.gguf")
    for hostile in ["../escape.gguf", "sub/../../escape", "/etc/passwd", "..\\win.gguf", "C:\\evil.gguf"]:
        with pytest.raises(hf_repo.RepoError):
            hf_repo._safe_dest(base, hostile)


# --- scan_repo end-to-end (fake transport, real audits) ---------------------

@pytest.fixture
def benign_bytes(fx):
    with open(fx("benign.gguf"), "rb") as fh:
        return fh.read()


def _install_fake_http(monkeypatch, listing, content_map):
    monkeypatch.setattr(hf_repo, "_http_get_json", lambda url, token=None: listing)

    def fake_download(url, dest, token=None):
        name = url.rstrip("/").split("/")[-1]
        data = content_map[name]
        with open(dest, "wb") as fh:
            fh.write(data)
        return len(data)

    monkeypatch.setattr(hf_repo, "_http_download", fake_download)


def test_scan_repo_clean_verified_and_skipped(monkeypatch, fx, benign_bytes):
    good = hashlib.sha256(benign_bytes).hexdigest()
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": good, "size": len(benign_bytes)}},
        {"rfilename": "huge.bin", "size": 900 * 1024 * 1024},  # over cap -> skipped
        {"rfilename": "note.txt", "size": 5},                   # non-LFS -> unverifiable
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes, "note.txt": b"hello"})

    results, summary = hf_repo.scan_repo("owner/repo", max_download_mb=64, scan_one=_scan)
    by_path = {r.path: r for r in results}

    # model.gguf + note.txt are both under the cap -> both downloaded;
    # only model.gguf declares a hash, so only it counts as "verified".
    assert summary.files_downloaded == 2 and summary.files_verified == 1
    assert by_path["model.gguf"].identity["sha256"] == good
    assert by_path["model.gguf"].identity["path"] == "model.gguf"  # temp path rewritten
    assert not any(f.severity >= Severity.MEDIUM for f in by_path["model.gguf"].findings)

    # huge.bin: skipped, INFO only, never downloaded
    assert summary.files_skipped == 1
    assert any(f.check_id == "REPO-004" and f.severity == Severity.INFO
               for f in by_path["huge.bin"].findings)

    # note.txt: downloaded but no declared hash -> unverifiable
    assert summary.files_unverifiable == 1
    assert exit_code_for(results) == 0  # INFO/HIGH-free: clean


def test_scan_repo_hash_mismatch_is_critical(monkeypatch, benign_bytes):
    """REPO-001 mutation check: a wrong declared hash must be CRITICAL + exit 1."""
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": "0" * 64, "size": len(benign_bytes)}},  # lies
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes})

    results, summary = hf_repo.scan_repo("owner/repo", scan_one=_scan)
    assert summary.files_verified == 0
    f001 = [f for r in results for f in r.findings if f.check_id == "REPO-001"]
    assert len(f001) == 1
    assert f001[0].severity == Severity.CRITICAL
    assert f001[0].evidence["actual"] == hashlib.sha256(benign_bytes).hexdigest()
    assert exit_code_for(results) == 1  # >= FAIL_AT (MEDIUM)


def test_scan_repo_size_mismatch_is_high(monkeypatch, benign_bytes):
    good = hashlib.sha256(benign_bytes).hexdigest()
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes) + 999,  # size lie
         "lfs": {"sha256": good, "size": len(benign_bytes) + 999}},
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes})

    results, _ = hf_repo.scan_repo("owner/repo", scan_one=_scan)
    f002 = [f for r in results for f in r.findings if f.check_id == "REPO-002"]
    assert len(f002) == 1 and f002[0].severity == Severity.HIGH


def test_scan_repo_download_failure_is_medium(monkeypatch, benign_bytes):
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": hashlib.sha256(benign_bytes).hexdigest()}},
    ]}
    monkeypatch.setattr(hf_repo, "_http_get_json", lambda url, token=None: listing)

    def boom(url, dest, token=None):
        raise hf_repo.RepoError("HTTP 500 from ...")

    monkeypatch.setattr(hf_repo, "_http_download", boom)
    results, summary = hf_repo.scan_repo("owner/repo", scan_one=_scan)
    assert summary.files_downloaded == 0 and summary.errors
    f003 = [f for r in results for f in r.findings if f.check_id == "REPO-003"]
    assert len(f003) == 1 and f003[0].severity == Severity.MEDIUM
    assert exit_code_for(results) == 1


def test_scan_repo_propagates_fatal_repo_error(monkeypatch):
    def forbidden(url, token=None):
        raise hf_repo.RepoError("access denied (403)")

    monkeypatch.setattr(hf_repo, "_http_get_json", forbidden)
    with pytest.raises(hf_repo.RepoError):
        hf_repo.scan_repo("gated/repo", scan_one=_scan)


def test_scan_repo_cleans_temp_dir(monkeypatch, benign_bytes, tmp_path):
    """No matter what, the temp download dir is removed (nothing left behind)."""
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": hashlib.sha256(benign_bytes).hexdigest()}},
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes})
    import tempfile

    before = set(os.listdir(tempfile.gettempdir()))
    hf_repo.scan_repo("owner/repo", scan_one=_scan)
    after = set(os.listdir(tempfile.gettempdir()))
    assert not any(d.startswith("weighthound-repo-") for d in (after - before))


def test_scan_repo_hostile_filename_is_finding_not_crash(monkeypatch, benign_bytes):
    """A path-traversal name in the listing must not abort the scan or escape temp."""
    good = hashlib.sha256(benign_bytes).hexdigest()
    listing = {"siblings": [
        {"rfilename": "../escape.gguf", "size": len(benign_bytes)},   # hostile
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": good, "size": len(benign_bytes)}},          # legit
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes})

    results, summary = hf_repo.scan_repo("owner/repo", scan_one=_scan)
    # hostile file -> REPO-003 finding; scan continued; legit file still verified
    assert any(f.check_id == "REPO-003" for r in results for f in r.findings)
    assert summary.files_verified == 1
    assert exit_code_for(results) == 1  # REPO-003 is MEDIUM


# --- CLI wiring -------------------------------------------------------------

def test_cli_scan_repo_list_mode(monkeypatch, capsys):
    listing = {"siblings": [
        {"rfilename": "config.json", "size": 467},
        {"rfilename": "model.gguf", "size": 1000, "lfs": {"sha256": "a" * 64}},
    ]}
    monkeypatch.setattr(hf_repo, "_http_get_json", lambda url, token=None: listing)
    rc = cli.main(["scan-repo", "owner/repo", "--list"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "config.json" in out and "model.gguf" in out
    assert "2 files" in out


def test_cli_scan_repo_end_to_end(monkeypatch, fx, capsys, benign_bytes):
    good = hashlib.sha256(benign_bytes).hexdigest()
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": good, "size": len(benign_bytes)}},
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes})
    rc = cli.main(["scan-repo", "owner/repo", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert '"repo_summary"' in out and '"files_verified": 1' in out


def test_cli_scan_repo_fatal_error_exit2(monkeypatch, capsys):
    def forbidden(url, token=None):
        raise hf_repo.RepoError("not found (404)")

    monkeypatch.setattr(hf_repo, "_http_get_json", forbidden)
    rc = cli.main(["scan-repo", "nope/missing"])
    assert rc == 2
    assert "weighthound error" in capsys.readouterr().err


def test_cli_scan_repo_html_flag(monkeypatch, fx, tmp_path, benign_bytes):
    good = hashlib.sha256(benign_bytes).hexdigest()
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(benign_bytes),
         "lfs": {"sha256": good, "size": len(benign_bytes)}},
    ]}
    _install_fake_http(monkeypatch, listing, {"model.gguf": benign_bytes})
    out = tmp_path / "repo.html"
    rc = cli.main(["scan-repo", "owner/repo", "--html", str(out)])
    assert rc == 0
    content = out.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")
    assert "owner/repo" in content        # repo context rendered
    assert "verdict-CLEAN" in content