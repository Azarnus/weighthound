"""Range-lite inspection (mission 13) — fully offline.

Two layers:

1. Unit: ``build_proxy`` layout arithmetic (head at 0, tail at the end,
   zeros between, declared-size exact, overlap-safe) and ``fetch_window``
   transport semantics (206 honoured, 200-on-tail refused, errors → None).
2. End-to-end: ``hf_repo.scan_repo`` with a fake listing and a fake range
   transport serving slices of a synthetic "large" GGUF — the REAL audit
   pipeline (``cli._scan_file``) runs on the reconstructed proxy, so a
   smuggled tail payload is detected through the range path, a benign
   large file stays clean, and pickle/ONNX-class formats keep the plain
   skip. Nothing touches the network; fixtures are created, never executed.
"""

from __future__ import annotations

import os
import struct
import urllib.error

import pytest

from weighthound import cli, hf_repo, range_scan
from weighthound.demo import build_gguf
from weighthound.findings import Severity, exit_code_for
from weighthound.gguf_audit import audit_gguf


def _scan(path):
    """The same per-file scanner the CLI injects (identity + audits, no hash)."""
    return cli._scan_file(path, "off")


def _fake_pe(size: int = 512) -> bytes:
    """Minimal PE skeleton: MZ + e_lfanew=0x80 → 'PE\\0\\0' + filler (inert)."""
    out = bytearray(b"\x00" * size)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out[0x80:0x84] = b"PE\x00\x00"
    return bytes(out)


# --- build_proxy ------------------------------------------------------------

def test_build_proxy_layout():
    head = b"H" * 16
    tail = b"T" * 16
    proxy = range_scan.build_proxy(100, head, tail)
    assert len(proxy) == 100               # declared size, exactly
    assert proxy[:16] == head              # head at offset 0
    assert proxy[84:] == tail              # tail at the end
    assert proxy[16:84] == b"\x00" * 68    # zeros in between


def test_build_proxy_overlap_and_degenerate():
    # windows overlapping (file smaller than head+tail): same real bytes
    # written twice — order-independent, length still exact
    data = b"X" * 30
    proxy = range_scan.build_proxy(30, data, data[15:])
    assert proxy == data
    # degenerate sizes
    assert range_scan.build_proxy(0, b"abc", b"") == b""
    assert range_scan.build_proxy(4, b"abcdefgh", b"") == b"abcd"  # head clipped


def test_write_proxy_matches_build_proxy(tmp_path):
    """The sparse on-disk writer produces exactly the in-memory layout."""
    head = b"H" * 64
    tail = b"T" * 32
    size = 200
    dest = str(tmp_path / "proxy.bin")
    range_scan.write_proxy(dest, size, head, tail)
    with open(dest, "rb") as fh:
        on_disk = fh.read()
    assert on_disk == range_scan.build_proxy(size, head, tail)
    assert len(on_disk) == size
    # degenerate: empty file, overlong head clipped by truncate
    range_scan.write_proxy(str(tmp_path / "empty.bin"), 0, b"x", b"")
    assert os.path.getsize(str(tmp_path / "empty.bin")) == 0
    range_scan.write_proxy(str(tmp_path / "clip.bin"), 4, b"abcdefgh", b"")
    with open(str(tmp_path / "clip.bin"), "rb") as fh:
        assert fh.read() == b"abcd"


# --- fetch_window (fake opener) ---------------------------------------------

class _FakeResp:
    def __init__(self, data: bytes, status: int = 206):
        self._data = data
        self.status = status

    def read(self, n=-1):
        if n is None or n < 0:
            out, self._data = self._data, b""
        else:
            out, self._data = self._data[:n], self._data[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_fetch_window_sends_range_header_and_reads_window():
    seen = {}

    def opener(req, timeout=None):
        seen["range"] = req.get_header("Range")
        seen["url"] = req.full_url
        return _FakeResp(b"0123456789", status=206)

    data = range_scan.fetch_window("https://x/y", 10, 19, _open=opener)
    assert data == b"0123456789"          # end inclusive → 10 bytes
    assert seen["range"] == "bytes=10-19"


def test_fetch_window_200_on_head_is_accepted():
    # server ignores Range but serves the body from the start: the head
    # window is still the real beginning of the file
    data = range_scan.fetch_window("https://x/y", 0, 99,
                                   _open=lambda req, timeout=None: _FakeResp(b"abc", status=200))
    assert data == b"abc"


def test_fetch_window_200_on_tail_is_refused():
    # a 200 for start>0 would require downloading the whole file to reach
    # the tail — refuse, the caller degrades to head-only
    data = range_scan.fetch_window("https://x/y", 500, 599,
                                   _open=lambda req, timeout=None: _FakeResp(b"x" * 1000, status=200))
    assert data is None


def test_fetch_window_errors_return_none():
    def boom_http(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "forbidden", {}, None)

    def boom_url(req, timeout=None):
        raise urllib.error.URLError("network down")

    assert range_scan.fetch_window("https://x/y", 0, 9, _open=boom_http) is None
    assert range_scan.fetch_window("https://x/y", 0, 9, _open=boom_url) is None


# --- range_applicable ---------------------------------------------------------

def test_range_applicable_formats():
    assert range_scan.range_applicable("model.gguf")
    assert range_scan.range_applicable("MODEL.GGUF")          # case-insensitive
    assert range_scan.range_applicable("sub/model.safetensors")
    assert not range_scan.range_applicable("rce.pkl")          # stream format
    for bad in ["model.bin", "model.onnx", "model.h5", "readme.md", "model"]:
        assert not range_scan.range_applicable(bad), bad


# --- end-to-end: scan_repo with a fake range transport ------------------------

def _install_fake_range(monkeypatch, listing, content: bytes, tail_ok=True):
    """Fake listing + fake range transport serving slices of `content`."""
    monkeypatch.setattr(hf_repo, "_http_get_json", lambda url, token=None: listing)

    calls = []

    def fake_window(url, start, end, token=None, **kw):
        calls.append((start, end))
        if start > 0 and not tail_ok:
            return None                       # server ignores Range
        return content[start:end + 1]

    monkeypatch.setattr(range_scan, "fetch_window", fake_window)
    return calls


def test_range_proxied_tail_payload_detected(monkeypatch):
    """A smuggled PE in the tail is found THROUGH the range path (GGUF-010)."""
    big = build_gguf() + b"\x00" * (10 << 20) + _fake_pe()   # ~10 MiB "large" file
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(big),
         "lfs": {"sha256": "f" * 64, "size": len(big)}},
    ]}
    _install_fake_range(monkeypatch, listing, big)

    results, summary = hf_repo.scan_repo("owner/repo", max_download_mb=1, scan_one=_scan)
    assert summary.files_range_proxied == 1
    assert summary.files_downloaded == 0 and summary.files_skipped == 0

    r = results[0]
    assert r.path == "model.gguf"
    gguf010 = [f for f in r.findings if f.check_id == "GGUF-010"]
    assert len(gguf010) == 1 and gguf010[0].severity == Severity.HIGH
    assert gguf010[0].evidence["format"] == "PE executable"
    # honest coverage note + meta
    repo005 = [f for f in r.findings if f.check_id == "REPO-005"]
    assert len(repo005) == 1 and repo005[0].severity == Severity.INFO
    meta = r.identity["range_scan"]
    assert meta["server_supported_range"] is True
    assert meta["head_bytes"] == range_scan.HEAD_WINDOW
    assert meta["tail_bytes"] == range_scan.TAIL_WINDOW
    assert meta["lfs_verified"] is False
    assert meta["declared_size"] == len(big)
    # the declared LFS hash was NEVER verified from partial bytes
    assert summary.files_verified == 0
    assert exit_code_for(results) == 1


def test_range_proxy_is_faithful_to_the_whole_file(tmp_path):
    """Fidelity: with a zero-filled middle, the head+tail reconstruction is
    byte-identical to the original, so the audit verdicts must match exactly."""
    big = build_gguf() + b"\x00" * (10 << 20) + _fake_pe()
    head = big[:range_scan.HEAD_WINDOW]
    tail = big[-range_scan.TAIL_WINDOW:]
    proxy = range_scan.build_proxy(len(big), head, tail)
    assert proxy == big                      # middle was zeros → exact rebuild

    pp = str(tmp_path / "model.gguf")
    with open(pp, "wb") as fh:
        fh.write(proxy)
    fp = str(tmp_path / "full.gguf")
    with open(fp, "wb") as fh:
        fh.write(big)
    key = lambda fs: [(f.check_id, f.severity.name, f.title) for f in fs]
    assert key(audit_gguf(pp)) == key(audit_gguf(fp))


def test_range_proxied_benign_stays_clean(monkeypatch):
    """FP discipline: a large benign GGUF proxies to CLEAN (exit 0)."""
    big = build_gguf() + b"\x00" * (10 << 20)
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(big),
         "lfs": {"sha256": "f" * 64, "size": len(big)}},
    ]}
    _install_fake_range(monkeypatch, listing, big)

    results, summary = hf_repo.scan_repo("owner/repo", max_download_mb=1, scan_one=_scan)
    assert summary.files_range_proxied == 1
    r = results[0]
    assert not any(f.severity >= Severity.MEDIUM for f in r.findings)
    assert any(f.check_id == "REPO-005" for f in r.findings)
    assert exit_code_for(results) == 0


def test_pickle_over_cap_is_not_proxied(monkeypatch):
    """Stream formats keep the plain skip — and say why."""
    listing = {"siblings": [
        {"rfilename": "rce.pkl", "size": 900 << 20},
    ]}
    monkeypatch.setattr(hf_repo, "_http_get_json", lambda url, token=None: listing)

    def forbidden(url, start, end, token=None, **kw):
        raise AssertionError("fetch_window must not run for pickle")

    monkeypatch.setattr(range_scan, "fetch_window", forbidden)

    results, summary = hf_repo.scan_repo("owner/repo", max_download_mb=1, scan_one=_scan)
    assert summary.files_range_proxied == 0 and summary.files_skipped == 1
    detail = results[0].findings[0].detail
    assert "range inspection does not apply" in detail


def test_range_scan_disabled_falls_back_to_skip(monkeypatch):
    big = build_gguf() + b"\x00" * (10 << 20)
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(big),
         "lfs": {"sha256": "f" * 64, "size": len(big)}},
    ]}
    _install_fake_range(monkeypatch, listing, big)

    results, summary = hf_repo.scan_repo(
        "owner/repo", max_download_mb=1, range_scan_enabled=False, scan_one=_scan)
    assert summary.files_range_proxied == 0 and summary.files_skipped == 1
    assert any(f.check_id == "REPO-004" for f in results[0].findings)


def test_head_only_when_server_ignores_range(monkeypatch):
    """Range refused for the tail → head-only proxy, still scanned, meta honest."""
    big = build_gguf() + b"\x00" * (10 << 20)
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": len(big),
         "lfs": {"sha256": "f" * 64, "size": len(big)}},
    ]}
    _install_fake_range(monkeypatch, listing, big, tail_ok=False)

    results, summary = hf_repo.scan_repo("owner/repo", max_download_mb=1, scan_one=_scan)
    assert summary.files_range_proxied == 1
    r = results[0]
    meta = r.identity["range_scan"]
    assert meta["server_supported_range"] is False
    assert meta["tail_bytes"] == 0
    repo005 = [f for f in r.findings if f.check_id == "REPO-005"][0]
    assert "did not honour Range" in repo005.detail
    assert not any(f.severity >= Severity.MEDIUM for f in r.findings)


def test_window_fetch_failure_falls_back_to_skip(monkeypatch):
    """Both windows unreachable → plain skip, no crash, no proxy count."""
    listing = {"siblings": [
        {"rfilename": "model.gguf", "size": 900 << 20,
         "lfs": {"sha256": "f" * 64, "size": 900 << 20}},
    ]}
    monkeypatch.setattr(hf_repo, "_http_get_json", lambda url, token=None: listing)
    monkeypatch.setattr(range_scan, "fetch_window",
                        lambda url, start, end, token=None, **kw: None)

    results, summary = hf_repo.scan_repo("owner/repo", max_download_mb=1, scan_one=_scan)
    assert summary.files_range_proxied == 0 and summary.files_skipped == 1
    assert any(f.check_id == "REPO-004" for f in results[0].findings)


# --- CLI flag ------------------------------------------------------------------

def test_cli_no_range_scan_flag_is_wired(monkeypatch):
    captured = {}

    def fake_scan_repo(repo, **kw):
        captured.update(kw)
        return [], hf_repo.RepoSummary(repo=repo, revision=kw.get("revision", "main"))

    monkeypatch.setattr(hf_repo, "scan_repo", fake_scan_repo)
    cli.main(["scan-repo", "owner/repo", "--no-range-scan", "-q"])
    assert captured.get("range_scan_enabled") is False

    captured.clear()
    cli.main(["scan-repo", "owner/repo", "-q"])
    assert captured.get("range_scan_enabled") is True