"""Range-lite inspection of over-cap files (mission 13).

A Hugging Face repo can hold a 40 GB safetensors file. Under the default
size cap, ``scan-repo`` skips it entirely — a blind spot. Range-lite
instead fetches only the *security-relevant* parts of the file via HTTP
Range requests and assembles a **declared-size proxy**:

    [head window: first 4 MiB — magic + header structures]
    [middle:      zeros        — inside declared tensor spans anyway]
    [tail window: last 4 MiB   — where carving leftovers live]

The proxy is written to the temp dir under the repo-relative name and
fed to the SAME audit pipeline as a full download — no audit is
duplicated, no detection logic is new. The audits only ever read the
head (formats, metadata, declared tensor offsets) and the leftovers
(tail gaps); the zero-filled middle sits inside declared tensor spans,
which no check inspects byte-by-byte.

Scope (deliberate, documented):

- GGUF and safetensors ONLY. Both have small self-describing headers
  and explicit tensor layouts, and their audits tolerate the proxy.
- Pickle/PyTorch are EXCLUDED: stream formats carry payloads anywhere
  in the byte sequence; head/tail windows are semantically unsound for
  them (a truncated pickle is just broken, and RCE opcodes hide in the
  stream, not the margins). They keep the plain skip behavior.
- ONNX/HDF5 are EXCLUDED for now: their audits parse whole structures
  (a top-level protobuf / the object-header graph); a partial file
  cannot be parsed faithfully. Documented as a fast-follow candidate.

Honest limits (reported, never hidden):

- LFS sha256 CANNOT be verified from partial bytes. Proxied files are
  counted separately (``files_range_proxied``), annotated with an INFO
  finding (REPO-005), and their identity carries a ``range_scan`` meta
  block. No hash is ever claimed for them.
- If the server ignores Range (answers 200 to a range request), the
  tail is unreachable without downloading the whole file: the proxy
  becomes head-only (middle+tail zeros) and the meta records
  ``server_supported_range: false``. Header checks still run; tail
  carving does not — and the report says so.
- A structure that extends past the head window (rare: enormous KV maps
  or header JSON) will fail to parse on the proxy. The audit reports
  what it sees; the ``range_scan`` meta on the file entry tells the
  reviewer the data was partial.
"""

from __future__ import annotations

import urllib.error
import urllib.request

HEAD_WINDOW = 4 << 20   # 4 MiB head: magic + header + tensor infos
TAIL_WINDOW = 4 << 20   # 4 MiB tail: post-last-tensor region (carving)

#: extensions whose audits are sound on a head+tail proxy (see module doc)
RANGE_EXTS = {".gguf", ".safetensors"}


def range_applicable(path: str) -> bool:
    """True when a head+tail proxy is a sound input for this file's audit."""
    import os
    return os.path.splitext(path)[1].lower() in RANGE_EXTS


def build_proxy(file_size: int, head: bytes, tail: bytes) -> bytes:
    """Declared-size proxy: head at offset 0, tail at the end, zeros between.

    Both windows are real server bytes; overlapping windows (file smaller
    than head+tail) are handled by write order — the same file content is
    written twice, so either order is correct. Result is exactly
    ``file_size`` bytes. In-memory reference implementation (tests); the
    production path writes the same layout to disk sparsely — see
    :func:`write_proxy`.
    """
    if file_size <= 0:
        return b""
    proxy = bytearray(file_size)
    h = head[:file_size]
    proxy[0:len(h)] = h
    offset = max(0, file_size - len(tail))
    t = tail[:file_size - offset]
    proxy[offset:offset + len(t)] = t
    return bytes(proxy)


def write_proxy(dest: str, file_size: int, head: bytes, tail: bytes) -> None:
    """Write the proxy layout to ``dest`` SPARSELY — same layout as
    :func:`build_proxy`, but the zero-filled middle is a file hole: it
    reads as zeros, costs no disk, and allocates no RAM.

    This is what keeps range-lite honest about its own cost: a 40 GB
    declared file downloads ~8 MiB and materializes ~8 MiB on disk, while
    the audits — which never read declared tensor data — see a
    structurally whole file of the declared size.
    """
    if file_size <= 0:
        open(dest, "wb").close()
        return
    h = head[:file_size]
    with open(dest, "wb") as fh:
        fh.write(h)
        if tail:
            offset = max(0, file_size - len(tail))
            t = tail[:file_size - offset]
            fh.seek(offset)
            fh.write(t)
        fh.truncate(file_size)  # exact declared size; trims an overlong head


def fetch_window(
    url: str,
    start: int,
    end: int,
    token: str | None = None,
    timeout: int = 60,
    _open=None,
) -> bytes | None:
    """Fetch bytes [start, end] (INCLUSIVE) via an HTTP Range request.

    Returns the bytes read (possibly short at EOF) or None when the window
    could not be fetched. A 200 answer to a range request means the server
    ignored Range: acceptable for the head window (start == 0 — the body
    begins where we want), fatal for the tail (start > 0 — reaching it
    would require downloading the whole file, defeating the purpose).
    """
    if _open is None:
        _open = urllib.request.urlopen
    headers = {"User-Agent": "weighthound (static model auditor)",
               "Range": f"bytes={start}-{end}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with _open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            if status == 200 and start > 0:
                return None  # server ignored Range; tail unreachable
            return resp.read(end - start + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, OSError):
        return None