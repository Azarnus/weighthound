"""Format identification: magic bytes, container peeking, size, SHA-256.

Read-only by construction: we open files, read bytes, and close them.
We never hand file contents to a deserializer.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import zipfile
from dataclasses import dataclass, field
from typing import Any

HASH_AUTO_LIMIT = 64 * 1024 * 1024  # auto-hash files smaller than 64 MiB
_SAFETENSORS_MAX_HEADER = 64 * 1024 * 1024
_SPLIT_RE = re.compile(r"-(\d{5})-of-(\d{5})\.gguf$")

MODEL_EXTENSIONS = {
    ".gguf", ".safetensors", ".bin", ".pt", ".pth", ".ckpt",
    ".pkl", ".h5", ".hdf5", ".onnx",
    # MLX (Apple Silicon) weight containers: identified, not deeply audited
    # yet (zip has no audit module — see README "What it checks"). Visible
    # in directory scans rather than silently skipped; explicit paths always
    # were.
    ".npz", ".npy",
}


@dataclass
class Identity:
    path: str
    size_bytes: int
    fmt: str | None  # gguf | pytorch-zip | pickle | safetensors | hdf5 | onnx | zip | npy | python | template | None
    detail: str = ""
    sha256: str | None = None
    split: dict[str, int] | None = None  # {"index": 1, "total": 33} for split GGUF shards
    magic: str = ""  # hex of first 8 bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "format": self.fmt,
            "detail": self.detail,
            "sha256": self.sha256,
            "split": self.split,
            "magic_hex": self.magic,
        }


def human_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n} B"


def _read_head(path: str, n: int = 16) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(n)


def _peek_safetensors(path: str, head: bytes) -> tuple[bool, str]:
    """safetensors = u64-le header length, then a JSON object. Read-only peek."""
    if len(head) < 8:
        return False, ""
    (hlen,) = struct.unpack("<Q", head[:8])
    if hlen == 0 or hlen > _SAFETENSORS_MAX_HEADER:
        return False, ""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            fh.seek(8)
            hdr = fh.read(hlen)
        if len(hdr) < hlen:
            return False, ""
        obj = json.loads(hdr.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return False, ""
    if not isinstance(obj, dict):
        return False, ""
    ntensors = sum(1 for k in obj if k != "__metadata__")
    return True, f"{ntensors} tensors, header {hlen} B"


def _peek_zip(path: str) -> tuple[bool, str, bool]:
    """(readable, detail, has_pickle_entries) — central directory only.

    The flag is structural, never a substring test on ``detail``: the string
    "no pickle" *contains* "pickle", and defect D1 (2026-12-28) was exactly
    that — every readable zip got labelled ``pytorch-zip``.
    """
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except Exception:
        # Bounty B3 (2026-12-28): hostile zips fail to parse in many ways —
        # BadZipFile, OSError, NotImplementedError (Python's zipfile refuses
        # unknown extract versions). Any failure here means "not readable as
        # a zip"; one corrupt file must never abort the whole scan.
        return False, "", False
    pkl = [n for n in names if n.endswith(".pkl")]
    if pkl:
        return True, f"zip with pickle entries: {', '.join(pkl[:3])} ({len(names)} entries)", True
    return True, f"zip archive ({len(names)} entries, no pickle)", False


def detect_format(path: str) -> tuple[str | None, str]:
    """Return (format, detail) from magic bytes + cheap structural peeks."""
    head = _read_head(path, 16)
    if len(head) < 4:
        return None, "file too small"

    if head[:4] == b"GGUF":
        (version,) = struct.unpack("<I", head[4:8]) if len(head) >= 8 else (0,)
        detail = f"GGUF v{version}"
        m = _SPLIT_RE.search(os.path.basename(path))
        split = {"index": int(m.group(1)), "total": int(m.group(2))} if m else None
        if split:
            detail += f", split shard {split['index']}/{split['total']}"
        return "gguf", detail

    if head[:4] == b"PK\x03\x04":
        ok, detail, has_pickle = _peek_zip(path)
        if not ok:
            return None, "PK magic but unreadable zip"
        return ("pytorch-zip" if has_pickle else "zip"), detail

    ok, detail = _peek_safetensors(path, head)
    if ok:
        return "safetensors", detail

    if head[:8] == b"\x89HDF\r\n\x1a\n":
        return "hdf5", "HDF5 signature (Keras .h5 family)"

    if head[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"):
        return "pickle", f"raw pickle stream, protocol {head[1]}"

    if head[:6] == b"\x93NUMPY":
        # pinned to the NumPy array format spec (magic \x93NUMPY + version);
        # MLX ships single-array weights as bare .npy files
        return "npy", "NumPy .npy array (MLX single-file weights)"

    if path.lower().endswith(".onnx"):
        return "onnx", "protobuf container by extension (heuristic; no magic)"

    # text-based model-repo surfaces (mission 14): Python is the
    # trust_remote_code execution surface; Modelfile/.template/.system
    # carry TEMPLATE/SYSTEM instructions to the model. Checked AFTER all
    # magic checks — a binary wearing a .py name stays whatever it is.
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    if ext == ".py":
        return "python", "Python source (trust_remote_code execution surface)"
    if name.startswith("modelfile"):
        return "template", "Ollama Modelfile (TEMPLATE/SYSTEM instructions)"
    if ext in (".template", ".system"):
        return "template", f"Ollama prompt file ({ext[1:]} instructions)"

    return None, "unrecognized"


def sha256_file(path: str, chunk: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def build_identity(path: str, hash_mode: str = "auto") -> Identity:
    """hash_mode: 'auto' (small files only), 'force', 'off'."""
    st = os.stat(path)
    fmt, detail = detect_format(path)
    split = None
    m = _SPLIT_RE.search(os.path.basename(path))
    if m:
        split = {"index": int(m.group(1)), "total": int(m.group(2))}

    do_hash = hash_mode == "force" or (hash_mode == "auto" and st.st_size <= HASH_AUTO_LIMIT)
    digest = sha256_file(path) if do_hash else None

    with open(path, "rb") as fh:
        magic = fh.read(8).hex()

    return Identity(
        path=path,
        size_bytes=st.st_size,
        fmt=fmt,
        detail=detail,
        sha256=digest,
        split=split,
        magic=magic,
    )


def collect_targets(paths: list[str]) -> list[str]:
    """Expand files/directories into a sorted list of auditable files.

    Model containers (MODEL_EXTENSIONS) plus the text-based model-repo
    surfaces audited since mission 14: ``.py`` (trust_remote_code),
    ``Modelfile*`` / ``*.template`` / ``*.system`` (prompt instructions).
    """
    out: list[str] = []
    skip_dirs = {".git", ".venv", "venv", "__pycache__", "reports", "node_modules"}

    def auditable(name: str) -> bool:
        ext = os.path.splitext(name)[1].lower()
        return (ext in MODEL_EXTENSIONS or ext == ".py"
                or ext in (".template", ".system")
                or name.lower().startswith("modelfile"))

    for p in paths:
        if os.path.isfile(p):
            out.append(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
                for name in sorted(files):
                    if auditable(name):
                        full = os.path.join(root, name)
                        # Bounty B1 (2026-12-28): a planted FIFO / device file
                        # named like a model would block open() forever. Only
                        # regular files (incl. symlinks to them) are targets.
                        if os.path.isfile(full):
                            out.append(full)
        else:
            raise FileNotFoundError(p)
    # dedupe, keep order stable
    seen = set()
    unique = []
    for p in out:
        rp = os.path.realpath(p)
        if rp not in seen:
            seen.add(rp)
            unique.append(p)
    return unique