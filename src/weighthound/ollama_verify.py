"""Ollama store integrity verification — manifest digests vs blob hashes.

Ollama's store is content-addressed: each manifest layer declares a
`sha256:<hex>` digest and a size, and blobs live at `blobs/sha256-<hex>`.
Re-hashing blobs and comparing against the manifests detects tampering or
corruption of *installed* models — the store-level integrity check a static
auditor can do without loading anything.

READ-ONLY by construction: blobs are opened for reading only, in chunks,
with progress. Nothing is ever written, moved, or deleted in the store.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass, field

from .findings import Finding, ScanResult, Severity

CHUNK = 4 * 1024 * 1024


@dataclass
class StoreSummary:
    store: str
    models_checked: int = 0
    layers_checked: int = 0
    blobs_orphaned: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "store": self.store,
            "models_checked": self.models_checked,
            "layers_checked": self.layers_checked,
            "blobs_orphaned": self.blobs_orphaned,
            "errors": self.errors,
        }


def _sha256_stream(path: str, progress: bool = False, label: str = "") -> str:
    h = hashlib.sha256()
    done = 0
    # Progress only on a TTY, throttled to whole GiB — redirected logs stay
    # clean (real-run lesson, 2026-12-26: \r spam in a log file is noise).
    show = progress and sys.stderr.isatty()
    last_gib = -1
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
            done += len(block)
            if show:
                gib = done // (1024**3)
                if gib != last_gib:
                    last_gib = gib
                    print(f"\r    hashing {label}: {gib} GiB", end="", file=sys.stderr, flush=True)
    if show:
        print(file=sys.stderr)
    return h.hexdigest()


def _manifest_text(store: str, rel: str) -> str:
    with open(os.path.join(store, "manifests", rel), "r", encoding="utf-8") as fh:
        return fh.read()


def verify_store(
    store: str,
    only: str | None = None,
    progress: bool = False,
) -> tuple[list[ScanResult], StoreSummary]:
    """Verify every manifest (or one NAME:TAG) in an Ollama store.

    Returns (scan_results, summary). Read-only.
    """
    if not os.path.isdir(store):
        raise FileNotFoundError(f"ollama store not found: {store}")

    results: list[ScanResult] = []
    summary = StoreSummary(store=store)

    # index manifests
    manifests: list[tuple[str, str, str, str]] = []  # (rel, model, tag, text)
    root = os.path.join(store, "manifests")
    for dirpath, _dirs, filenames in os.walk(root) if os.path.isdir(root) else []:
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            parts = rel.split(os.sep)
            if len(parts) < 3:
                continue
            model, tag = parts[-2], parts[-1]
            try:
                text = _manifest_text(store, rel)
            except (OSError, UnicodeDecodeError) as exc:
                text = ""
                results.append(
                    ScanResult(
                        path=f"{store}/manifests/{rel}",
                        error=f"unreadable manifest: {exc}",
                    )
                )
            manifests.append((rel, model, tag, text))

    referenced: set[str] = set()

    for rel, model, tag, text in manifests:
        ident = f"{model}:{tag}"
        if only and ident != only and model != only:
            continue
        r = ScanResult(path=f"{store}/manifests/{rel}", identity={"model": ident})
        if not text:
            r.findings.append(
                Finding(
                    check_id="OV-004",
                    severity=Severity.MEDIUM,
                    title="manifest unreadable or empty",
                    detail="cannot verify this model's layers",
                    file=r.path,
                )
            )
            results.append(r)
            continue
        try:
            manifest = json.loads(text)
        except ValueError as exc:
            r.findings.append(
                Finding(
                    check_id="OV-004",
                    severity=Severity.MEDIUM,
                    title="manifest is not valid JSON",
                    detail=str(exc),
                    file=r.path,
                )
            )
            results.append(r)
            continue

        layers = manifest.get("layers", [])
        if not isinstance(layers, list) or not layers:
            r.findings.append(
                Finding(
                    check_id="OV-004",
                    severity=Severity.MEDIUM,
                    title="manifest has no layers",
                    detail="nothing to verify — unusual manifest",
                    file=r.path,
                )
            )
            results.append(r)
            continue

        for layer in layers:
            if not isinstance(layer, dict):
                continue
            digest = layer.get("digest", "")
            want_size = layer.get("size")
            media = layer.get("mediaType", "?")
            if not digest.startswith("sha256:"):
                r.findings.append(
                    Finding(
                        check_id="OV-004",
                        severity=Severity.LOW,
                        title=f"layer uses non-sha256 digest: {digest[:20]}…",
                        detail=f"mediaType={media} — cannot verify",
                        file=r.path,
                    )
                )
                continue
            hexpart = digest.split(":", 1)[1]
            referenced.add(f"sha256-{hexpart}")
            blob = os.path.join(store, "blobs", f"sha256-{hexpart}")
            summary.layers_checked += 1

            if not os.path.isfile(blob):
                r.findings.append(
                    Finding(
                        check_id="OV-001",
                        severity=Severity.HIGH,
                        title=f"blob missing for {media} layer",
                        detail=f"manifest declares {digest} ({want_size} B) but "
                               f"blobs/sha256-{hexpart[:16]}… does not exist — "
                               "incomplete pull or removed file",
                        file=r.path,
                        evidence={"digest": digest, "blob": blob},
                    )
                )
                continue

            actual_size = os.path.getsize(blob)
            if isinstance(want_size, int) and actual_size != want_size:
                r.findings.append(
                    Finding(
                        check_id="OV-002",
                        severity=Severity.HIGH,
                        title="blob size mismatch vs manifest",
                        detail=f"manifest {want_size} B, on-disk {actual_size} B "
                               f"({media} layer)",
                        file=r.path,
                        evidence={"digest": digest, "want": want_size, "got": actual_size},
                    )
                )
                # keep going: hash anyway, mismatch may reveal the real state

            got = _sha256_stream(blob, progress=progress, label=f"{ident} {media}")
            if got != hexpart:
                r.findings.append(
                    Finding(
                        check_id="OV-003",
                        severity=Severity.CRITICAL,
                        title="BLOB HASH MISMATCH — possible tampering",
                        detail=f"manifest declares sha256:{hexpart[:16]}… but the blob "
                               f"hashes to sha256:{got[:16]}… ({media} layer, "
                               f"{actual_size} B). The installed file is NOT the file "
                               "the manifest was written for.",
                        file=r.path,
                        evidence={"declared": digest, "actual": f"sha256:{got}",
                                  "media": media, "size": actual_size},
                    )
                )

        summary.models_checked += 1
        results.append(r)

    # orphan blobs: present but referenced by no manifest (normal after
    # model removals pre-GC — informational only)
    blobs_dir = os.path.join(store, "blobs")
    orphans = 0
    if os.path.isdir(blobs_dir):
        for name in os.listdir(blobs_dir):
            if name.startswith("sha256-") and name not in referenced:
                orphans += 1
    summary.blobs_orphaned = orphans

    return results, summary