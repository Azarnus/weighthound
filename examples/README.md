# examples/ — physically generated reports

Every file in this directory was produced by running **weighthound
itself** — nothing is hand-written. Two sections:

## `benign/` — a real repository, clean verdict

`sshleifer/tiny-distilbert-base-cased-distilled-squad` — a real
Hugging Face model repo (7 files, 0.75 MiB: pytorch-zip, HDF5,
tokenizer files) scanned with `weighthound scan-repo` at the **pinned
commit `33a976c7ab7d…`**. Verdict: **CLEAN** (exit 0). Repos that are
not clean are never committed here — the generation script refuses.

[`MANIFEST.json`](MANIFEST.json) pins the provenance: repo id, full
commit sha, every file's size + declared LFS sha256, tool version,
generation date.

## `detections/` — one report per detection class

Each report pair (`.report.json` + `.report.md`) comes from a synthetic
fixture — inert bytes that are **created, never executed** (the core
law applies to examples too). What each demonstrates:

| report | demonstrates | checks fired |
|---|---|---|
| `rce` | pickle RCE payload (`__reduce__` → `os.system`) | PICKLE-001 |
| `nested_pickle` | pickle stream hidden inside a bytes operand | PICKLE-001, PICKLE-002 |
| `hostile_template` | Jinja2 SSTI gadget pipe in `chat_template` | GGUF-007 |
| `url_metadata` | download lure / URL in GGUF metadata (LOW) | GGUF-008 |
| `stego_bidi` | BiDi override hidden in the chat template | GGUF-009, TPL-001 |
| `stego_tags` | tag-character run spelling "exfil data" (decoded in evidence) | GGUF-009 |
| `tail_pe` | synthetic PE structure smuggled past the last tensor | GGUF-010 |
| `injection` | prompt-injection instruction in the chat template | TPL-001 |
| `py_dropper` | trust_remote_code dropper: fetch + decode + exec | PY-002, PY-003, PY-005 |
| `Modelfile_evil` | Modelfile: injection + `curl\|sh` + exfil URL | TPL-001, TPL-002, TPL-003 |
| `evil_meta` | URL lure in safetensors `__metadata__` (LOW) | ST-004 |
| `bad_offsets` | tensor offsets beyond end of file | ST-002 |
| `onnx_evil_meta` | download-and-execute in ONNX `doc_string` | ONNX-004 |
| `evil_url` | download-and-execute in HDF5 payload | HDF5-006 |

## Reproducibility — checked, not claimed

A test (`tests/test_examples.py`) regenerates the detection reports
from the current code + fixtures and diffs them **byte-for-byte**
(after normalizing timestamps and temp paths). If a check's wording,
severity, or a fixture's bytes change, the suite fails until the
examples are regenerated — weighthound's determinism guarantee is
enforced on every run.

Regenerate everything (benign needs network):

```sh
python scripts/make_examples.py            # maintainer action
python scripts/make_examples.py --skip-benign   # offline, detections only
```

The MANIFEST records which tool version produced each report; report
headers show the same version, so provenance is always visible.
