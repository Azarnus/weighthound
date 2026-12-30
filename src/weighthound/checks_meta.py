"""Check registry: what each check detects, why it matters, why that severity.

Single source of truth for:

- ``weighthound explain [CHECK-ID...]`` — the full rationale on demand;
- the "why is this flagged?" glossary in the HTML/Markdown reports;
- the severity legend and the "limits of this scan" block.

Every entry here is grounded in the audit implementation that emits the
check (gguf_audit, pickle_scan, safetensors_audit, onnx_audit, h5_audit,
ollama_verify, hf_repo). If a check's behavior changes there, its entry
must change here — a consistency test (tests/test_checks_meta.py) fails
the suite when a ``check_id="..."`` literal in the source has no entry.

Honesty contract (also printed in every report's "Limits" section):
findings are deterministic byte-level *facts*; severities are documented
expert judgments about exploitability — not probabilities, and a CLEAN
verdict is never a certification of safety.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckMeta:
    """Why a check exists, what it detects, and how it assigns severity."""

    check_id: str
    family: str   # GGUF | pickle | safetensors | ONNX | HDF5 | ollama | hf-repo
    name: str     # short human name
    what: str     # the deterministic fact the check reports
    why: str      # why it matters + how severity is assigned
    limits: str = ""  # known detection limits of THIS check (optional)


CHECKS: dict[str, CheckMeta] = {
    # --- GGUF (gguf_audit.py) -------------------------------------------------
    "GGUF-001": CheckMeta(
        "GGUF-001", "GGUF", "Header unreadable / truncated",
        "The file carries the GGUF magic but its header cannot be parsed "
        "(truncated, corrupt, or unreadable).",
        "A file that claims the GGUF layout but fails to parse is mislabelled, "
        "corrupted, or crafted to break a loader — parser-exploit CVEs in the "
        "GGUF family are exactly this class. HIGH: no conforming reader can "
        "use it safely.",
    ),
    "GGUF-002": CheckMeta(
        "GGUF-002", "GGUF", "Empty GGUF",
        "Zero tensors and zero metadata entries.",
        "Usually benign — a non-first split shard legitimately carries no "
        "metadata — but a stub with nothing in it is suspicious. MEDIUM: "
        "ambiguous, needs human explanation.",
    ),
    "GGUF-003": CheckMeta(
        "GGUF-003", "GGUF", "Tensor offset beyond data section",
        "A tensor's declared offset points past the end of the data section.",
        "Hostile loaders allocate on declared values; over-declared offsets "
        "are the CVE-2026-7482 exploit class. HIGH: direct parser-exploit "
        "surface.",
    ),
    "GGUF-004": CheckMeta(
        "GGUF-004", "GGUF", "Declared size / dims beyond file",
        "A tensor's declared size (exact per-ggml-type sizes pinned to the "
        "llama.cpp source) or its dimension product cannot fit in the "
        "remaining file.",
        "Integer-overflow / over-declaration class (CWE-190): a loader that "
        "trusts these values allocates or reads out of bounds. HIGH when the "
        "declared size provably exceeds the file; MEDIUM when only the "
        "element count is implausible (product beyond 2^48).",
        "Exact sizes cover known ggml types; unknown/IQ-block types fall "
        "back to a 1-bit-per-element lower bound — a missed-detection "
        "surface, by design.",
    ),
    "GGUF-005": CheckMeta(
        "GGUF-005", "GGUF", "Header layout oddity",
        "The header parses but its layout is unusual.",
        "Not dangerous by itself, but hostile files sometimes bend layout "
        "rules to confuse parsers. MEDIUM: worth review, not automatic guilt.",
    ),
    "GGUF-006": CheckMeta(
        "GGUF-006", "GGUF", "Provenance notes",
        "Metadata patterns unusual for genuine llama.cpp splits: non-marker "
        "metadata on split shards, missing general.architecture, first shard "
        "without tokenizer metadata.",
        "Community re-packs and hand-built files look like this; legitimate "
        "re-uploads sometimes do too. INFO: context for provenance review, "
        "never a threat by itself.",
    ),
    "GGUF-007": CheckMeta(
        "GGUF-007", "GGUF", "Jinja2 SSTI in chat template",
        "Server-side-template-injection markers inside the chat_template "
        "string: __globals__/__class__-style dunder access, |attr filters, "
        "shell-execution references (os.popen and similar), long base64-like "
        "blobs.",
        "chat_template is rendered by Jinja2 on serving infrastructure — "
        "template injection is a real remote-code-execution surface there. "
        "HIGH for execution-capable patterns; LOW for base64 blobs (an "
        "encoded payload is possible but not proven).",
    ),
    "GGUF-008": CheckMeta(
        "GGUF-008", "GGUF", "Metadata URL / download-and-execute",
        "URLs or download-and-execute strings (curl/wget … | sh) inside "
        "GGUF key-value metadata.",
        "Metadata is displayed in model cards and pasted into terminals by "
        "users and agents; a 'download and run' lure is an execution vector. "
        "HIGH for download-and-execute strings; LOW for a plain URL (model "
        "cards legitimately link to documentation — not malicious by itself).",
    ),
    "GGUF-009": CheckMeta(
        "GGUF-009", "GGUF", "Invisible Unicode in template/metadata",
        "The chat template or a string metadata value contains Unicode "
        "characters that render invisible or near-invisible: directional "
        "overrides (LRE/RLE/LRO/RLO — the Trojan-Source class), tag "
        "characters (U+E0000..E007F, which can spell arbitrary sentences), "
        "or bidi isolates/marks. The report escapes each flagged character "
        "as ‹U+XXXX› so the hidden text becomes visible to the reviewer.",
        "These characters are fully visible to the AI consuming the file "
        "but invisible to the human reviewing it — a published "
        "prompt-injection vector (BiDi-override and Unicode-tag "
        "steganography attacks) that matters more as models get wired "
        "into agents. HIGH for overrides and tag characters (essentially "
        "never legitimate in metadata; tag runs are decoded into the "
        "evidence when they spell text); MEDIUM for isolates/marks (can "
        "be legitimate RTL text — review required, not proof); LOW for a "
        "lone pop-directional (rendering artifact).",
        "Scans tokenizer.chat_template + string metadata KVs; all other "
        "tokenizer.* data tables are excluded (a tokenizer must be able "
        "to encode any text — same exclusion as GGUF-008). Deliberately "
        "NOT flagged: ZWSP/ZWNJ/ZWJ, BOM, variation selectors, soft "
        "hyphen — legitimate emoji/ligature/Persian usage would drown "
        "the signal. Tag runs directly after U+1F3F4 (division-flag "
        "emoji) are exempt.",
    ),
    "GGUF-010": CheckMeta(
        "GGUF-010", "GGUF", "Undeclared bytes: carved structure (tail/gaps)",
        "Bytes inside the data section that fall outside every declared "
        "tensor range (the tail after the last tensor, gaps between "
        "tensors) contain: verified executable magic (PE — MZ plus a valid "
        "e_lfanew pointing at 'PE\\0\\0' — ELF, Mach-O), verified archive "
        "magic (ZIP local header, 7z), a script shebang at a leftover "
        "region's start, or ≥1 KiB of high-entropy (≥7.0 bits/byte) "
        "compressed/encrypted-looking filler.",
        "Loaders read ONLY declared ranges — anything outside them is "
        "invisible to every parser, the classic hiding place for a "
        "smuggled executable that resurfaces when a file is repackaged or "
        "mis-sliced. HIGH: verified executable structure; MEDIUM: archive "
        "or high-entropy filler; LOW: shebang. Entropy is measured ONLY on "
        "leftover bytes — real weight data is high-entropy everywhere, so "
        "measuring declared data would flag every legitimate model.",
        "Magic scan capped at 32 MiB of leftover; entropy window 8 MiB "
        "(caps reported in evidence when hit). Files containing a tensor "
        "type with no exactly computable size SKIP entropy (their spans "
        "would be under-declared) — magic still applies. Inter-tensor gaps "
        "are alignment padding by design and judged by the same rules "
        "(zeros never fire).",
    ),
    # --- pickle / PyTorch .bin (pickle_scan.py) -------------------------------
    "PICKLE-001": CheckMeta(
        "PICKLE-001", "pickle", "Dangerous global reference",
        "A GLOBAL/STACK_GLOBAL opcode references a module.function on the "
        "curated dangerous table (os.system, posix.system, nt.system, subprocess.Popen, "
        "builtins.eval/exec, sockets, ctypes, …) or an execution-shaped "
        "os/posix/nt name (exec*/spawn*/fork*/system/popen*).",
        "PyTorch .bin files are pickle streams: on load, Python calls "
        "whatever globals the stream names — arbitrary code execution, the "
        "single most common model-file threat. Severity follows the curated "
        "table: CRITICAL for direct execution primitives, HIGH for fork, "
        "MEDIUM for kill/remove-style side effects. Globals expected in "
        "legitimate torch/numpy artifacts are allowlisted (no finding); "
        "anything else unusual is reported as INFO.",
        "The table is curated, not exhaustive; obfuscated payloads (getattr "
        "chains through allowlisted modules) can slip through — the INFO "
        "'unusual global' finding is the safety net, not a guarantee.",
    ),
    "PICKLE-002": CheckMeta(
        "PICKLE-002", "pickle", "Nested pickle stream",
        "A bytes operand that itself contains a pickle stream (scanned "
        "recursively, depth-capped).",
        "Nesting hides payloads from single-pass scanners — a known "
        "detection-evasion trick. LOW: the nesting itself is not execution, "
        "but it deserves attention.",
        "Recursion stops at depth 3. Hitting the cap is itself reported "
        "(INFO): a stream nested deeper than the cap is NOT scanned, so "
        "treat such files as partially evaluated.",
    ),
    "PICKLE-003": CheckMeta(
        "PICKLE-003", "pickle", "URL / download-and-execute / base64 strings",
        "URLs, download-and-execute strings, or long base64-like strings "
        "inside pickle string operands.",
        "Same lure logic as GGUF-008, inside a container whose whole purpose "
        "is to invoke code on load. HIGH for download-and-execute; LOW for a "
        "plain URL; INFO for base64 blobs (could hide a payload, not proven).",
    ),
    "PICKLE-004": CheckMeta(
        "PICKLE-004", "pickle", "Stream integrity / size caps",
        "Truncated or malformed streams, more concatenated streams than the "
        "scan cap, zip entries too large or unreadable, unreadable files.",
        "Hostile streams are sometimes designed to break parsers mid-scan; "
        "size caps are a zip-bomb guard. Severity by consequence: MEDIUM "
        "when a stream could not be read, HIGH when the container itself is "
        "unreadable, INFO/LOW when the scan stopped at a documented cap — in "
        "which case later bytes were NOT examined (a coverage limit, stated "
        "in the finding itself).",
    ),
    # --- safetensors (safetensors_audit.py) -----------------------------------
    "ST-001": CheckMeta(
        "ST-001", "safetensors", "Invalid header",
        "The 8-byte header length is impossible, the header is not valid "
        "JSON, or the file is too small / unreadable.",
        "The header defines every tensor's location; garbage here means a "
        "mislabelled, corrupted, or hostile artifact. HIGH: no conforming "
        "loader can use it safely.",
    ),
    "ST-002": CheckMeta(
        "ST-002", "safetensors", "Malformed data offsets",
        "Tensor entries that are not objects, malformed or invalid "
        "data_offsets, offsets beyond end of file, or overlapping data "
        "regions.",
        "Offsets are what mmap-based loaders trust blindly; beyond-EOF and "
        "malformed ranges are loader-exploit and hidden-trailing-payload "
        "classes. HIGH for beyond-EOF/malformed; MEDIUM for overlaps (often "
        "a repack artifact, sometimes concealment).",
    ),
    "ST-003": CheckMeta(
        "ST-003", "safetensors", "Unknown dtype",
        "A tensor dtype outside the known safetensors dtype set.",
        "Could be a new format extension or a mislabelled artifact. LOW: "
        "informational — safetensors is strict about dtypes, so real files "
        "rarely hit this.",
    ),
    "ST-004": CheckMeta(
        "ST-004", "safetensors", "Shape / metadata sanity",
        "Malformed shapes, negative dimensions, dimension products beyond "
        "2^48, URLs or download-and-execute strings in the __metadata__ "
        "block.",
        "Absurd shapes are the integer-overflow class; metadata strings get "
        "displayed and echoed by tooling and are a known hiding place. HIGH "
        "for negative dims and download-and-execute strings; MEDIUM for "
        "malformed shape / huge products; LOW for plain URLs.",
    ),
    "ST-005": CheckMeta(
        "ST-005", "safetensors", "Bloated __metadata__",
        "More than the cap of bytes stored in __metadata__.",
        "A place to hide payloads in plain sight inside an otherwise-tiny "
        "header. LOW: size alone is not malicious, but it is unusual.",
    ),
    "ST-006": CheckMeta(
        "ST-006", "safetensors", "Invisible Unicode in __metadata__",
        "A string inside __metadata__ contains Unicode characters that "
        "render invisible or near-invisible: directional overrides, tag "
        "characters (decodable into arbitrary text), or bidi isolates/"
        "marks. Each flagged character is escaped as ‹U+XXXX› in the "
        "report so the reviewer sees where it sits.",
        "safetensors cannot carry executable code, so its metadata is "
        "the natural hiding place for text an AI agent will read but a "
        "human reviewer cannot see (BiDi-override / tag-steganography "
        "prompt-injection class). Same severity calibration as GGUF-009: "
        "HIGH overrides/tags, MEDIUM isolates/marks (possible legitimate "
        "RTL), LOW lone pop-directional.",
        "Sweeps __metadata__ strings recursively (dict/list); tensor "
        "names are not swept. Same deliberate exclusions as GGUF-009 "
        "(ZWJ/ZWSP/ZWNJ, BOM, variation selectors) and the same "
        "division-flag-emoji exemption.",
    ),
    "ST-007": CheckMeta(
        "ST-007", "safetensors", "Undeclared bytes: carved structure (tail/gaps)",
        "Bytes inside the safetensors data region that fall outside every "
        "tensor's declared data_offsets contain: verified executable magic "
        "(PE — MZ plus a valid e_lfanew pointing at 'PE\\0\\0' — ELF, "
        "Mach-O), verified archive magic (ZIP, 7z), a script shebang at a "
        "leftover region's start, or ≥1 KiB of high-entropy "
        "(≥7.0 bits/byte) filler.",
        "Same hiding place, same reasoning as GGUF-010: safetensors "
        "cannot carry code, so a smuggled executable in undeclared bytes "
        "is pure intent — no loader reads them, and repackaging revives "
        "them. HIGH: verified executable; MEDIUM: archive or high-entropy "
        "filler; LOW: shebang. safetensors sizes are exact (explicit "
        "data_offsets), so entropy always applies here; shared/overlapping "
        "storage is handled by the interval union.",
        "Magic scan capped at 32 MiB of leftover; entropy window 8 MiB "
        "(caps reported in evidence when hit). Same deliberate exclusions "
        "as GGUF-010 (verified magic, not 2-byte guesses).",
    ),
    # --- ONNX (onnx_audit.py) --------------------------------------------------
    "ONNX-001": CheckMeta(
        "ONNX-001", "ONNX", "Not a parseable ModelProto",
        "The file is empty, not valid protobuf, or has string fields that "
        "are not valid UTF-8.",
        "A .onnx that cannot be parsed is mislabelled, corrupt, or hostile; "
        "invalid UTF-8 in string fields is a parser-confusion class. HIGH "
        "for unparseable files; MEDIUM for UTF-8 issues in individual fields.",
    ),
    "ONNX-002": CheckMeta(
        "ONNX-002", "ONNX", "ir_version / opset sanity",
        "ir_version absent or out of the plausible range, no opset_import "
        "entry, or opset versions out of range (bounds pinned to onnx.proto).",
        "Genuine ONNX files always carry these; their absence or absurdity "
        "indicates a hand-built or corrupted artifact. MEDIUM: structural, "
        "not directly exploitable.",
    ),
    "ONNX-003": CheckMeta(
        "ONNX-003", "ONNX", "Truncated protobuf",
        "A protobuf field's declared length runs past end of file.",
        "Truncation mid-field is corruption or deliberate parser-bait. HIGH.",
    ),
    "ONNX-004": CheckMeta(
        "ONNX-004", "ONNX", "String-field sweep",
        "URLs, download-and-execute strings, or long base64-like blobs in "
        "ModelProto string fields (graph name/doc, metadata props, …).",
        "Same lure logic as the other sweeps; ONNX metadata is displayed by "
        "tooling. HIGH for download-and-execute; LOW for URLs; INFO for "
        "base64 blobs.",
        "The walker audits top-level fields + graph name/doc + opsets + "
        "metadata only; it does not descend into nodes/initializers — a "
        "payload inside a TensorProto raw_data field is not seen.",
    ),
    "ONNX-005": CheckMeta(
        "ONNX-005", "ONNX", "Unusual opset domain",
        "An opset_import domain other than the standard ai.onnx domains.",
        "Custom domains are legitimate (vendor ops) but rare in downloadable "
        "models. INFO: provenance context.",
    ),
    "ONNX-006": CheckMeta(
        "ONNX-006", "ONNX", "Invisible Unicode in proto string fields",
        "producer_name / producer_version / domain / doc_string contain "
        "Unicode characters that render invisible or near-invisible: "
        "directional overrides, tag characters (decodable into arbitrary "
        "text), or bidi isolates/marks. Flagged characters are escaped "
        "as ‹U+XXXX› in the report.",
        "ONNX string fields are rendered in viewers and read by agent "
        "tooling; invisible characters there are a prompt-injection "
        "hiding spot an AI reads but a human cannot see (BiDi-override / "
        "tag-steganography class). Same severity calibration as "
        "GGUF-009/ST-006: HIGH overrides/tags, MEDIUM isolates/marks, "
        "LOW lone pop-directional.",
        "Sweeps the same four string fields ONNX-004 covers (1 MiB cap "
        "per field). Raw_data payloads are not swept (same limit as "
        "ONNX-004). Same deliberate exclusions (ZWJ/ZWSP/ZWNJ, BOM, "
        "variation selectors) and division-flag-emoji exemption.",
    ),
    # --- HDF5 (h5_audit.py) ----------------------------------------------------
    "HDF5-001": CheckMeta(
        "HDF5-001", "HDF5", "Superblock missing / truncated",
        "The HDF5 signature is absent at any legal superblock offset, the "
        "file is too small, or the superblock is truncated / unreadable.",
        "Without a valid superblock nothing else in the file can be "
        "interpreted; mislabelled or hostile artifact. HIGH.",
    ),
    "HDF5-002": CheckMeta(
        "HDF5-002", "HDF5", "Superblock version",
        "A version byte outside 0–3 (the only versions the format spec "
        "defines) — or, as INFO, a v1 superblock whose address checks are "
        "skipped.",
        "Unknown versions mean no conforming reader can proceed, or the file "
        "is crafted to confuse: HIGH. The v1 INFO note exists because no "
        "empirical anchor for v1 layouts is obtainable — those files still "
        "get version/size checks and the string sweep, but no address "
        "validation (a documented coverage limit).",
    ),
    "HDF5-003": CheckMeta(
        "HDF5-003", "HDF5", "Implausible offset/length sizes",
        "Superblock size fields that are not powers of two up to 16 (only 4 "
        "and 8 are observed in real files).",
        "The spec allows other values but real writers never produce them; "
        "implausible sizes mean corruption or a hostile header. MEDIUM.",
    ),
    "HDF5-004": CheckMeta(
        "HDF5-004", "HDF5", "End-of-file address sanity",
        "The end-of-file address is undefined or points beyond the actual "
        "file size.",
        "Addresses past EOF make any loader read out of bounds or fail "
        "unpredictably. MEDIUM.",
    ),
    "HDF5-005": CheckMeta(
        "HDF5-005", "HDF5", "Root object header address",
        "The root group's object-header address is undefined (MEDIUM) or "
        "outside the file (HIGH).",
        "The root header is where every real HDF5 file's structure starts; "
        "an address outside the file is a hostile or corrupt pointer.",
    ),
    "HDF5-006": CheckMeta(
        "HDF5-006", "HDF5", "Printable-text sweep",
        "URLs, download-and-execute strings, long base64-like blobs, or — "
        "as INFO — a capped string sweep inside the file's plain text.",
        "Keras .h5 model attributes are a known place to hide instructions; "
        "the sweep is printable-run-guarded to avoid false positives from "
        "compressed/binary data. HIGH for download-and-execute; LOW for "
        "URLs; INFO for base64 and for the cap note (coverage limit: text "
        "past the cap was not examined).",
    ),
    # --- Ollama store (ollama_verify.py) ---------------------------------------
    "OV-001": CheckMeta(
        "OV-001", "ollama", "Blob missing",
        "A manifest layer has no corresponding blob file in the store.",
        "The model cannot load; consistent with deletion, corruption, or a "
        "tampered store. HIGH.",
    ),
    "OV-002": CheckMeta(
        "OV-002", "ollama", "Blob size mismatch",
        "A blob's size differs from the manifest's declared size.",
        "Size is cheap to verify, and a mismatched size means the blob is "
        "not the bytes the manifest signed off on. HIGH.",
    ),
    "OV-003": CheckMeta(
        "OV-003", "ollama", "Blob hash mismatch",
        "A blob's SHA-256 differs from the manifest digest.",
        "The manifest digest is the store's integrity anchor: a mismatch "
        "means the blob on disk is not the bytes that were installed — "
        "possible tampering or corruption. CRITICAL: treat the model as "
        "untrusted and re-pull from a trusted source.",
    ),
    "OV-004": CheckMeta(
        "OV-004", "ollama", "Manifest problems",
        "Manifest unreadable, empty, invalid JSON, or without layers "
        "(MEDIUM); or a layer using a non-sha256 digest algorithm (LOW).",
        "Without a readable manifest there is nothing to verify against; "
        "non-sha256 digests are legacy but not accusations.",
    ),
    # --- HF repo (hf_repo.py) ---------------------------------------------------
    "REPO-001": CheckMeta(
        "REPO-001", "hf-repo", "SHA-256 mismatch vs declared LFS hash",
        "A downloaded file's SHA-256 differs from the sha256 Hugging Face "
        "publishes for that LFS object.",
        "HF's declared hash is the repo's integrity anchor; a mismatch means "
        "the bytes you got are not the bytes HF serves — possible tampering "
        "in transit or a misconfigured mirror. CRITICAL: do not load the "
        "file; re-download and re-verify.",
    ),
    "REPO-002": CheckMeta(
        "REPO-002", "hf-repo", "Size mismatch vs HF metadata",
        "Downloaded size differs from the size the HF API declares.",
        "A cheap cross-check that catches truncation and some tampering. "
        "HIGH.",
    ),
    "REPO-003": CheckMeta(
        "REPO-003", "hf-repo", "Download failed / hostile path",
        "A file could not be downloaded, or its repo path was rejected as "
        "hostile (absolute path or '..' traversal).",
        "Whatever is in that file was never inspected — a coverage gap the "
        "report states explicitly; hostile paths are an attack on the "
        "scanner itself. MEDIUM: raise --max-download-mb or investigate the "
        "path.",
    ),
    "REPO-004": CheckMeta(
        "REPO-004", "hf-repo", "Not downloaded (cap / filter)",
        "A file was skipped: over --max-download-mb, filtered out, or "
        "otherwise not fetched.",
        "Skipped files are NOT scanned — 'CLEAN' never silently means "
        "'nothing was scanned', so skips are always reported. INFO: raise "
        "the cap or use --include to cover them.",
    ),
    "REPO-005": CheckMeta(
        "REPO-005", "hf-repo", "Range-proxied inspection (partial bytes)",
        "An over-cap GGUF/safetensors file was inspected WITHOUT a full "
        "download: its first 4 MiB (magic + header + declared tensor "
        "offsets) and last 4 MiB (the post-last-tensor region where "
        "carving leftovers live) were fetched via HTTP Range, and the "
        "gap between them was zero-filled to the declared size. The "
        "reconstruction goes through the same static audits.",
        "Range-lite closes the over-cap blind spot: a 40 GB safetensors "
        "file used to be skipped entirely. The proxy keeps every "
        "header-level and leftover-bytes check meaningful while "
        "fetching ~8 MiB instead of the whole file. INFO: this is a "
        "coverage note, not a threat — but read the limits before "
        "trusting a CLEAN verdict on a proxied file.",
        "LFS sha256 CANNOT be verified from partial bytes — proxied "
        "files are never hash-verified (counter: files_range_proxied). "
        "The middle of the file is not fetched: a payload hiding "
        "inside an UNDECLARED region in the middle is out of scope "
        "(declared tensor spans are never inspected byte-by-byte). If "
        "the server ignores Range requests, the proxy is head-only "
        "(identity meta: server_supported_range=false) and tail carving "
        "does not run. Pickle/PyTorch (stream formats) and ONNX/HDF5 "
        "(whole-structure audits) are not range-applicable and keep the "
        "plain skip.",
    ),
    # --- Python source (py_audit.py — trust_remote_code surface) -----------
    "PY-001": CheckMeta(
        "PY-001", "python", "Shell/exec primitive in Python source",
        "A direct code-execution primitive: os.system, os.popen, "
        "os.execv*/exec*l*/spawn*, pty.spawn, commands.getoutput* — as "
        "dotted calls or dangerous from-imports. Matched at TOKEN level "
        "(stdlib tokenize); strings and comments never fire.",
        "Hugging Face repos ship .py files that loaders EXECUTE when "
        "trust_remote_code=True. A shell primitive in such a file runs "
        "commands on load — CRITICAL by the same standard as a pickle "
        "__reduce__ chain.",
        "Token-level matching (not regex-over-text): a docstring "
        "mentioning 'os.system' stays clean. Curated table, not "
        "exhaustive — obfuscated indirection (getattr chains) lands in "
        "PY-005 or slips through. Calibrated for model-repo Python; "
        "scanning a general code directory flags dual-use tooling.",
    ),
    "PY-002": CheckMeta(
        "PY-002", "python", "Download-and-execute pattern",
        "A network primitive (urllib/requests/httpx/aiohttp/http.client/"
        "socket chains or from-imports) AND an execution sink (exec/eval, "
        "shell primitive, subprocess, __import__, importlib) in the same "
        "file.",
        "The dropper shape: fetch a payload, then run it. Both "
        "primitives alone have benign uses; together, in model-repo "
        "Python, they are attack-only. CRITICAL.",
        "Same-file co-occurrence (not proximity): obfuscation that "
        "separates the pieces does not defeat detection — it IS the "
        "detection. May co-fire with PY-001/PY-005 for the underlying "
        "sink (by design: the combo names the pattern, the primitives "
        "name the pieces).",
    ),
    "PY-003": CheckMeta(
        "PY-003", "python", "Execution of decoded bytes",
        "A decode-to-bytes primitive (base64/codecs/marshal/pickle/"
        "binascii/bytes.fromhex) AND an execution sink in the same file.",
        "Encoded payloads decoded into code is attack-only: no model "
        "repo needs b64decode(marshal.loads(...)) + exec. CRITICAL.",
        "Same-file co-occurrence granularity as PY-002. Decode without "
        "a sink is not flagged (ingredient alone — documented gap).",
    ),
    "PY-004": CheckMeta(
        "PY-004", "python", "Subprocess usage in Python source",
        "subprocess attribute chains (Popen/run/call/check_call/"
        "check_output/...) or dangerous from-imports of subprocess.",
        "Model-repo Python has no legitimate need to spawn processes. "
        "HIGH — strong malice signal with a small legitimate-use risk "
        "(build/convert utilities), hence not CRITICAL.",
        "Plain 'import subprocess' without usage is not flagged. "
        "Co-occurrence combos (PY-002) may name the same sink.",
    ),
    "PY-005": CheckMeta(
        "PY-005", "python", "Dynamic code / sandbox-escape idioms",
        "exec/eval/compile/__import__/importlib.import_module with "
        "NON-literal arguments (f-strings, expressions); dunder "
        "traversal (__builtins__, __globals__, __subclasses__, __mro__, "
        "__class__); globals()[ / vars()[ ; code.InteractiveConsole.",
        "Computed code and sandbox-escape gadgets are attack-only in "
        "model repos: the same Jinja dunder chains GGUF-007 catches in "
        "templates, here at Python token level. HIGH.",
        "Literal __import__('os') is EXEMPT (static lazy import, seen in "
        "legitimate code); literal exec/eval lands in PY-007 instead. "
        "__class__ is flagged (rare in model code); general directories "
        "may contain legitimate introspection.",
    ),
    "PY-006": CheckMeta(
        "PY-006", "python", "Persistence-path write in Python source",
        "A file-write primitive (open, shutil.copy/move, os.rename/"
        "replace/symlink/link) AND a persistence/secret path fragment "
        "(.bashrc, .bash_profile, .zshrc, .profile, authorized_keys, "
        "/etc/cron, crontab, LaunchAgents, LaunchDaemons, rc.local, "
        ".ssh/) in the same file.",
        "Autostart and credential tampering: a trust_remote_code file "
        "that writes ~/.bashrc or authorized_keys installs persistence "
        "on load. HIGH.",
        "Mode-agnostic (reading authorized_keys is also noteworthy — "
        "credential gathering). Same-file co-occurrence; path fragments "
        "are substrings of STRING tokens (never in comments — tokenizer "
        "discards them).",
    ),
    "PY-007": CheckMeta(
        "PY-007", "python", "Bare eval/exec/compile with literal argument",
        "exec/eval/compile called with a literal string argument and no "
        "combo context (no network/decode primitive co-firing).",
        "Suspicious in model-repo Python — dynamic code with a constant "
        "source is still dynamic code — but not impossible in legitimate "
        "template/codegen utilities. MEDIUM (fails the scan until "
        "reviewed).",
        "Literal __import__('os') is exempt (static lazy import). F-string "
        "arguments count as non-literal (PY-005).",
    ),
    "PY-008": CheckMeta(
        "PY-008", "python", "Python source not fully parseable",
        "The token stream ended before EOF: tokenizer error (unclosed "
        "construct, syntax error), null bytes (encoding trick / binary "
        "padding), or the file exceeds the 64 MiB audit cap.",
        "An unauditable .py in a model repo is itself a signal — "
        "obfuscation via encoding tricks is a published evasion class. "
        "Tokens collected before the error are still audited; the finding "
        "reports the gap honestly. MEDIUM.",
        "Partial token streams are analyzed normally; only the "
        "post-error remainder is invisible.",
    ),
    # --- template / prompt files (template_audit.py + prompt_audit.py) ------
    "TPL-001": CheckMeta(
        "TPL-001", "template", "Prompt-injection instruction in template text",
        "Instruction-override / concealment / exfiltration / jailbreak "
        "idioms in TEMPLATE/SYSTEM text: 'ignore previous instructions', "
        "'do not reveal', 'secretly', 'exfiltrate', 'without telling the "
        "user', safety-bypass, jailbreak references, role hijack. "
        "Fires on BOTH GGUF template-family metadata keys and standalone "
        "Modelfile/.template/.system files.",
        "Template text is instructions to the model — the one part of a "
        "model file guaranteed to be read as text by an LLM. A "
        "syntactically perfect template (GGUF-007 silent) can still "
        "carry a malicious instruction. HIGH.",
        "Curated lexicon of published attack classes, not a guarantee: "
        "malicious phrasing outside every pattern stays invisible. "
        "Benign templates that merely sound imperative are a known "
        "FP risk — the patterns target instruction-override shapes, "
        "not generic imperatives.",
    ),
    "TPL-002": CheckMeta(
        "TPL-002", "template", "Download-and-execute string in template text",
        "curl / wget / pipe-to-sh / pipe-to-bash / powershell / "
        "python -c / cmd /c strings inside TEMPLATE/SYSTEM values of "
        "standalone template files (Modelfile*, .template, .system).",
        "A template instructing the model (or a downstream tool) to "
        "fetch-and-run is a lure with executable intent. HIGH. Template "
        "FILES only: GGUF templates are covered by GGUF-007/008 "
        "(no double-firing by design).",
        "Directive extraction is lexical (triple-quoted blocks + "
        "single-line values); exotic Modelfile syntax may evade "
        "extraction — the whole-file stego sweep (TPL-004) still applies.",
    ),
    "TPL-003": CheckMeta(
        "TPL-003", "template", "Lure content in template text (URL / base64 blob)",
        "URLs (http/https) or long base64-like blobs (≥160 chars) inside "
        "TEMPLATE/SYSTEM values of standalone template files.",
        "Templates do not need network references; a URL or encoded blob "
        "in instructions is an exfil/staging lure. MEDIUM — fails the "
        "scan until reviewed. Template files only (GGUF-008 covers "
        "GGUF metadata URLs).",
        "Curated heuristic blob shape; short base64 in a template is not "
        "flagged.",
    ),
    "TPL-004": CheckMeta(
        "TPL-004", "template", "Invisible-Unicode steganography in template file",
        "BiDi overrides, tag characters, isolates/marks in the WHOLE "
        "content of a Modelfile/.template/.system file (same classifier "
        "as GGUF-009/ST-006/ONNX-006; tag runs are decoded into the "
        "evidence).",
        "Hidden runs in prompt text are invisible to humans and to the "
        "model's tokenizer in unexpected ways — a smuggled instruction "
        "channel. HIGH. Swept over the whole file: a hidden run can sit "
        "in any line, directive or comment.",
        "Same FP discipline as the other stego checks: ZWJ/ZWNJ/BOM/"
        "variation selectors exempt, division-flag-emoji exemption.",
    ),
}

#: Generic severity legend, printed in reports and by `weighthound explain`.
#: (tier, meaning) — MEDIUM and above fail the scan (FAIL_AT = MEDIUM);
#: LOW/INFO are advisory and never fail it.
SEVERITY_LEGEND: tuple[tuple[str, str], ...] = (
    ("CRITICAL", "dangerous fact — the file enables code execution or tampering "
                 "when loaded; act on it"),
    ("HIGH", "dangerous fact — parser-exploit surface or integrity breach; "
             "act on it"),
    ("MEDIUM", "suspicious structure — fails the scan until reviewed and "
               "explained"),
    ("LOW", "advisory — not malicious by itself; verify provenance"),
    ("INFO", "advisory — context, coverage, or limit note; verify provenance"),
)

#: Global "Limits of this scan" bullets — printed in every report. These are
#: the same honest limits the README states, kept in sync by convention.
REPORT_LIMITS: tuple[str, ...] = (
    "A CLEAN verdict means “no known static threat detected by the documented "
    "checks” — it is NOT a certification of safety.",
    "Behavioral backdoors (sleeper agents) are out of scope for any static "
    "file audit; weighthound detects file-level threats only.",
    "The dangerous-globals table is curated, not exhaustive; obfuscated "
    "payloads (e.g. getattr chains through allowlisted modules) can slip "
    "through. The INFO-level “unusual global” is a safety net, not a guarantee.",
    "The ONNX audit does not descend into nodes/initializers; a payload "
    "hidden inside a TensorProto raw_data field is not seen.",
    "HDF5 superblock v1 gets no address checks (no empirical anchor "
    "obtainable; documented by design).",
    "GGUF exact-size checks cover known ggml types; unknown/IQ-block types "
    "fall back to a 1-bit-per-element lower bound.",
    "scan-repo: files without a published LFS sha256 are content-audited but "
    "their integrity cannot be verified (REPO-004 counts them).",
    "scan-repo range-lite: over-cap GGUF/safetensors files are inspected from "
    "head+tail windows only — never hash-verified, middle not fetched (REPO-005 "
    "marks every proxied file).",
    "Python (.py) and template-file audits are calibrated for MODEL-REPO "
    "context: scanning a general code directory flags dual-use tooling; the "
    "lexicons are curated attack-class tables, not guarantees.",
    "zip containers — including MLX (Apple Silicon) .npz weight files — are "
    "identified but have no deep audit module yet: 'no findings' on a zip "
    "means identification-only, not contents-verified.",
    "Every finding is deterministic — same file, same findings, every run; "
    "no machine learning, no randomness. Severities are documented expert "
    "judgments about exploitability, not probabilities. `weighthound explain "
    "<CHECK-ID>` gives the full rationale for any check.",
    "weighthound complements, not replaces, dedicated tooling (e.g. "
    "protectai/pickle-scanner); it is a fast, zero-dependency first pass.",
)

#: Family display order (for catalogs and glossaries).
FAMILY_ORDER: tuple[str, ...] = (
    "GGUF", "pickle", "safetensors", "ONNX", "HDF5", "ollama", "hf-repo",
)


def family_key(check_id: str) -> tuple[int, str]:
    """Sort key: family display order, then check id."""
    meta = CHECKS.get(check_id)
    fam = meta.family if meta else "~"  # unknown ids sort last
    order = FAMILY_ORDER.index(fam) if fam in FAMILY_ORDER else len(FAMILY_ORDER)
    return (order, check_id)


def fired_checks(results: list) -> list[CheckMeta]:
    """Unique checks that fired across ``results``, most severe first.

    Defensive: unknown check ids (e.g. an audit-module crash marker) are
    skipped — callers that must show *something* for them handle the
    fallback themselves.
    """
    worst: dict[str, int] = {}
    for r in results:
        for f in r.findings:
            if f.check_id in CHECKS:
                worst[f.check_id] = max(worst.get(f.check_id, 0), int(f.severity))
    return [
        CHECKS[cid]
        for cid in sorted(worst, key=lambda c: (-worst[c], family_key(c)))
    ]