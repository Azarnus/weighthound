# Mission 12 — leftover-bytes carving + entropy (v0.3.0 roadmap item 1)

Status: **COMPLETE** — design, implementation, tests, real-file
validation, docs. First v0.3.0 feature (owner decision 2026-12-30:
v0.3.0 releases once the weightscan-inspired capabilities land).

## The blind spot

A model file declares its structure: GGUF tensor infos carry
offsets+sizes (relative to the data section), safetensors
`data_offsets` bracket every tensor's bytes. Anything OUTSIDE those
declarations — the tail after the last tensor, gaps between tensors —
is read by no loader. That is where a smuggled executable hides:
parsers ignore it; if anything repackages or mis-slices the file, the
payload resurfaces. weighthound previously verified offset *consistency*
but never inspected the *content* of leftover bytes.

## Design (original — our own IDs, calibration, module)

New module `src/weighthound/carving.py`, wired into GGUF (GGUF-010)
and safetensors (ST-007):

1. **Complement arithmetic**: declared tensor spans (absolute offsets)
   → merge (shared/overlapping storage merges naturally) → leftover =
   region minus union. Spans clipped to the file (over-declarations are
   ST-002/GGUF-003's job, not ours).
2. **Magic inspection** — verified structures, not 2-byte guesses:
   - PE: `MZ` + `e_lfanew` (u32 at +0x3C, bounded 0x40..0x1000) →
     `PE\0\0` at that offset → **HIGH**. A bare `MZ` in random data
     never fires (FP guard, tested).
   - ELF (`\x7fELF` + class/endian/version sanity) → HIGH.
   - Mach-O (all six magic values, both endians, fat binaries) → HIGH.
   - ZIP local header, 7z signature → MEDIUM (archive = could be
     anything, still anomalous in a model file).
   - `#!` at a leftover-span start → LOW (script shebang).
3. **Entropy**: Shannon over leftover bytes only — ≥1 KiB leftover and
   ≥7.0 bits/byte → MEDIUM. Rationale (in every registry `limits`):
   real weight data is high-entropy EVERYWHERE; measuring declared data
   would flag every legitimate model. Leftovers in real files are
   alignment padding (zeros → entropy 0.0).
4. **Streaming**: 1 MiB chunks, (max_pattern−1)-byte carry for
   boundary-split magics, carry RESET per span (spans are
   non-contiguous — carrying across a gap could complete a FAKE match;
   tested). Caps: 32 MiB magic scan, 8 MiB entropy window, both
   reported in evidence when hit.
5. **Unknown quantization types** (no exact size formula): entropy
   SKIPPED for the whole file (spans would be under-declared → weight
   data would masquerade as leftover); magic still applies.

Fixtures (inert, never executed): `tail_pe.gguf` (synthetic PE with
valid e_lfanew chain), `tail_elf.gguf`, `tail_entropy.gguf` (4 KiB
sha256-counter pseudo-random — portable determinism, no PRNG-version
dependence), `tail_zeros.gguf` (FP discipline: must stay clean),
`tail_zip.gguf`, `tail_pe.safetensors`. All in DEMO_PICKS (+2) and
examples (`tail_pe` detection example).

## Verification (actual output, 2026-12-30)

Suite:

```
169 passed in 1.02s        # 158 + 11 new in tests/test_carving.py
```

New tests: complement arithmetic (gaps/tail, overlap merge, clipping,
empty), entropy values, bare-MZ FP guard, chunk-boundary split magic,
carry-across-spans fake-match guard, shebang LOW, unknown-type entropy
skip + known-type control, end-to-end × 2 containers, zero-tail +
benign-files-clean FP discipline.

Real-file validation (owner's models, STRICTLY READ-ONLY — reports to
/tmp/opencode, nothing written to the store):

```
shard 00001 (693,380,288 B):  scan exit=0, severity_counts all 0
shard 00005 (1,654,830,080 B): scan exit=0, severity_counts all 0
shard 00033 (1,220,605,344 B): scan exit=0, severity_counts all 0
ollama blob ac3714bf… (931,146,016 B, 334 tensors): exit=0, all 0

leftover probe (honesty check — did the check RUN?):
shard 00001: tensors=4   data_offset=10945728  leftover_spans=0  leftover_bytes=0
shard 00033: tensors=20  data_offset=1440      leftover_spans=0  leftover_bytes=0
ollama blob: tensors=334 leftover_bytes=0
```

Interpretation for the record: zero findings on real files, AND the
complement computation demonstrably ran (spans parsed, leftover
computed) — well-formed llama.cpp output declares tensors exactly to
EOF, so there is literally no hiding place. Clean = "ran and found
nothing to inspect", not "silently skipped".

Demo (actual output excerpt):

```
generated 42 inert fixtures in a temp dir; scanning 16 representative ones:
  tail_pe.gguf               gguf          HIGH×1
  tail_entropy.gguf          gguf          MEDIUM×1
```

## Synced artifacts

- Registry: 39 → 41 checks (GGUF-010, ST-007) + count test.
- `test_scan_over_fixture_dir`: 35 → 41 (provenance comment — C4 lesson).
- examples/: `tail_pe` detection pair + MANIFEST entry (regen-diff
  test green: 5 passed).
- README demo block refreshed (real output); check counts 39 → 41 in
  README + AGENTS.md; examples/README detections table + CHANGELOG.

## Next (v0.3.0 roadmap, unchanged order)

2. Range-lite inspection of over-cap scan-repo files.
3. Tier 2: `trust_remote_code` .py lexical audit (stdlib `tokenize`);
   Ollama `.template`/`.system` layer audit.
Then: release v0.3.0 (owner decision: bundle with the rest).
