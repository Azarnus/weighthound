# M05 — HDF5 + ONNX static audits — DONE

**APPROVAL:** 2026-12-26 · **APPROVED** by Maxence (owner, chat: phase-2
direction question → chose "H5 + ONNX audits").

**OBJECTIVE:** Close the v1 coverage promise: both formats are already
*detected* (identify.py) but have no audit module. Add `h5_audit.py` and
`onnx_audit.py` with stdlib-only static checks. No model execution — parse
bytes only.

**FORMAT KNOWLEDGE POLICY (same as ggml tables):** no byte-layout facts
from memory.
- ONNX: pin ModelProto field numbers to the onnx/onnx `onnx.proto` source
  (fetched), cross-checked empirically against a real tiny .onnx downloaded
  into `samples/` (gitignored, owner-authorized).
- HDF5: pin superblock layout to the published HDF5 File Format
  Specification (fetched), cross-checked empirically against a real small
  .h5. If a fact cannot be pinned, the check is not written — documented
  limitation instead.

**CONSTRAINTS:** stdlib only; protobuf/HDF5 walking is parsing, never
execution; read-only everywhere; ONNX walk must be robust to arbitrary
bytes (hostile input) — no crashes, no unbounded loops (varint length cap).

**EXECUTION STEPS:**
1. Mission file (this) + STATE.md pointer.
2. Inspect identify.py HDF5/ONNX coverage; download tiny real .onnx +
   .h5 into samples/; empirical probe of both.
3. `src/weighthound/onnx_audit.py`: minimal protobuf wire-format walker
   (varint/64/len/32; reject groups), ModelProto top-level checks:
   ONNX-001 unparseable structure, ONNX-002 ir_version/opset sanity,
   ONNX-003 length-delimited field beyond EOF (truncation/over-write),
   ONNX-004 string-field sweep (URL LOW / curl|sh HIGH / base64 INFO),
   ONNX-005 unusual custom domain (INFO).
4. `src/weighthound/h5_audit.py`: HDF5-001 superblock version sanity,
   HDF5-002 minimum-size/truncated superblock, HDF5-003 string sweep
   (URL LOW / curl|sh HIGH), + whatever the pinned spec + real-file probe
   safely supports.
5. Register both in cli.AUDITS; fixtures (handcrafted malformed
   protobuf/h5 — never executed); tests; real-file validation.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass —
  **actual output (2026-12-26):**
  ```
  91 passed in 0.11s
  ```
  (17 new tests: test_onnx_audit.py ×8, test_h5_audit.py ×9; fixture
  suite 23 → 31 model-like files.)
- [x] Fixtures: malformed/truncated ONNX + hostile H5 → expected findings —
  **actual output (full fixture scan, exit 1 as expected for the set):**
  ```
  files: 31 | counts: {CRITICAL: 6, HIGH: 12, MEDIUM: 3, LOW: 8, INFO: 3}
    HIGH     HDF5-002  bad_h5_version.h5: unknown superblock version 9
    LOW      HDF5-006  evil_url.h5: URL string inside HDF5 file   (×2)
    HIGH     HDF5-006  evil_url.h5: download-and-execute string
    MEDIUM   HDF5-003  fake.h5: implausible size of offsets: 0
    MEDIUM   ONNX-002  onnx_badorver.onnx: ir_version 999999 out of range
    MEDIUM   ONNX-002  onnx_badorver.onnx: opset version 999 out of range
    INFO     ONNX-005  onnx_badorver.onnx: unusual opset domain
    LOW      ONNX-004  onnx_evil_meta.onnx: doc_string: URL present (×2)
    HIGH     ONNX-004  onnx_evil_meta.onnx: doc_string: download-and-execute
    HIGH     ONNX-003  onnx_truncated.onnx: field runs past end of file
    HIGH     HDF5-001  truncated_h5.h5: superblock truncated
  ```
  tiny.onnx + benign.h5 fixtures: clean (no findings). Pre-existing
  CRITICAL/HIGH counts unchanged (6/7 → 6/12 with the 5 new ONNX/HDF5
  HIGHs).
- [x] Real tiny .onnx + real .h5 scans — **actual output (2026-12-26):**
  ```
  samples/tiny-mnist.onnx   [onnx, 25.5 KiB]   no findings   ┐
  samples/probe-latest.h5   [hdf5, 6.0 KiB]    no findings   ├ CLEAN, exit=0
  samples/probe-v110.h5     [hdf5, 2.0 KiB]    no findings   ┘
  ```
  tiny-mnist.onnx = real 26 KB model from the onnx/models repo (CNTK
  producer, ir_version 7) downloaded with owner authorization into
  gitignored `samples/`. probe-*.h5 = real HDF5 files generated with
  h5py 3.16 (dev-only tool; bundled HDF5 2.0.0): default libver →
  superblock v0, libver=("v108","v110") → superblock v2. Both layouts
  decode clean; v2's root object header address lands exactly on the
  `OHDR` prefix, v0's EOF address equals the file size to the byte.

**REFLECTION:** The no-memory policy paid off again.
1. **HDF5 2.0 surprise:** h5py 3.16 bundles HDF5 **2.0.0**, which writes
   the classic **v0** superblock by default (v2/v3 only via explicit
   libver). Empirical probing was the only way to learn this.
2. **The 4-byte consistency flag** in v0/v1 was the crux of correct field
   alignment: the spec's v2 field table says the flag was "reduced from 4
   bytes in v0/v1 to 1 byte" — confirmed empirically because with 4-byte
   flags the EOF address lands *exactly* on the file size (6184/2088 B)
   and the root object header on a real `01 00 03 00` v1 object header;
   with 2-byte flags everything shifts into garbage.
3. **v1 superblock: no anchor obtainable** (neither h5py libver produces
   one under HDF5 2.0) → v1 files get version/size checks + string sweep
   only, reported as INFO. Documented limitation, not a guess.
4. **ONNX field numbers pinned to onnx.proto** (fetched from main) and
   cross-checked against the real file's first bytes
   (`08 07 12 04 'CNTK' 1a 05 '2.5.1'`). The protobuf walker never copies
   whole payloads (ranges only) so hostile length fields can't OOM the
   scan; varints capped at 10 bytes per spec.
5. **HDF5 string sweep hardened against binary false positives**: patterns
   run only inside printable-ASCII runs ≥ 8 chars — a stray `| sh` byte
   sequence in float/compressed data can no longer raise HIGH. Regression
   test with 4 KiB of seeded random bytes asserts zero findings.
6. Dev-only dependency added: h5py (fixture/probe generation, like pytest
   — runtime stays stdlib-only).

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-26
- audit_notes: Empty
