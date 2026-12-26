"""Read-only GGUF parser.

Parses the header structures (magic, version, KV metadata map, tensor info
array, data-section layout) by reading bytes sequentially. NEVER materializes
tensor data, never hands anything to a loader — the file is an input to be
described, not executed.

Format reference: https://github.com/ggml-org/ggml/blob/master/docs/gguf.md
  magic "GGUF" | u32 version | u64 tensor_count | u64 kv_count   (v2/v3;
  v1 uses u32 counts) | kv_count × KV | tensor_count × tensor-info
  | padding to `general.alignment` | tensor data section.

KV metadata types: 0..12 = UINT8, INT8, UINT16, INT16, UINT32, INT32,
FLOAT32, BOOL, STRING, ARRAY, UINT64, INT64, FLOAT64. ARRAY = u32 element
type + u64 count + elements (strings carry a u64 length prefix).

Tensor info: name string | u32 n_dims | n_dims × u64 dims | u32 type |
u64 offset (relative to the start of the data section).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

MAGIC = b"GGUF"

# KV metadata value type ids
KV_TYPES = {
    0: ("UINT8", "B", 1),
    1: ("INT8", "b", 1),
    2: ("UINT16", "H", 2),
    3: ("INT16", "h", 2),
    4: ("UINT32", "I", 4),
    5: ("INT32", "i", 4),
    6: ("FLOAT32", "f", 4),
    7: ("BOOL", "?", 1),
    8: ("STRING", None, -1),   # variable
    9: ("ARRAY", None, -1),    # variable
    10: ("UINT64", "Q", 8),
    11: ("INT64", "q", 8),
    12: ("FLOAT64", "d", 8),
}

# ggml tensor data type ids — CURRENT enum, transcribed 2026-12-26 from the
# owner's own llama.cpp tree (authoritative for files that tree loads):
#   ggml/include/ggml.h  (enum ggml_type, lines 389-434)
#   ggml/src/ggml-common.h (block structs + static_assert size formulas)
# NOTE: ids 4/5 (Q4_2/Q4_3) and 31-33/36-38 were removed; older toolchains
# used a DIFFERENT numbering (Q8_0=6, Q2_K=8, Q4_K=10...). Do not "fix" these
# from memory — re-read the enum from the target loader's source.
TENSOR_TYPE_NAMES = {
    0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1",
    6: "Q5_0", 7: "Q5_1", 8: "Q8_0", 9: "Q8_1",
    10: "Q2_K", 11: "Q3_K", 12: "Q4_K", 13: "Q5_K", 14: "Q6_K", 15: "Q8_K",
    16: "IQ2_XXS", 17: "IQ2_XS", 18: "IQ3_XXS", 19: "IQ1_S", 20: "IQ4_NL",
    21: "IQ3_S", 22: "IQ2_S", 23: "IQ4_XS",
    24: "I8", 25: "I16", 26: "I32", 27: "I64", 28: "F64", 29: "IQ1_M",
    30: "BF16", 34: "TQ1_0", 35: "TQ2_0", 39: "MXFP4", 40: "NVFP4",
    41: "Q1_0", 42: "Q2_0",
}

# (block_elems, block_bytes) per type, computed from the static_assert
# formulas in ggml/src/ggml-common.h (K_SCALE_SIZE=12, IQ3S_N_SCALE=QK_K/64).
# Plain types: (None, bytes_per_elem). Types absent from this table fall back
# to a 1-bit/elem lower bound in the auditor — we never guess a layout.
# Empirical cross-check (2026-12-26, owner's quant shard 1): output.weight
# [2560×248320] id 8 → ceil(n/32)*34 = 675,430,400 B == exact tensor gap.
EXACT_SIZES: dict[int, tuple[int | None, int]] = {
    0: (None, 4),    # F32
    1: (None, 2),    # F16
    30: (None, 2),   # BF16
    28: (None, 8),   # F64
    26: (None, 4),   # I32
    25: (None, 2),   # I16
    27: (None, 8),   # I64
    24: (None, 1),   # I8
    2: (32, 18),     # Q4_0   = 2 + 32/2
    3: (32, 20),     # Q4_1   = 2*2 + 32/2
    6: (32, 22),     # Q5_0   = 2 + 4 + 32/2
    7: (32, 24),     # Q5_1   = 2*2 + 4 + 32/2
    8: (32, 34),     # Q8_0   = 2 + 32
    9: (32, 36),     # Q8_1   = 2*2 + 32
    10: (256, 84),   # Q2_K   = 2*2 + 256/16 + 256/4
    11: (256, 110),  # Q3_K   = 2 + 256/4 + 256/8 + 12
    12: (256, 144),  # Q4_K   = 2*2 + 12 + 256/2
    13: (256, 176),  # Q5_K   = 2*2 + 12 + 256/2 + 256/8
    14: (256, 210),  # Q6_K   = 2 + 256/16 + 3*256/4
    15: (256, 292),  # Q8_K   = 4 + 256 + 256/16*2
    16: (256, 66),   # IQ2_XXS = 2 + 256/8*2
    17: (256, 74),   # IQ2_XS  = 2 + 256/8*2 + 256/32
    18: (256, 98),   # IQ3_XXS = 2 + 3*(256/8)
    19: (256, 50),   # IQ1_S   = 2 + 256/8 + 256/16
    20: (32, 18),    # IQ4_NL  = 2 + 32/2
    21: (256, 110),  # IQ3_S   = 2 + 13*(256/32) + 4
    22: (256, 82),   # IQ2_S   = 2 + 256/4 + 256/16
    23: (256, 136),  # IQ4_XS  = 2 + 2 + 256/64 + 256/2
    29: (256, 56),   # IQ1_M   = 256/8 + 256/16 + 256/32
    34: (256, 54),   # TQ1_0   = 2 + 256/64 + (256-4*256/64)/5
    35: (256, 66),   # TQ2_0   = 2 + 256/4
    39: (32, 17),    # MXFP4   = 1 + 32/2
    40: (64, 36),    # NVFP4   = 64/16 + 64/2
    41: (128, 18),   # Q1_0    = 2 + 128/8
    42: (64, 18),    # Q2_0    = 2 + 64/4
}

DEFAULT_ALIGNMENT = 32


class GgufParseError(Exception):
    """Raised when the byte stream does not match the GGUF structure."""


@dataclass
class TensorInfo:
    name: str
    dims: list[int]
    type_id: int
    offset: int  # relative to data-section start

    @property
    def type_name(self) -> str:
        return TENSOR_TYPE_NAMES.get(self.type_id, f"UNKNOWN({self.type_id})")

    @property
    def n_elems(self) -> int:
        n = 1
        for d in self.dims:
            n *= d
        return n

    def exact_size(self) -> int | None:
        """Exact byte size if the type is in EXACT_SIZES, else None."""
        spec = EXACT_SIZES.get(self.type_id)
        if spec is None:
            return None
        block, bbytes = spec
        if block is None:
            return self.n_elems * bbytes
        blocks = (self.n_elems + block - 1) // block
        return blocks * bbytes

    def lower_bound_size(self) -> int:
        """Absolute minimum bytes this tensor could occupy (1 bit/elem)."""
        return (self.n_elems + 7) // 8


@dataclass
class GgufFile:
    path: str
    version: int
    kv: dict[str, Any] = field(default_factory=dict)
    tensors: list[TensorInfo] = field(default_factory=list)
    tensor_count_declared: int = 0
    kv_count_declared: int = 0
    alignment: int = DEFAULT_ALIGNMENT
    data_offset: int = 0        # file offset where the tensor data section starts
    header_end_raw: int = 0     # unaligned end of the header structures
    file_size: int = 0
    notes: list[str] = field(default_factory=list)  # non-fatal oddities

    @property
    def data_section_size(self) -> int:
        return max(0, self.file_size - self.data_offset)

    def kv_str(self, key: str) -> str | None:
        v = self.kv.get(key)
        return v if isinstance(v, str) else None


class _Reader:
    def __init__(self, fh, size: int):
        self.fh = fh
        self.size = size
        self.pos = 0

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.size:
            raise GgufParseError(f"read of {n} B at {self.pos} exceeds file size {self.size}")
        self.fh.seek(self.pos)
        data = self.fh.read(n)
        if len(data) != n:
            raise GgufParseError(f"short read at {self.pos}: wanted {n}, got {len(data)}")
        self.pos += n
        return data

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def f32(self) -> float:
        return struct.unpack("<f", self.read(4))[0]

    def string(self, max_len: int = 1 << 24) -> str:
        (ln,) = struct.unpack("<Q", self.read(8))
        if ln > max_len:
            raise GgufParseError(f"string length {ln} at {self.pos} exceeds sane bound")
        return self.read(ln).decode("utf-8", errors="replace")


def _read_value(r: _Reader, itype: int, depth: int = 0) -> Any:
    if depth > 8:
        raise GgufParseError("KV array nesting too deep")
    if itype not in KV_TYPES:
        raise GgufParseError(f"unknown KV value type {itype} at offset {r.pos}")
    name, fmt, fixed = KV_TYPES[itype]
    if itype == 8:  # STRING
        return r.string()
    if itype == 9:  # ARRAY
        etype = r.u32()
        count = r.u64()
        if count > 1 << 24:
            raise GgufParseError(f"array element count {count} exceeds sane bound")
        return [_read_value(r, etype, depth + 1) for _ in range(count)]
    if fmt is None:
        raise GgufParseError(f"internal: type {name} without format")
    return struct.unpack("<" + fmt, r.read(fixed))[0]


def parse_gguf(path: str) -> GgufFile:
    """Parse header structures only. Raises GgufParseError on malformed input."""
    import os

    file_size = os.path.getsize(path)
    with open(path, "rb") as fh:
        r = _Reader(fh, file_size)
        if r.read(4) != MAGIC:
            raise GgufParseError("bad magic (not GGUF)")
        version = r.u32()
        if version not in (1, 2, 3):
            raise GgufParseError(f"unsupported GGUF version {version}")

        if version == 1:
            tensor_count = r.u32()
            kv_count = r.u32()
        else:
            tensor_count = r.u64()
            kv_count = r.u64()

        g = GgufFile(
            path=path,
            version=version,
            tensor_count_declared=tensor_count,
            kv_count_declared=kv_count,
            file_size=file_size,
        )

        # sanity bounds: each KV entry costs ≥ ~10 bytes, each tensor info ≥ ~30
        if kv_count > file_size:
            raise GgufParseError(f"declared kv_count {kv_count} exceeds file size {file_size}")
        if tensor_count > file_size:
            raise GgufParseError(
                f"declared tensor_count {tensor_count} exceeds file size {file_size}"
            )

        # --- KV metadata ---
        for _ in range(kv_count):
            key = r.string()
            itype = r.u32()
            g.kv[key] = _read_value(r, itype)

        align_kv = g.kv.get("general.alignment")
        if isinstance(align_kv, int) and align_kv > 0:
            g.alignment = align_kv
        elif align_kv is not None:
            g.notes.append(f"general.alignment is not a positive int: {align_kv!r}")

        # --- tensor info array ---
        for _ in range(tensor_count):
            name = r.string()
            n_dims = r.u32()
            if n_dims > 8:
                raise GgufParseError(f"tensor '{name}': n_dims {n_dims} > 8")
            dims = [r.u64() for _ in range(n_dims)]
            type_id = r.u32()
            offset = r.u64()
            g.tensors.append(TensorInfo(name=name, dims=dims, type_id=type_id, offset=offset))

        g.header_end_raw = r.pos
        # data section starts at the next multiple of alignment from file start
        pad = (-g.header_end_raw) % g.alignment
        g.data_offset = g.header_end_raw + pad
        if g.data_offset > file_size:
            g.notes.append(
                f"data section start {g.data_offset} beyond EOF {file_size} (truncated?)"
            )
    return g