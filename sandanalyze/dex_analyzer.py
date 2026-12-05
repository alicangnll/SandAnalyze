"""Pure-Python Android DEX / APK Dalvik bytecode parser, Smali disassembler,
Control Flow Graph (CFG) builder, and Java-like Pseudo-Code lifter.

Works directly on ``.apk`` archives (reads ``classes.dex``) and raw ``.dex``
files with zero external dependencies.
"""

from __future__ import annotations

import os
import struct
import zipfile
from collections import defaultdict, deque
from typing import Any

from sandanalyze.safe_io import safe_zip_read


# ---------------------------------------------------------------------------
# ULEB128 / SLEB128 helpers
# ---------------------------------------------------------------------------
def _read_uleb128(data: bytes, off: int) -> tuple[int, int]:
    """Decode a ULEB128 value; a 32-bit value needs at most 5 bytes, so anything longer is corrupt input."""
    result = 0
    shift = 0
    for _ in range(5):
        if off >= len(data):
            raise ValueError("Truncated ULEB128 value")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, off
        shift += 7
    raise ValueError("ULEB128 value is longer than 5 bytes")


def _s8(v: int) -> int:
    return v - 256 if v >= 128 else v


def _s16(v: int) -> int:
    return v - 65536 if v >= 32768 else v


def _s32(v: int) -> int:
    return v - 0x100000000 if v >= 0x80000000 else v


def _pretty_type(desc: str) -> str:
    prim = {
        "V": "void", "Z": "boolean", "B": "byte", "S": "short",
        "C": "char", "I": "int", "J": "long", "F": "float", "D": "double",
    }
    arr = 0
    while desc.startswith("["):
        arr += 1
        desc = desc[1:]
    if desc in prim:
        base = prim[desc]
    elif desc.startswith("L") and desc.endswith(";"):
        base = desc[1:-1].replace("/", ".")
        if "." in base:
            base = base.rsplit(".", 1)[-1]
    else:
        base = desc
    return base + "[]" * arr


# ---------------------------------------------------------------------------
# Dalvik Opcode Table: opcode -> (mnemonic, format, ref_kind)
# Formats: 10x, 12x, 11n, 11x, 10t, 20t, 22x, 21t, 21s, 21h, 21c, 23x,
#          22b, 22t, 22s, 22c, 30t, 32x, 31i, 31t, 31c, 35c, 3rc, 51l
# ---------------------------------------------------------------------------
DALVIK_OPCODES: dict[int, tuple[str, str, str]] = {
    0x00: ("nop", "10x", ""),
    0x01: ("move", "12x", ""),
    0x02: ("move/from16", "22x", ""),
    0x03: ("move/16", "32x", ""),
    0x04: ("move-wide", "12x", ""),
    0x05: ("move-wide/from16", "22x", ""),
    0x06: ("move-wide/16", "32x", ""),
    0x07: ("move-object", "12x", ""),
    0x08: ("move-object/from16", "22x", ""),
    0x09: ("move-object/16", "32x", ""),
    0x0A: ("move-result", "11x", ""),
    0x0B: ("move-result-wide", "11x", ""),
    0x0C: ("move-result-object", "11x", ""),
    0x0D: ("move-exception", "11x", ""),
    0x0E: ("return-void", "10x", ""),
    0x0F: ("return", "11x", ""),
    0x10: ("return-wide", "11x", ""),
    0x11: ("return-object", "11x", ""),
    0x12: ("const/4", "11n", ""),
    0x13: ("const/16", "21s", ""),
    0x14: ("const", "31i", ""),
    0x15: ("const/high16", "21h", ""),
    0x16: ("const-wide/16", "21s", ""),
    0x17: ("const-wide/32", "31i", ""),
    0x18: ("const-wide", "51l", ""),
    0x19: ("const-wide/high16", "21h", ""),
    0x1A: ("const-string", "21c", "string"),
    0x1B: ("const-string/jumbo", "31c", "string"),
    0x1C: ("const-class", "21c", "type"),
    0x1D: ("monitor-enter", "11x", ""),
    0x1E: ("monitor-exit", "11x", ""),
    0x1F: ("check-cast", "21c", "type"),
    0x20: ("instance-of", "22c", "type"),
    0x21: ("array-length", "12x", ""),
    0x22: ("new-instance", "21c", "type"),
    0x23: ("new-array", "22c", "type"),
    0x24: ("filled-new-array", "35c", "type"),
    0x25: ("filled-new-array/range", "3rc", "type"),
    0x26: ("fill-array-data", "31t", ""),
    0x27: ("throw", "11x", ""),
    0x28: ("goto", "10t", ""),
    0x29: ("goto/16", "20t", ""),
    0x2A: ("goto/32", "30t", ""),
    0x2B: ("packed-switch", "31t", ""),
    0x2C: ("sparse-switch", "31t", ""),
    0x2D: ("cmpl-float", "23x", ""),
    0x2E: ("cmpg-float", "23x", ""),
    0x2F: ("cmpl-double", "23x", ""),
    0x30: ("cmpg-double", "23x", ""),
    0x31: ("cmp-long", "23x", ""),
    0x32: ("if-eq", "22t", ""),
    0x33: ("if-ne", "22t", ""),
    0x34: ("if-lt", "22t", ""),
    0x35: ("if-ge", "22t", ""),
    0x36: ("if-gt", "22t", ""),
    0x37: ("if-le", "22t", ""),
    0x38: ("if-eqz", "21t", ""),
    0x39: ("if-nez", "21t", ""),
    0x3A: ("if-ltz", "21t", ""),
    0x3B: ("if-gez", "21t", ""),
    0x3C: ("if-gtz", "21t", ""),
    0x3D: ("if-lez", "21t", ""),
    0x44: ("aget", "23x", ""),
    0x45: ("aget-wide", "23x", ""),
    0x46: ("aget-object", "23x", ""),
    0x47: ("aget-boolean", "23x", ""),
    0x48: ("aget-byte", "23x", ""),
    0x49: ("aget-char", "23x", ""),
    0x4A: ("aget-short", "23x", ""),
    0x4B: ("aput", "23x", ""),
    0x4C: ("aput-wide", "23x", ""),
    0x4D: ("aput-object", "23x", ""),
    0x4E: ("aput-boolean", "23x", ""),
    0x4F: ("aput-byte", "23x", ""),
    0x50: ("aput-char", "23x", ""),
    0x51: ("aput-short", "23x", ""),
    0x52: ("iget", "22c", "field"),
    0x53: ("iget-wide", "22c", "field"),
    0x54: ("iget-object", "22c", "field"),
    0x55: ("iget-boolean", "22c", "field"),
    0x56: ("iget-byte", "22c", "field"),
    0x57: ("iget-char", "22c", "field"),
    0x58: ("iget-short", "22c", "field"),
    0x59: ("iput", "22c", "field"),
    0x5A: ("iput-wide", "22c", "field"),
    0x5B: ("iput-object", "22c", "field"),
    0x5C: ("iput-boolean", "22c", "field"),
    0x5D: ("iput-byte", "22c", "field"),
    0x5E: ("iput-char", "22c", "field"),
    0x5F: ("iput-short", "22c", "field"),
    0x60: ("sget", "21c", "field"),
    0x61: ("sget-wide", "21c", "field"),
    0x62: ("sget-object", "21c", "field"),
    0x63: ("sget-boolean", "21c", "field"),
    0x64: ("sget-byte", "21c", "field"),
    0x65: ("sget-char", "21c", "field"),
    0x66: ("sget-short", "21c", "field"),
    0x67: ("sput", "21c", "field"),
    0x68: ("sput-wide", "21c", "field"),
    0x69: ("sput-object", "21c", "field"),
    0x6A: ("sput-boolean", "21c", "field"),
    0x6B: ("sput-byte", "21c", "field"),
    0x6C: ("sput-char", "21c", "field"),
    0x6D: ("sput-short", "21c", "field"),
    0x6E: ("invoke-virtual", "35c", "method"),
    0x6F: ("invoke-super", "35c", "method"),
    0x70: ("invoke-direct", "35c", "method"),
    0x71: ("invoke-static", "35c", "method"),
    0x72: ("invoke-interface", "35c", "method"),
    0x74: ("invoke-virtual/range", "3rc", "method"),
    0x75: ("invoke-super/range", "3rc", "method"),
    0x76: ("invoke-direct/range", "3rc", "method"),
    0x77: ("invoke-static/range", "3rc", "method"),
    0x78: ("invoke-interface/range", "3rc", "method"),
    0x7B: ("neg-int", "12x", ""),
    0x7C: ("not-int", "12x", ""),
    0x7D: ("neg-long", "12x", ""),
    0x7E: ("not-long", "12x", ""),
    0x7F: ("neg-float", "12x", ""),
    0x80: ("neg-double", "12x", ""),
    0x81: ("int-to-long", "12x", ""),
    0x82: ("int-to-float", "12x", ""),
    0x83: ("int-to-double", "12x", ""),
    0x84: ("long-to-int", "12x", ""),
    0x85: ("long-to-float", "12x", ""),
    0x86: ("long-to-double", "12x", ""),
    0x87: ("float-to-int", "12x", ""),
    0x88: ("float-to-long", "12x", ""),
    0x89: ("float-to-double", "12x", ""),
    0x8A: ("double-to-int", "12x", ""),
    0x8B: ("double-to-long", "12x", ""),
    0x8C: ("double-to-float", "12x", ""),
    0x8D: ("int-to-byte", "12x", ""),
    0x8E: ("int-to-char", "12x", ""),
    0x8F: ("int-to-short", "12x", ""),
    0x90: ("add-int", "23x", ""),
    0x91: ("sub-int", "23x", ""),
    0x92: ("mul-int", "23x", ""),
    0x93: ("div-int", "23x", ""),
    0x94: ("rem-int", "23x", ""),
    0x95: ("and-int", "23x", ""),
    0x96: ("or-int", "23x", ""),
    0x97: ("xor-int", "23x", ""),
    0x98: ("shl-int", "23x", ""),
    0x99: ("shr-int", "23x", ""),
    0x9A: ("ushr-int", "23x", ""),
    0x9B: ("add-long", "23x", ""),
    0x9C: ("sub-long", "23x", ""),
    0x9D: ("mul-long", "23x", ""),
    0x9E: ("div-long", "23x", ""),
    0x9F: ("rem-long", "23x", ""),
    0xA0: ("and-long", "23x", ""),
    0xA1: ("or-long", "23x", ""),
    0xA2: ("xor-long", "23x", ""),
    0xA3: ("shl-long", "23x", ""),
    0xA4: ("shr-long", "23x", ""),
    0xA5: ("ushr-long", "23x", ""),
    0xA6: ("add-float", "23x", ""),
    0xA7: ("sub-float", "23x", ""),
    0xA8: ("mul-float", "23x", ""),
    0xA9: ("div-float", "23x", ""),
    0xAA: ("rem-float", "23x", ""),
    0xAB: ("add-double", "23x", ""),
    0xAC: ("sub-double", "23x", ""),
    0xAD: ("mul-double", "23x", ""),
    0xAE: ("div-double", "23x", ""),
    0xAF: ("rem-double", "23x", ""),
    0xB0: ("add-int/2addr", "12x", ""),
    0xB1: ("sub-int/2addr", "12x", ""),
    0xB2: ("mul-int/2addr", "12x", ""),
    0xB3: ("div-int/2addr", "12x", ""),
    0xB4: ("rem-int/2addr", "12x", ""),
    0xB5: ("and-int/2addr", "12x", ""),
    0xB6: ("or-int/2addr", "12x", ""),
    0xB7: ("xor-int/2addr", "12x", ""),
    0xB8: ("shl-int/2addr", "12x", ""),
    0xB9: ("shr-int/2addr", "12x", ""),
    0xBA: ("ushr-int/2addr", "12x", ""),
    0xBB: ("add-long/2addr", "12x", ""),
    0xBC: ("sub-long/2addr", "12x", ""),
    0xBD: ("mul-long/2addr", "12x", ""),
    0xBE: ("div-long/2addr", "12x", ""),
    0xBF: ("rem-long/2addr", "12x", ""),
    0xC0: ("and-long/2addr", "12x", ""),
    0xC1: ("or-long/2addr", "12x", ""),
    0xC2: ("xor-long/2addr", "12x", ""),
    0xC3: ("shl-long/2addr", "12x", ""),
    0xC4: ("shr-long/2addr", "12x", ""),
    0xC5: ("ushr-long/2addr", "12x", ""),
    0xC6: ("add-float/2addr", "12x", ""),
    0xC7: ("sub-float/2addr", "12x", ""),
    0xC8: ("mul-float/2addr", "12x", ""),
    0xC9: ("div-float/2addr", "12x", ""),
    0xCA: ("rem-float/2addr", "12x", ""),
    0xCB: ("add-double/2addr", "12x", ""),
    0xCC: ("sub-double/2addr", "12x", ""),
    0xCD: ("mul-double/2addr", "12x", ""),
    0xCE: ("div-double/2addr", "12x", ""),
    0xCF: ("rem-double/2addr", "12x", ""),
    0xD0: ("add-int/lit16", "22s", ""),
    0xD1: ("rsub-int", "22s", ""),
    0xD2: ("mul-int/lit16", "22s", ""),
    0xD3: ("div-int/lit16", "22s", ""),
    0xD4: ("rem-int/lit16", "22s", ""),
    0xD5: ("and-int/lit16", "22s", ""),
    0xD6: ("or-int/lit16", "22s", ""),
    0xD7: ("xor-int/lit16", "22s", ""),
    0xD8: ("add-int/lit8", "22b", ""),
    0xD9: ("rsub-int/lit8", "22b", ""),
    0xDA: ("mul-int/lit8", "22b", ""),
    0xDB: ("div-int/lit8", "22b", ""),
    0xDC: ("rem-int/lit8", "22b", ""),
    0xDD: ("and-int/lit8", "22b", ""),
    0xDE: ("or-int/lit8", "22b", ""),
    0xDF: ("xor-int/lit8", "22b", ""),
    0xE0: ("shl-int/lit8", "22b", ""),
    0xE1: ("shr-int/lit8", "22b", ""),
    0xE2: ("ushr-int/lit8", "22b", ""),
}

_FMT_UNITS = {
    "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1,
    "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2, "21c": 2, "23x": 2,
    "22b": 2, "22t": 2, "22s": 2, "22c": 2,
    "30t": 3, "32x": 3, "31i": 3, "31t": 3, "31c": 3, "35c": 3, "3rc": 3,
    "51l": 5,
}


def load_all_dex_bytes(path: str) -> list[tuple[str, bytes]]:
    """Return list of (dex_name, raw_bytes) from a .dex file or ALL *.dex inside an .apk."""
    if not os.path.isfile(path):
        return []
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic == b"dex\n":
        with open(path, "rb") as f:
            return [(os.path.basename(path), f.read())]
    if magic == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                dex_names = [n for n in zf.namelist() if n.endswith(".dex") and "/" not in n]
                if not dex_names:
                    dex_names = [n for n in zf.namelist() if n.endswith(".dex")]
                # Natural sort: classes.dex, classes2.dex, classes3.dex, ..., classes10.dex
                def _dex_key(name: str) -> tuple[int, str]:
                    base = os.path.basename(name)
                    if base == "classes.dex":
                        return (0, base)
                    digits = "".join(ch for ch in base if ch.isdigit())
                    return (int(digits) if digits else 999, base)

                dex_names.sort(key=_dex_key)
                return [(n, safe_zip_read(zf, n, max_bytes=64 * 1024 * 1024)) for n in dex_names[:16]]
        except Exception:
            return []
    return []


def load_dex_bytes(path: str) -> bytes | None:
    """Return primary DEX bytes from a .dex file or classes.dex inside an .apk."""
    all_dex = load_all_dex_bytes(path)
    return all_dex[0][1] if all_dex else None


_MAX_STRING_BYTES = 8 * 1024 * 1024  # total decoded string data of one DEX


class DexFile:
    """Lightweight DEX parser + Smali disassembler."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        if len(data) < 0x70 or data[:4] != b"dex\n":
            raise ValueError("Not a valid DEX file")

        (
            self.string_ids_size, self.string_ids_off,
            self.type_ids_size, self.type_ids_off,
            self.proto_ids_size, self.proto_ids_off,
            self.field_ids_size, self.field_ids_off,
            self.method_ids_size, self.method_ids_off,
            self.class_defs_size, self.class_defs_off,
        ) = struct.unpack_from("<12I", data, 0x38)

        self.strings = self._parse_strings()
        self.types = self._parse_types()
        self.protos = self._parse_protos()
        self.fields = self._parse_fields()
        self.methods = self._parse_methods()
        self.defined_methods = self._parse_class_defs()

    def _parse_strings(self) -> list[str]:
        out: list[str] = []
        d = self.data
        budget = 0
        for i in range(min(self.string_ids_size, 50000)):
            off = self.string_ids_off + i * 4
            if off + 4 > len(d):
                break
            str_off = struct.unpack_from("<I", d, off)[0]
            if str_off >= len(d):
                out.append("")
                continue
            _, p = _read_uleb128(d, str_off)
            # A single DEX string never approaches 4 KiB; without the window thousands of ids can
            # point at the same distant NUL and inflate a tiny file into gigabytes.
            end = d.find(b"\x00", p, min(len(d), p + 4096))
            if end == -1:
                end = min(len(d), p + 4096)
            if end - p > _MAX_STRING_BYTES - budget:
                raise ValueError("DEX string table exceeds the size budget")
            budget += end - p
            out.append(d[p:end].decode("utf-8", errors="replace"))
        return out

    def _parse_types(self) -> list[str]:
        out: list[str] = []
        for i in range(min(self.type_ids_size, 30000)):
            off = self.type_ids_off + i * 4
            if off + 4 > len(self.data):
                break
            sidx = struct.unpack_from("<I", self.data, off)[0]
            out.append(self.strings[sidx] if sidx < len(self.strings) else f"type_{i}")
        return out

    def _parse_protos(self) -> list[tuple[str, list[str]]]:
        out: list[tuple[str, list[str]]] = []
        for i in range(min(self.proto_ids_size, 30000)):
            off = self.proto_ids_off + i * 12
            if off + 12 > len(self.data):
                break
            _, ret_idx, params_off = struct.unpack_from("<III", self.data, off)
            ret_t = self.types[ret_idx] if ret_idx < len(self.types) else "V"
            params: list[str] = []
            if params_off and params_off + 4 <= len(self.data):
                cnt = struct.unpack_from("<I", self.data, params_off)[0]
                for j in range(min(cnt, 16)):
                    po = params_off + 4 + j * 2
                    if po + 2 > len(self.data):
                        break
                    tidx = struct.unpack_from("<H", self.data, po)[0]
                    params.append(self.types[tidx] if tidx < len(self.types) else "Ljava/lang/Object;")
            out.append((ret_t, params))
        return out

    def _parse_fields(self) -> list[str]:
        out: list[str] = []
        for i in range(min(self.field_ids_size, 40000)):
            off = self.field_ids_off + i * 8
            if off + 8 > len(self.data):
                break
            cidx, tidx, nidx = struct.unpack_from("<HHI", self.data, off)
            cls = self.types[cidx] if cidx < len(self.types) else "?"
            typ = self.types[tidx] if tidx < len(self.types) else "?"
            name = self.strings[nidx] if nidx < len(self.strings) else "?"
            out.append(f"{cls}->{name}:{typ}")
        return out

    def _parse_methods(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for i in range(min(self.method_ids_size, 50000)):
            off = self.method_ids_off + i * 8
            if off + 8 > len(self.data):
                break
            cidx, pidx, nidx = struct.unpack_from("<HHI", self.data, off)
            cls = self.types[cidx] if cidx < len(self.types) else "?"
            ret_t, params = self.protos[pidx] if pidx < len(self.protos) else ("V", [])
            name = self.strings[nidx] if nidx < len(self.strings) else "?"
            sig = f"{cls}->{name}({''.join(params)}){ret_t}"
            short_cls = cls[1:-1].replace("/", ".") if cls.startswith("L") and cls.endswith(";") else cls
            out.append(
                {
                    "class_desc": cls,
                    "class_name": short_cls,
                    "name": name,
                    "ret_type": ret_t,
                    "params": params,
                    "smali_sig": sig,
                    "display_name": f"{short_cls.rsplit('.', 1)[-1]}.{name}",
                }
            )
        return out

    def _parse_class_defs(self) -> list[dict[str, Any]]:
        defined: list[dict[str, Any]] = []
        for i in range(min(self.class_defs_size, 10000)):
            off = self.class_defs_off + i * 32
            if off + 32 > len(self.data):
                break
            cidx, _access, _super, _ifaces, _src, _ann, class_data_off, _sval = struct.unpack_from("<8I", self.data, off)
            if not class_data_off or class_data_off >= len(self.data):
                continue
            p = class_data_off
            sfields, p = _read_uleb128(self.data, p)
            ifields, p = _read_uleb128(self.data, p)
            dmethods, p = _read_uleb128(self.data, p)
            vmethods, p = _read_uleb128(self.data, p)
            # Every entry consumes at least one byte, so the counts can never exceed the remaining input.
            if sfields + ifields + dmethods + vmethods > len(self.data) - p:
                raise ValueError("DEX class data counts exceed the file size")
            # Skip encoded_field arrays
            for _ in range(sfields + ifields):
                _, p = _read_uleb128(self.data, p)
                _, p = _read_uleb128(self.data, p)
            # Parse direct & virtual methods
            for count in (dmethods, vmethods):
                mid = 0
                for _ in range(count):
                    diff, p = _read_uleb128(self.data, p)
                    access_flags, p = _read_uleb128(self.data, p)
                    code_off, p = _read_uleb128(self.data, p)
                    mid += diff
                    if code_off and code_off + 16 <= len(self.data) and mid < len(self.methods):
                        regs_size, ins_size, _outs, _tries, _dbg, insns_size = struct.unpack_from("<HHHHII", self.data, code_off)
                        insns_off = code_off + 16
                        if insns_size > 0 and insns_off + insns_size * 2 <= len(self.data):
                            m = self.methods[mid]
                            defined.append(
                                {
                                    "method_idx": mid,
                                    "address": f"0x{insns_off:x}",
                                    "addr_int": insns_off,
                                    "name": m["display_name"],
                                    "full_name": f"{m['class_name']}.{m['name']}",
                                    "smali_sig": m["smali_sig"],
                                    "ret_type": m["ret_type"],
                                    "params": m["params"],
                                    "access_flags": access_flags,
                                    "regs_size": regs_size,
                                    "ins_size": ins_size,
                                    "insns_off": insns_off,
                                    "insns_size": insns_size,
                                }
                            )
            if len(defined) >= 50000:
                break
        return defined

    def _resolve_ref(self, ref_kind: str, idx: int) -> str:
        if ref_kind == "string":
            if 0 <= idx < len(self.strings):
                s = self.strings[idx].replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
                return f'"{s[:96]}"'
            return f"string@{idx}"
        if ref_kind == "type":
            return self.types[idx] if 0 <= idx < len(self.types) else f"type@{idx}"
        if ref_kind == "field":
            return self.fields[idx] if 0 <= idx < len(self.fields) else f"field@{idx}"
        if ref_kind == "method":
            return self.methods[idx]["smali_sig"] if 0 <= idx < len(self.methods) else f"method@{idx}"
        return f"0x{idx:x}"

    def disassemble_method(self, method_info: dict[str, Any], max_insns: int = 300) -> list[dict[str, Any]]:
        """Disassemble a DEX method's code_item into Smali instruction dicts."""
        base_off = method_info["insns_off"]
        n_units = method_info["insns_size"]
        d = self.data
        units = struct.unpack_from(f"<{n_units}H", d, base_off)
        insns: list[dict[str, Any]] = []
        pc = 0

        while pc < n_units and len(insns) < max_insns:
            u0 = units[pc]
            op = u0 & 0xFF
            hi = (u0 >> 8) & 0xFF

            # Skip Dalvik pseudo-instruction payload tables (packed-switch/sparse-switch/fill-array-data)
            if op == 0x00 and hi in (0x01, 0x02, 0x03):
                if hi == 0x01 and pc + 1 < n_units:
                    sz = units[pc + 1]
                    pc += 4 + sz * 2
                    continue
                if hi == 0x02 and pc + 1 < n_units:
                    sz = units[pc + 1]
                    pc += 2 + sz * 4
                    continue
                if hi == 0x03 and pc + 3 < n_units:
                    ew = units[pc + 1]
                    cnt = units[pc + 2] | (units[pc + 3] << 16)
                    pc += 4 + (cnt * ew + 1) // 2
                    continue

            mnem, fmt, ref_kind = DALVIK_OPCODES.get(op, (f"op_0x{op:02x}", "10x", ""))
            sz_units = _FMT_UNITS.get(fmt, 1)
            if pc + sz_units > n_units:
                break

            raw_bytes = d[base_off + pc * 2 : base_off + (pc + sz_units) * 2]
            addr_int = base_off + pc * 2
            next_addr = base_off + (pc + sz_units) * 2
            op_str = ""
            target_addr: int | None = None

            if fmt == "10x":
                op_str = ""
            elif fmt == "12x":
                op_str = f"v{hi & 0xF}, v{(hi >> 4) & 0xF}"
            elif fmt == "11n":
                imm = (hi >> 4) & 0xF
                if imm >= 8:
                    imm -= 16
                op_str = f"v{hi & 0xF}, 0x{imm:x}" if imm >= 0 else f"v{hi & 0xF}, {imm}"
            elif fmt == "11x":
                op_str = f"v{hi}"
            elif fmt == "10t":
                delta = _s8(hi)
                target_addr = base_off + (pc + delta) * 2
                op_str = f":goto_{target_addr:x}"
            elif fmt == "20t":
                delta = _s16(units[pc + 1])
                target_addr = base_off + (pc + delta) * 2
                op_str = f":goto_{target_addr:x}"
            elif fmt == "30t":
                delta = _s32(units[pc + 1] | (units[pc + 2] << 16))
                target_addr = base_off + (pc + delta) * 2
                op_str = f":goto_{target_addr:x}"
            elif fmt == "22x":
                op_str = f"v{hi}, v{units[pc + 1]}"
            elif fmt == "32x":
                op_str = f"v{units[pc + 1]}, v{units[pc + 2]}"
            elif fmt == "21s":
                op_str = f"v{hi}, 0x{_s16(units[pc + 1]):x}"
            elif fmt == "21h":
                op_str = f"v{hi}, 0x{units[pc + 1]:x}0000"
            elif fmt == "31i":
                imm = _s32(units[pc + 1] | (units[pc + 2] << 16))
                op_str = f"v{hi}, 0x{imm:x}"
            elif fmt == "51l":
                imm = units[pc + 1] | (units[pc + 2] << 16) | (units[pc + 3] << 32) | (units[pc + 4] << 48)
                op_str = f"v{hi}, 0x{imm:x}L"
            elif fmt == "21c":
                op_str = f"v{hi}, {self._resolve_ref(ref_kind, units[pc + 1])}"
            elif fmt == "31c":
                idx = units[pc + 1] | (units[pc + 2] << 16)
                op_str = f"v{hi}, {self._resolve_ref(ref_kind, idx)}"
            elif fmt == "22c":
                op_str = f"v{hi & 0xF}, v{(hi >> 4) & 0xF}, {self._resolve_ref(ref_kind, units[pc + 1])}"
            elif fmt == "23x":
                u1 = units[pc + 1]
                op_str = f"v{hi}, v{u1 & 0xFF}, v{(u1 >> 8) & 0xFF}"
            elif fmt == "22b":
                u1 = units[pc + 1]
                op_str = f"v{hi}, v{u1 & 0xFF}, 0x{_s8((u1 >> 8) & 0xFF):x}"
            elif fmt == "22s":
                op_str = f"v{hi & 0xF}, v{(hi >> 4) & 0xF}, 0x{_s16(units[pc + 1]):x}"
            elif fmt == "21t":
                delta = _s16(units[pc + 1])
                target_addr = base_off + (pc + delta) * 2
                op_str = f"v{hi}, :cond_{target_addr:x}"
            elif fmt == "22t":
                delta = _s16(units[pc + 1])
                target_addr = base_off + (pc + delta) * 2
                op_str = f"v{hi & 0xF}, v{(hi >> 4) & 0xF}, :cond_{target_addr:x}"
            elif fmt == "31t":
                delta = _s32(units[pc + 1] | (units[pc + 2] << 16))
                op_str = f"v{hi}, :data_{base_off + (pc + delta) * 2:x}"
            elif fmt == "35c":
                cnt = (hi >> 4) & 0xF
                g = hi & 0xF
                idx = units[pc + 1]
                u2 = units[pc + 2]
                regs_all = [u2 & 0xF, (u2 >> 4) & 0xF, (u2 >> 8) & 0xF, (u2 >> 12) & 0xF, g]
                rlist = ", ".join(f"v{r}" for r in regs_all[:cnt])
                op_str = f"{{{rlist}}}, {self._resolve_ref(ref_kind, idx)}"
            elif fmt == "3rc":
                cnt = hi
                idx = units[pc + 1]
                start_r = units[pc + 2]
                end_r = start_r + max(0, cnt - 1)
                op_str = f"{{v{start_r} .. v{end_r}}}, {self._resolve_ref(ref_kind, idx)}"

            # Classify control flow kind
            if mnem.startswith("return") or mnem == "throw":
                kind = "ret"
            elif mnem.startswith("invoke"):
                kind = "call"
            elif mnem.startswith("goto"):
                kind = "uncond_jmp"
            elif mnem.startswith("if-"):
                kind = "cond_jmp"
            else:
                kind = "normal"

            insns.append(
                {
                    "address": f"0x{addr_int:08x}",
                    "addr_int": addr_int,
                    "next_addr": next_addr,
                    "bytes": raw_bytes.hex(" "),
                    "mnemonic": mnem,
                    "op_str": op_str,
                    "kind": kind,
                    "target": f"0x{target_addr:x}" if target_addr is not None else None,
                    "target_int": target_addr,
                }
            )
            pc += sz_units

        return insns


# ---------------------------------------------------------------------------
# Public Entry Points (used by inspector.py, cfg.py, decompiler.py)
# ---------------------------------------------------------------------------
def _load_multi_dex(path: str) -> list[tuple[int, str, DexFile]]:
    from sandanalyze.cache import DEX_PARSE_CACHE, file_fingerprint

    fp = file_fingerprint(path)

    def _build() -> list[tuple[int, str, DexFile]]:
        out: list[tuple[int, str, DexFile]] = []
        for idx, (dname, raw) in enumerate(load_all_dex_bytes(path)):
            try:
                dex = DexFile(raw)
                for m in dex.defined_methods:
                    uid = (idx << 28) | m["insns_off"]
                    m["dex_index"] = idx
                    m["dex_name"] = dname
                    m["addr_int"] = uid
                    m["address"] = f"0x{uid:x}"
                out.append((idx, dname, dex))
            except Exception:
                continue
        return out

    return DEX_PARSE_CACHE.get_or_compute(("multi_dex", fp), _build)


def disassemble_dex_preview(path: str, max_instructions: int = 80) -> list[dict[str, str]]:
    """Return Smali disassembly rows across all DEX files for Inspector -> Disasm."""
    dex_list = _load_multi_dex(path)
    if not dex_list:
        return []
    rows: list[dict[str, str]] = []
    all_methods = [(dex, m) for _, _, dex in dex_list for m in dex.defined_methods]
    ordered = sorted(
        all_methods,
        key=lambda dm: (1 if dm[1]["full_name"].startswith(("android.", "androidx.", "kotlin.", "java.")) else 0, -dm[1]["insns_size"]),
    )
    for dex, m in ordered:
        if len(rows) >= max_instructions:
            break
        rows.append(
            {
                "address": m["address"],
                "bytes": m.get("dex_name", ""),
                "mnemonic": ".method",
                "op_str": m["smali_sig"],
            }
        )
        for ins in dex.disassemble_method(m, max_insns=max_instructions - len(rows)):
            rows.append(
                {
                    "address": ins["address"],
                    "bytes": ins["bytes"],
                    "mnemonic": ins["mnemonic"],
                    "op_str": ins["op_str"],
                }
            )
    return rows[:max_instructions]


def search_dex_strings_in_methods(path: str, query: str, max_results: int = 80) -> list[dict[str, Any]]:
    """Fast scan across all DEX files to find which methods reference a string via const-string(/jumbo)."""
    q = (query or "").strip().lower()
    if not q:
        return []
    dex_list = _load_multi_dex(path)
    if not dex_list:
        return []

    results: list[dict[str, Any]] = []
    for _didx, dname, dex in dex_list:
        # 1. Find all string_ids matching query
        matched_sids: dict[int, str] = {}
        for sid, s in enumerate(dex.strings):
            if q in s.lower():
                matched_sids[sid] = s
        if not matched_sids:
            continue

        # 2. Fast linear scan of each method's 16-bit code units for const-string (0x1a) / const-string/jumbo (0x1b)
        data = dex.data
        for m in dex.defined_methods:
            off = m["insns_off"]
            end = off + m["insns_size"] * 2
            pos = off
            found_str = None
            while pos + 2 <= end:
                unit = struct.unpack_from("<H", data, pos)[0]
                op = unit & 0xFF
                if op == 0x1A and pos + 4 <= end:  # const-string vAA, string@BBBB
                    sid = struct.unpack_from("<H", data, pos + 2)[0]
                    if sid in matched_sids:
                        found_str = matched_sids[sid]
                        break
                    pos += 4
                elif op == 0x1B and pos + 6 <= end:  # const-string/jumbo vAA, string@BBBBBBBB
                    sid = struct.unpack_from("<I", data, pos + 2)[0]
                    if sid in matched_sids:
                        found_str = matched_sids[sid]
                        break
                    pos += 6
                else:
                    # Step by opcode instruction width (fallback 2 bytes)
                    spec = DALVIK_OPCODES.get(op)
                    fmt = spec[1] if spec else "10x"
                    step = 2
                    if fmt.startswith("2"):
                        step = 4
                    elif fmt.startswith("3"):
                        step = 6
                    elif fmt.startswith("5"):
                        step = 10
                    pos += step
            if found_str is not None:
                results.append(
                    {
                        "address": m["address"],
                        "name": m["full_name"],
                        "dex": dname,
                        "match": found_str[:140],
                    }
                )
                if len(results) >= max_results:
                    return results
    return results


def _get_apk_manifest_package(path: str) -> str:
    """Fast helper to read the AndroidManifest.xml package name for prioritizing app methods."""
    try:
        with open(path, "rb") as f:
            if f.read(4) != b"PK\x03\x04":
                return ""
        with zipfile.ZipFile(path, "r") as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                return ""
            from sandanalyze.apk_decompiler import decode_axml
            import re as _re
            xml = decode_axml(zf.read("AndroidManifest.xml"))
            m = _re.search(r'\bpackage="([^"]+)"', xml)
            return m.group(1) if m else ""
    except Exception:
        return ""


def analyze_dex_cfg(
    path: str,
    target_addr: int | None = None,
    _preloaded: tuple[list[tuple[int, str, DexFile]], list[tuple[DexFile, dict[str, Any]]], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Build an IDA-style Dalvik Smali Control Flow Graph across all DEX files in an APK."""
    if _preloaded is not None:
        dex_list, all_pairs, functions = _preloaded
    else:
        dex_list = _load_multi_dex(path)
        if not dex_list:
            return {"arch": "Dalvik/Smali", "functions": [], "blocks": [], "edges": [], "block_count": 0, "edge_count": 0}

        app_pkg = _get_apk_manifest_package(path)
        app_pkg_prefix = f"{app_pkg}." if app_pkg else ""
        pkg_parts = app_pkg.split(".") if app_pkg else []
        vendor_prefix = f"{pkg_parts[0]}.{pkg_parts[1]}." if len(pkg_parts) >= 2 and pkg_parts[0] not in ("com", "org", "net", "io") or (len(pkg_parts) >= 2 and pkg_parts[1] not in ("google", "android", "facebook", "microsoft")) else ""

        all_pairs = [(dex, m) for _, _, dex in dex_list for m in dex.defined_methods]
        all_pairs.sort(
            key=lambda dm: (
                0 if (app_pkg_prefix and dm[1]["full_name"].startswith(app_pkg_prefix)) else (
                    0 if (vendor_prefix and dm[1]["full_name"].startswith(vendor_prefix)) else (
                        2 if dm[1]["full_name"].startswith(("android.", "androidx.", "kotlin.", "kotlinx.", "java.", "com.google.")) else 1
                    )
                ),
                dm[1]["full_name"],
            )
        )
        functions = [
            {
                "address": m["address"],
                "name": m["full_name"],
                "short_name": m["name"],
                "full_name": m["full_name"],
                "dex": m.get("dex_name", "classes.dex"),
            }
            for _, m in all_pairs[:50000]
        ]
    if not all_pairs:
        return {"arch": "Dalvik/Smali", "functions": [], "blocks": [], "edges": [], "block_count": 0, "edge_count": 0}

    dex, active = next(((d, m) for d, m in all_pairs if target_addr is not None and m["addr_int"] == target_addr), all_pairs[0])
    insns = dex.disassemble_method(active, max_insns=250)
    if not insns:
        return {"arch": "Dalvik/Smali", "active_function": {"address": active["address"], "name": active["name"]}, "functions": functions, "blocks": [], "edges": [], "block_count": 0, "edge_count": 0}

    by_addr = {i["addr_int"]: i for i in insns}
    start_a = insns[0]["addr_int"]
    leaders: set[int] = {start_a}
    for ins in insns:
        if ins["kind"] in ("cond_jmp", "uncond_jmp"):
            if ins["target_int"] in by_addr:
                leaders.add(ins["target_int"])
            if ins["next_addr"] in by_addr:
                leaders.add(ins["next_addr"])
        elif ins["kind"] == "ret":
            if ins["next_addr"] in by_addr:
                leaders.add(ins["next_addr"])

    sorted_leaders = sorted(leaders)
    blocks_map: dict[int, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []

    for leader in sorted_leaders:
        blk_insns: list[dict[str, Any]] = []
        cur = leader
        while cur in by_addr:
            if cur != leader and cur in leaders:
                break
            ins = by_addr[cur]
            blk_insns.append(ins)
            if ins["kind"] in ("ret", "uncond_jmp", "cond_jmp"):
                break
            cur = ins["next_addr"]
        if not blk_insns:
            continue
        blocks_map[leader] = {
            "id": f"blk_{leader:x}",
            "address": f"0x{leader:x}",
            "addr_int": leader,
            "is_entry": leader == start_a,
            "instructions": [
                {"address": i["address"], "mnemonic": i["mnemonic"], "op_str": i["op_str"], "kind": i["kind"], "target": i["target"]}
                for i in blk_insns
            ],
            "width": 460,
            "height": 34 + len(blk_insns) * 18,
            "x": 0,
            "y": 0,
        }
        last = blk_insns[-1]
        if last["kind"] == "uncond_jmp" and last["target_int"] in leaders:
            edges.append({"from": f"blk_{leader:x}", "to": f"blk_{last['target_int']:x}", "type": "unconditional"})
        elif last["kind"] == "cond_jmp":
            if last["target_int"] in leaders:
                edges.append({"from": f"blk_{leader:x}", "to": f"blk_{last['target_int']:x}", "type": "true"})
            if last["next_addr"] in leaders:
                edges.append({"from": f"blk_{leader:x}", "to": f"blk_{last['next_addr']:x}", "type": "false"})
        elif last["kind"] != "ret" and last["next_addr"] in leaders:
            edges.append({"from": f"blk_{leader:x}", "to": f"blk_{last['next_addr']:x}", "type": "unconditional"})

    # Simple BFS layered layout
    adj: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        adj[e["from"]].append(e["to"])
    layers: dict[str, int] = {f"blk_{start_a:x}": 0}
    q: deque[str] = deque([f"blk_{start_a:x}"])
    while q:
        u = q.popleft()
        for v in adj[u]:
            if v not in layers:
                layers[v] = layers[u] + 1
                q.append(v)
    for b in blocks_map.values():
        if b["id"] not in layers:
            layers[b["id"]] = max(layers.values(), default=0) + 1

    by_layer: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for b in blocks_map.values():
        by_layer[layers[b["id"]]].append(b)

    cur_y = 24
    for lv in sorted(by_layer):
        row = sorted(by_layer[lv], key=lambda b: b["addr_int"])
        row_w = sum(b["width"] for b in row) + max(0, len(row) - 1) * 34
        cur_x = max(24, int((920 - row_w) / 2))
        max_h = 0
        for b in row:
            b["x"] = cur_x
            b["y"] = cur_y
            cur_x += b["width"] + 34
            max_h = max(max_h, b["height"])
        cur_y += max_h + 52

    blocks = sorted(blocks_map.values(), key=lambda b: (b["y"], b["x"]))
    return {
        "arch": "Dalvik/Smali",
        "active_function": {"address": active["address"], "name": active["name"]},
        "functions": functions,
        "blocks": blocks,
        "edges": edges,
        "block_count": len(blocks),
        "edge_count": len(edges),
    }


def decompile_dex_method(
    path: str,
    target_addr: int | None = None,
    custom_names: dict[str, str] | None = None,
    _preloaded: tuple[list[tuple[int, str, DexFile]], list[tuple[DexFile, dict[str, Any]]], list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Lift a DEX/APK method from Dalvik bytecode into Java-like Pseudo-Code."""
    cfg = analyze_dex_cfg(path, target_addr=target_addr, _preloaded=_preloaded)
    renames = {k.lower(): v for k, v in (custom_names or {}).items()}
    for f in cfg.get("functions", []):
        if f["address"].lower() in renames:
            f["name"] = renames[f["address"].lower()]
    active_fn = cfg.get("active_function") or {"address": "0x0", "name": "method"}
    if active_fn["address"].lower() in renames:
        active_fn["name"] = renames[active_fn["address"].lower()]

    dex_list = _preloaded[0] if _preloaded is not None else _load_multi_dex(path)
    m_meta = next(
        (m for _, _, d in dex_list for m in d.defined_methods if m["address"].lower() == active_fn["address"].lower()),
        None,
    )
    # Build exact smali_sig -> (address, full_name) lookup across all DEXes for clickable call/super() jumps
    sig_to_target: dict[str, dict[str, str]] = {}
    for _, _, d in dex_list:
        for dm in d.defined_methods:
            sig = dm.get("smali_sig")
            if sig and sig not in sig_to_target:
                sig_to_target[sig] = {"address": dm["address"], "name": dm["full_name"]}
    call_targets: dict[str, dict[str, str]] = {}

    from sandanalyze.apk_decompiler import _JAVA_CAST_OPS, _expand_dalvik_regs, _structure_java_body

    ret_java = _pretty_type(m_meta["ret_type"]) if m_meta else "void"
    params_java = ", ".join(f"{_pretty_type(pt)} arg{i}" for i, pt in enumerate(m_meta["params"])) if m_meta else ""

    # Map Dalvik parameter registers (last `ins_size` registers are `this` + arg0..argN)
    reg_alias: dict[str, str] = {}
    if m_meta:
        is_static = bool(m_meta.get("access_flags", 0) & 0x0008)
        m_short = m_meta["name"].rsplit(".", 1)[-1]
        cur_r = max(0, m_meta["regs_size"] - m_meta["ins_size"])
        if not is_static and m_short != "<clinit>":
            reg_alias[f"v{cur_r}"] = "this"
            cur_r += 1
        for i, pt in enumerate(m_meta["params"]):
            reg_alias[f"v{cur_r}"] = f"arg{i}"
            cur_r += 2 if pt in ("J", "D") else 1

    if_map = {
        "if-eq": "==", "if-ne": "!=", "if-lt": "<", "if-ge": ">=", "if-gt": ">", "if-le": "<=",
        "if-eqz": "== 0", "if-nez": "!= 0", "if-ltz": "< 0", "if-gez": ">= 0", "if-gtz": "> 0", "if-lez": "<= 0",
    }
    bin_map = {
        "add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%",
        "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>",
    }

    blocks = sorted(cfg.get("blocks", []), key=lambda b: int(b["address"], 16))
    blk_id_to_addr = {b["id"].lower(): b["address"].lower() for b in blocks}
    jumped: set[str] = set()
    for e in cfg.get("edges", []):
        dst_a = blk_id_to_addr.get(e["to"].lower(), e["to"].lower())
        jumped.add(dst_a)
    for blk in blocks:
        for ins in blk.get("instructions", []):
            tgt = (ins.get("target") or "").lower()
            if tgt.startswith("0x"):
                jumped.add(tgt)

    body: list[str] = []
    asm_lines: list[dict[str, str]] = []
    const_expr: dict[str, str] = {}
    pending_new: dict[str, str] = {}
    last_invoke_result = ""

    def rname(r: str) -> str:
        r = r.strip()
        return reg_alias.get(r, r)

    def rval(r: str) -> str:
        r = r.strip()
        if r in const_expr:
            return const_expr[r]
        return reg_alias.get(r, r)

    def invalidate(r: str) -> None:
        const_expr.pop(r.strip(), None)

    for blk in blocks:
        ba = blk["address"].lower()
        if not blk.get("is_entry") and ba in jumped:
            const_expr.clear()
            body.append(f"loc_{ba.replace('0x', '')}:")
        insns = blk.get("instructions", [])
        for idx, ins in enumerate(insns):
            asm_lines.append({"address": ins["address"], "mnemonic": ins["mnemonic"], "op_str": ins["op_str"], "kind": ins["kind"]})
            m = ins["mnemonic"]
            op_s = ins["op_str"]

            if m == "nop":
                continue
            if m == "return-void":
                body.append("  return;")
            elif m.startswith("return"):
                rv = rval(op_s)
                if m_meta:
                    if rv == "0" and m_meta["ret_type"].startswith(("L", "[")):
                        rv = "null"
                    elif m_meta["ret_type"] == "Z":
                        rv = "false" if rv == "0" else ("true" if rv in ("1", "0x1") else rv)
                body.append(f"  return {rv};")
            elif m == "throw":
                body.append(f"  throw {rval(op_s)};")
            elif m.startswith("goto"):
                lbl = f"loc_{ins['target'].replace('0x', '')}" if ins.get("target") else op_s
                body.append(f"  goto {lbl};")
            elif m in if_map:
                parts = [p.strip() for p in op_s.split(",")]
                lbl = f"loc_{ins['target'].replace('0x', '')}" if ins.get("target") else parts[-1]
                if len(parts) == 3:
                    body.append(f"  if ({rval(parts[0])} {if_map[m]} {rval(parts[1])}) goto {lbl};")
                else:
                    body.append(f"  if ({rval(parts[0])} {if_map[m]}) goto {lbl};")
            elif m.startswith("const"):
                import re as _re
                dst, _, val = op_s.partition(",")
                dk = dst.strip()
                raw_v = val.strip()
                if m == "const-class":
                    v = f"{_pretty_type(raw_v)}.class"
                elif _re.match(r"^-?0x[0-9a-fA-F]+$", raw_v) and -256 <= int(raw_v, 16) <= 255:
                    v = str(int(raw_v, 16))
                else:
                    v = raw_v
                const_expr[dk] = v
                next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
                next_op = next_ins["mnemonic"] if next_ins else ""
                next_ops = next_ins["op_str"] if next_ins else ""
                next_uses = bool(_re.search(rf"\b{_re.escape(dk)}\b", next_ops))
                later_uses = any(_re.search(rf"\b{_re.escape(dk)}\b", x["op_str"]) for x in insns[idx + 2 : idx + 10])
                single_use = next_uses and not later_uses and next_op.startswith(("invoke", "sput", "iput", "aput", "return", "if-", "new-array"))
                if not single_use:
                    body.append(f"  {rname(dk)} = {v};")
            elif m == "new-instance":
                dst, _, typ = op_s.partition(",")
                invalidate(dst)
                pending_new[dst.strip()] = _pretty_type(typ.strip())
            elif m == "new-array":
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    arr_t = _pretty_type(parts[2]).removesuffix("[]")
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} = new {arr_t}[{rval(parts[1])}];")
            elif m == "array-length":
                dst, _, arr = op_s.partition(",")
                invalidate(dst)
                body.append(f"  {rname(dst)} = {rval(arr)}.length;")
            elif m == "check-cast":
                dst, _, typ = op_s.partition(",")
                dk = dst.strip()
                sv = rval(dk)
                invalidate(dk)
                body.append(f"  {rname(dk)} = ({_pretty_type(typ.strip())}) {sv};")
            elif m == "instance-of":
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} = ({rval(parts[1])} instanceof {_pretty_type(parts[2])});")
            elif m.startswith("move-result"):
                dk = op_s.strip()
                invalidate(dk)
                if last_invoke_result:
                    next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
                    if next_ins and next_ins["mnemonic"].startswith(("return", "throw")) and next_ins["op_str"].strip() == dk:
                        const_expr[dk] = last_invoke_result
                    else:
                        body.append(f"  {rname(dk)} = {last_invoke_result};")
                    last_invoke_result = ""
            elif m == "move-exception":
                dk = op_s.strip()
                invalidate(dk)
                body.append(f"  {rname(dk)} = caughtException;")
            elif m.startswith("move"):
                dst, _, src = op_s.partition(",")
                sv = rval(src)
                invalidate(dst)
                body.append(f"  {rname(dst)} = {sv};")
            elif m.startswith("iget"):
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    fname = parts[2].split("->")[-1].split(":")[0]
                    ov = rval(parts[1])
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} = {ov}.{fname};")
            elif m.startswith("iput"):
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    fname = parts[2].split("->")[-1].split(":")[0]
                    body.append(f"  {rval(parts[1])}.{fname} = {rval(parts[0])};")
            elif m.startswith("sget"):
                dst, _, fld = op_s.partition(",")
                cls_f = fld.strip().split("->")
                cname = _pretty_type(cls_f[0]) if len(cls_f) > 1 else ""
                fname = cls_f[-1].split(":")[0]
                invalidate(dst)
                body.append(f"  {rname(dst)} = {cname}.{fname};")
            elif m.startswith("sput"):
                src, _, fld = op_s.partition(",")
                cls_f = fld.strip().split("->")
                cname = _pretty_type(cls_f[0]) if len(cls_f) > 1 else ""
                fname = cls_f[-1].split(":")[0]
                body.append(f"  {cname}.{fname} = {rval(src)};")
            elif m.startswith("aget"):
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    av, iv = rval(parts[1]), rval(parts[2])
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} = {av}[{iv}];")
            elif m.startswith("aput"):
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    body.append(f"  {rval(parts[1])}[{rval(parts[2])}] = {rval(parts[0])};")
            elif m.startswith("invoke"):
                brace_end = op_s.find("}")
                regs_part = op_s[1:brace_end].strip() if op_s.startswith("{") and brace_end != -1 else ""
                sig_part = op_s[brace_end + 1 :].lstrip(", ").strip() if brace_end != -1 else op_s
                cls_m = sig_part.split("->")
                cname = _pretty_type(cls_m[0]) if len(cls_m) > 1 else ""
                mname = cls_m[-1].split("(")[0]
                raw_args = _expand_dalvik_regs(regs_part)

                target_info = sig_to_target.get(sig_part)

                if mname == "<init>" and raw_args:
                    obj_reg = raw_args[0]
                    ctor_args = ", ".join(rval(a) for a in raw_args[1:])
                    if obj_reg in pending_new:
                        cls_new = pending_new.pop(obj_reg)
                        invalidate(obj_reg)
                        if target_info:
                            call_targets[cls_new] = target_info
                        expr = f"new {cls_new}({ctor_args})"
                        next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
                        if next_ins and next_ins["mnemonic"] in ("throw", "return-object") and next_ins["op_str"].strip() == obj_reg:
                            const_expr[obj_reg] = expr
                        else:
                            body.append(f"  {rname(obj_reg)} = {expr};")
                    elif rname(obj_reg) == "this":
                        if target_info:
                            call_targets["super"] = target_info
                            body.append(f"  super({ctor_args}); // -> {target_info['name']}")
                        else:
                            body.append(f"  super({ctor_args});")
                    else:
                        invalidate(obj_reg)
                        if target_info:
                            call_targets[cname] = target_info
                        body.append(f"  {rname(obj_reg)} = new {cname}({ctor_args});")
                    continue

                if target_info:
                    call_targets[mname] = target_info
                    if cname:
                        call_targets[f"{cname}.{mname}"] = target_info

                if m.startswith("invoke-static"):
                    call_expr = f"{cname}.{mname}({', '.join(rval(a) for a in raw_args)})"
                elif raw_args:
                    call_expr = f"{rval(raw_args[0])}.{mname}({', '.join(rval(a) for a in raw_args[1:])})"
                else:
                    call_expr = f"{cname}.{mname}()"

                next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
                if next_op.startswith("move-result"):
                    last_invoke_result = call_expr
                else:
                    body.append(f"  {call_expr};")
            elif m in _JAVA_CAST_OPS:
                dst, _, src = op_s.partition(",")
                sv = rval(src)
                invalidate(dst)
                body.append(f"  {rname(dst)} = ({_JAVA_CAST_OPS[m]}) {sv};")
            elif m.startswith(("cmp-", "cmpl-", "cmpg-")):
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    av, bv = rval(parts[1]), rval(parts[2])
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} = ({av} == {bv}) ? 0 : (({av} < {bv}) ? -1 : 1);")
            elif m.startswith("neg-"):
                dst, _, src = op_s.partition(",")
                sv = rval(src)
                invalidate(dst)
                body.append(f"  {rname(dst)} = -{sv};")
            elif m.startswith("not-"):
                dst, _, src = op_s.partition(",")
                sv = rval(src)
                invalidate(dst)
                body.append(f"  {rname(dst)} = ~{sv};")
            elif m == "monitor-enter":
                body.append(f"  // monitor-enter ({rval(op_s)})")
            elif m == "monitor-exit":
                body.append(f"  // monitor-exit ({rval(op_s)})")
            elif m in ("packed-switch", "sparse-switch"):
                body.append(f"  // switch ({rval(op_s.split(',')[0])})")
            elif m == "fill-array-data":
                body.append(f"  // fill-array-data({rval(op_s.split(',')[0])})")
            elif any(m.startswith(k + "-") for k in bin_map):
                op_key = m.split("-", 1)[0]
                sym = bin_map[op_key]
                parts = [p.strip() for p in op_s.split(",")]
                if len(parts) == 3:
                    av, bv = rval(parts[1]), rval(parts[2])
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} = {av} {sym} {bv};")
                elif len(parts) == 2:
                    bv = rval(parts[1])
                    invalidate(parts[0])
                    body.append(f"  {rname(parts[0])} {sym}= {bv};")
            else:
                body.append(f'  __asm("{m} {op_s}"); // {ins["address"]}')

    body, surviving_labels = _structure_java_body(body, label_prefix="loc_")
    header = [
        f"// Dalvik Method: {m_meta['smali_sig'] if m_meta else active_fn['name']}",
        f"// Offset: {active_fn['address']} | Blocks: {len(blocks)} | Smali insns: {len(asm_lines)}",
        f"{ret_java} {active_fn['name']}({params_java}) {{",
    ]
    pseudo_code = "\n".join(header + (body or ["  // empty method"]) + ["}"])

    return {
        "arch": "Dalvik/Smali",
        "bits": 32,
        "calling_convention": "dalvik",
        "active_function": active_fn,
        "functions": cfg.get("functions", []),
        "labels": surviving_labels,
        "call_targets": call_targets,
        "block_count": len(blocks),
        "instruction_count": len(asm_lines),
        "pseudo_code": pseudo_code,
        "assembly": asm_lines,
    }


# ---------------------------------------------------------------------------
# Interactive Dalvik / Smali QDB Shell (for pure DEX/APK files in QDB mode)
# ---------------------------------------------------------------------------
def run_dalvik_qdb(path: str) -> int:
    """Run an interactive QDB-compatible Dalvik/Smali stepping debugger on an APK/DEX."""
    dex_list = _load_multi_dex(path)
    if not dex_list:
        print("[!] No DEX bytecode found in file.", flush=True)
        return 1

    all_pairs = [(dex, m) for _, _, dex in dex_list for m in dex.defined_methods]
    all_pairs.sort(
        key=lambda dm: (1 if dm[1]["full_name"].startswith(("android.", "androidx.", "kotlin.", "java.")) else 0, dm[1]["addr_int"])
    )
    if not all_pairs:
        print("[!] No executable methods found in DEX.", flush=True)
        return 1

    cur_dex, cur_method = all_pairs[0]
    insns = cur_dex.disassemble_method(cur_method, max_insns=300)
    pc_idx = 0
    regs: dict[str, Any] = {}
    fields: dict[str, Any] = {}
    breakpoints: set[int] = set()
    last_result: Any = None

    def load_method(dex_obj: DexFile, meth_obj: dict[str, Any]) -> None:
        nonlocal cur_dex, cur_method, insns, pc_idx, regs, last_result
        cur_dex, cur_method = dex_obj, meth_obj
        insns = cur_dex.disassemble_method(cur_method, max_insns=300)
        pc_idx = 0
        regs = {f"v{i}": 0 for i in range(min(cur_method.get("regs_size", 4), 16))}
        last_result = None

    def show_disasm(count: int = 10) -> None:
        start = max(0, pc_idx - 2)
        end = min(len(insns), start + count)
        print(f"--- {cur_method['smali_sig']} ({cur_method.get('dex_name', 'classes.dex')}) ---", flush=True)
        for i in range(start, end):
            ins = insns[i]
            marker = "=>" if i == pc_idx else ("* " if ins["addr_int"] in breakpoints else "  ")
            print(f"{marker} {ins['address']}  {ins['bytes']:16}  {ins['mnemonic']:18} {ins['op_str']}", flush=True)

    def show_regs() -> None:
        pc_str = insns[pc_idx]["address"] if 0 <= pc_idx < len(insns) else "END"
        print(f"Method : {cur_method['name']} ({cur_method['address']}) | PC={pc_str}", flush=True)
        items = [f"{k}={repr(v)}" for k, v in sorted(regs.items(), key=lambda kv: int(kv[0][1:]) if kv[0][1:].isdigit() else 99)]
        for i in range(0, len(items), 4):
            print("  " + "   ".join(items[i : i + 4]), flush=True)
        if fields:
            print("Fields :", ", ".join(f"{k}={repr(v)}" for k, v in list(fields.items())[:8]), flush=True)

    def step_one() -> bool:
        nonlocal pc_idx, last_result
        if pc_idx < 0 or pc_idx >= len(insns):
            print("[*] Reached end of method. Use 'j <method|addr>' to switch methods or 'r' to inspect.", flush=True)
            return False

        ins = insns[pc_idx]
        m = ins["mnemonic"]
        op_s = ins["op_str"]
        print(f"[step] {ins['address']}  {m} {op_s}", flush=True)

        next_idx = pc_idx + 1
        if m.startswith("const"):
            dst, _, val = op_s.partition(",")
            v = val.strip()
            if v.startswith('"') and v.endswith('"'):
                regs[dst.strip()] = v[1:-1]
            else:
                try:
                    regs[dst.strip()] = int(v.rstrip("L"), 0)
                except ValueError:
                    regs[dst.strip()] = v
        elif m.startswith("move-result"):
            regs[op_s.strip()] = last_result
        elif m.startswith("move"):
            dst, _, src = op_s.partition(",")
            regs[dst.strip()] = regs.get(src.strip(), 0)
        elif m == "new-instance":
            dst, _, typ = op_s.partition(",")
            regs[dst.strip()] = f"<{_pretty_type(typ.strip())}@obj>"
        elif m == "new-array":
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                regs[parts[0]] = f"{_pretty_type(parts[2])}[{regs.get(parts[1], parts[1])}]"
        elif m == "array-length":
            dst, _, arr = op_s.partition(",")
            regs[dst.strip()] = 0
        elif m.startswith("sput"):
            src, _, fld = op_s.partition(",")
            fname = fld.strip().split("->")[-1].split(":")[0]
            fields[fname] = regs.get(src.strip(), 0)
        elif m.startswith("sget"):
            dst, _, fld = op_s.partition(",")
            fname = fld.strip().split("->")[-1].split(":")[0]
            regs[dst.strip()] = fields.get(fname, f"<{fname}>")
        elif m.startswith("iput"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                fname = parts[2].split("->")[-1].split(":")[0]
                fields[fname] = regs.get(parts[0], 0)
        elif m.startswith("iget"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                fname = parts[2].split("->")[-1].split(":")[0]
                regs[parts[0]] = fields.get(fname, f"<{fname}>")
        elif m.startswith("invoke"):
            last_result = f"ret({op_s.split('->')[-1].split('(')[0]})"
            print(f"  [invoke] {op_s} -> {last_result}", flush=True)
        elif m.startswith("goto") and ins.get("target_int") is not None:
            for idx_t, it in enumerate(insns):
                if it["addr_int"] == ins["target_int"]:
                    next_idx = idx_t
                    break
        elif m.startswith("return") or m == "throw":
            ret_v = regs.get(op_s.strip(), None) if op_s else None
            print(f"[*] Method returned: {repr(ret_v)}", flush=True)
            pc_idx = len(insns)
            return False

        pc_idx = next_idx
        return pc_idx < len(insns)

    load_method(cur_dex, cur_method)
    print(f"[+] Dalvik/Smali QDB attached | {len(dex_list)} DEX file(s) | {len(all_pairs)} methods", flush=True)
    print("[+] Commands: r (regs), d (disasm), s/n (step), c (continue), b <addr>, j <addr|method>, methods [q], p (pseudo), m (maps), manifest, q (quit)", flush=True)
    show_disasm(8)

    while True:
        try:
            print("QDB[dalvik]> ", end="", flush=True)
            line = input()
        except (EOFError, KeyboardInterrupt):
            print("\n[*] Dalvik QDB session ended.", flush=True)
            return 0

        cmd_line = line.strip()
        if not cmd_line:
            continue
        parts = cmd_line.split(None, 1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd in ("q", "quit", "exit"):
            print("[*] Exiting Dalvik QDB.", flush=True)
            return 0
        if cmd in ("help", "?"):
            print(
                "  r / context        Show Dalvik registers (v0..vN) and PC\n"
                "  d / dis            Disassemble Smali around PC\n"
                "  s / n              Step one Dalvik instruction\n"
                "  c / continue       Run until breakpoint or return\n"
                "  b <0xaddr>         Set breakpoint at Dalvik offset\n"
                "  j <addr|name>      Jump to another Java/Kotlin method\n"
                "  methods [filter]   List methods in APK/DEX\n"
                "  p / pseudo         Show Java-like Pseudo-Code for current method\n"
                "  m / maps           Show loaded DEX files & stats\n"
                "  manifest           Decode and display AndroidManifest.xml\n"
                "  q / quit           Exit debugger",
                flush=True,
            )
        elif cmd in ("r", "regs", "context"):
            show_regs()
        elif cmd in ("d", "dis", "disassemble"):
            show_disasm(14)
        elif cmd in ("s", "step_in", "n", "step_over"):
            step_one()
            show_regs()
        elif cmd in ("c", "continue", "run"):
            steps = 0
            while steps < 200 and step_one():
                steps += 1
                if pc_idx < len(insns) and insns[pc_idx]["addr_int"] in breakpoints:
                    print(f"[*] Hit breakpoint at {insns[pc_idx]['address']}", flush=True)
                    break
            show_regs()
        elif cmd in ("b", "breakpoint") and arg:
            try:
                bp = int(arg, 0)
                breakpoints.add(bp)
                print(f"[+] Breakpoint set at 0x{bp:x}", flush=True)
            except ValueError:
                print(f"[!] Invalid breakpoint address: {arg}", flush=True)
        elif cmd in ("j", "jump") and arg:
            target = None
            try:
                a_int = int(arg, 0)
                target = next(((d, m) for d, m in all_pairs if m["addr_int"] == a_int), None)
            except ValueError:
                low = arg.lower()
                target = next(((d, m) for d, m in all_pairs if low in m["name"].lower() or low in m["smali_sig"].lower()), None)
            if target:
                load_method(target[0], target[1])
                print(f"[+] Switched to {cur_method['smali_sig']} @ {cur_method['address']}", flush=True)
                show_disasm(10)
            else:
                print(f"[!] Method not found: {arg}", flush=True)
        elif cmd == "methods":
            low = arg.lower()
            matches = [m for _, m in all_pairs if not low or low in m["name"].lower() or low in m["smali_sig"].lower()]
            for m in matches[:30]:
                print(f"  {m['address']:10}  {m['smali_sig']}", flush=True)
            if len(matches) > 30:
                print(f"  ... ({len(matches)} total; pass a filter like 'methods onClick')", flush=True)
        elif cmd in ("p", "pseudo"):
            dec = decompile_dex_method(path, target_addr=cur_method["addr_int"])
            print(dec["pseudo_code"], flush=True)
        elif cmd in ("m", "maps"):
            for idx_d, dname, d_obj in dex_list:
                print(f"  [{idx_d}] {dname:16}  methods={len(d_obj.defined_methods)}  strings={len(d_obj.strings)}  size={len(d_obj.data)} B", flush=True)
        elif cmd == "manifest":
            try:
                from sandanalyze.apk_decompiler import decompile_apk_project

                print(decompile_apk_project(path, selected_file="AndroidManifest.xml")["source"], flush=True)
            except Exception as exc:
                print(f"[!] Manifest decode error: {exc}", flush=True)
        else:
            print(f"[!] Unknown command '{cmd}'. Type 'help' for Dalvik QDB commands.", flush=True)

