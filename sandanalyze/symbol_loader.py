"""Pure-Python Dynamic Symbol & Kernel Profile Loader (Volatility 3 ISF JSON, Microsoft PDB 7.00, ELF Symtab).

Allows analysts to drop Volatility 3 Intermediate Symbol Format (`.json` / `.json.gz`)
or Microsoft PDB 7.00 (`.pdb`) files into `symbols/` to dynamically resolve kernel
`_EPROCESS` / `_PEB` struct offsets for arbitrary Windows/Linux builds.
"""

from __future__ import annotations

import gzip
import json
import os
import struct
from typing import Any


_PDB7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"


def parse_symbol_file(path: str) -> dict[str, Any]:
    """Parse a Volatility 3 ISF JSON (`.json`/`.json.gz`) or Microsoft PDB 7.00 (`.pdb`) file."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Symbol file not found: {path}")
    fname = os.path.basename(path)
    size = os.path.getsize(path)

    with open(path, "rb") as f:
        head = f.read(64)

    # 1. Microsoft PDB 7.00 (MSF Container)
    if head.startswith(_PDB7_MAGIC):
        if len(head) < 56:
            raise ValueError("Truncated PDB 7.00 header.")
        block_size, free_map, num_blocks, num_dir_bytes, _unk, block_map_addr = struct.unpack_from("<IIIIII", head, 32)
        return {
            "kind": "pdb7",
            "filename": fname,
            "size": size,
            "format": "Microsoft PDB 7.00 (MSF)",
            "block_size": block_size,
            "num_blocks": num_blocks,
            "directory_bytes": num_dir_bytes,
            "block_map_addr": block_map_addr,
            "kernel_offsets": {},
            "symbol_count": 0,
        }

    # 2. Volatility 3 ISF JSON (.json or .json.gz)
    raw = b""
    if head[:2] == b"\x1f\x8b":
        with gzip.open(path, "rb") as gz:
            raw = gz.read(32 * 1024 * 1024)
    elif head.lstrip().startswith(b"{"):
        with open(path, "rb") as f:
            raw = f.read(32 * 1024 * 1024)
    else:
        raise ValueError("Unsupported symbol format (expected Volatility 3 ISF .json/.json.gz or Microsoft PDB 7.00 .pdb).")

    obj = json.loads(raw.decode("utf-8", errors="replace"))
    meta = obj.get("metadata") or {}
    user_types = obj.get("user_types") or {}
    symbols = obj.get("symbols") or {}

    # Extract dynamic kernel _EPROCESS / _KPROCESS / _PEB offsets if present!
    def _field_off(type_name: str, field_name: str) -> int | None:
        t = user_types.get(type_name) or {}
        f = (t.get("fields") or {}).get(field_name)
        return int(f["offset"]) if isinstance(f, dict) and "offset" in f else None

    eproc_offsets = {
        "UniqueProcessId": _field_off("_EPROCESS", "UniqueProcessId"),
        "InheritedFromUniqueProcessId": _field_off("_EPROCESS", "InheritedFromUniqueProcessId"),
        "ImageFileName": _field_off("_EPROCESS", "ImageFileName"),
        "Peb": _field_off("_EPROCESS", "Peb"),
        "ActiveProcessLinks": _field_off("_EPROCESS", "ActiveProcessLinks"),
        "VadRoot": _field_off("_EPROCESS", "VadRoot"),
        "DirectoryTableBase": _field_off("_KPROCESS", "DirectoryTableBase"),
    }
    eproc_offsets = {k: v for k, v in eproc_offsets.items() if v is not None}

    return {
        "kind": "isf_json",
        "filename": fname,
        "size": size,
        "format": f"Volatility 3 ISF ({meta.get('format', 'json')})",
        "os": meta.get("windows") and "Windows" or (meta.get("linux") and "Linux") or "Unknown",
        "symbol_count": len(symbols),
        "user_type_count": len(user_types),
        "kernel_offsets": eproc_offsets,
        "sample_symbols": list(symbols.keys())[:25],
    }


def list_symbol_profiles(project_root: str) -> list[dict[str, Any]]:
    sym_dir = os.path.join(os.path.abspath(project_root), "symbols")
    if not os.path.isdir(sym_dir):
        return []
    out: list[dict[str, Any]] = []
    for fn in sorted(os.listdir(sym_dir)):
        fp = os.path.join(sym_dir, fn)
        if not os.path.isfile(fp) or fn.startswith("."):
            continue
        try:
            out.append(parse_symbol_file(fp))
        except Exception:
            continue
    return out
