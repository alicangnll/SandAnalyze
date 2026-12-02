"""Pure-Python Structural YARA Rule Generator (Relocation-Safe Capstone Opcodes + Binary Invariants).

Zero keyword blacklists — generates clean, high-precision YARA rules from:
- Binary magic header invariant (`uint16(0) == 0x5A4D`, `uint32(0) == 0x464C457F`, Mach-O)
- Relocation-safe Capstone opcode byte patterns (wildcards immediate/displacement bytes `??`)
- Structural metadata (SHA-256, Imphash, PE Rich MD5, CTPH Fuzzy Hash, file-size bounds)
"""

from __future__ import annotations

import datetime
import hashlib
import os
import re
from typing import Any

from sandanalyze.inspector import inspect_binary


def _wildcard_insn_bytes(raw_hex: str, mnem: str, op_str: str) -> str:
    """Wildcard likely 4-byte relocation immediates/displacements in x86/x64 instructions."""
    parts = [p.upper() for p in raw_hex.split() if p]
    if len(parts) >= 5 and any(k in op_str.lower() for k in ("0x", "rip", "ptr")):
        # Keep opcode prefix (first 1-2 bytes), wildcard trailing 4-byte displacement/immediate
        keep = max(1, len(parts) - 4)
        parts = parts[:keep] + ["??"] * (len(parts) - keep)
    return " ".join(parts)


def generate_structural_yara(path: str, rule_name: str = "") -> dict[str, Any]:
    """Generate a relocation-safe structural YARA rule from an inspected binary."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Sample not found: {path}")

    insp = inspect_binary(path)
    fname = os.path.basename(path)
    stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(fname)[0]).strip("_") or "sample"
    if stem[0].isdigit():
        stem = f"bin_{stem}"
    rname = re.sub(r"[^A-Za-z0-9_]", "_", rule_name.strip()) if rule_name else f"SandAnalyze_{stem}"

    size = insp.get("size") or os.path.getsize(path)
    hashes = insp.get("hashes") or {}
    fp = insp.get("fingerprint") or {}
    rich_md5 = (fp.get("rich_header") or {}).get("rich_md5") or ""
    imphash = insp.get("imphash") or ""
    fuzzy = fp.get("fuzzy_hash") or ""
    fmt = insp.get("format") or ""

    # Build up to 3 relocation-safe opcode hex patterns from Capstone disassembly
    disasm = insp.get("disassembly") or []
    hex_patterns: list[tuple[str, str]] = []
    if disasm:
        chunk_bytes: list[str] = []
        chunk_mnems: list[str] = []
        for ins in disasm[:36]:
            bstr = _wildcard_insn_bytes(ins.get("bytes") or "", ins.get("mnemonic") or "", ins.get("op_str") or "")
            if not bstr:
                continue
            chunk_bytes.append(bstr)
            chunk_mnems.append(ins.get("mnemonic") or "")
            total_toks = sum(len(x.split()) for x in chunk_bytes)
            if total_toks >= 14:
                hex_patterns.append((" ".join(chunk_bytes), " ; ".join(chunk_mnems[:6])))
                chunk_bytes, chunk_mnems = [], []
                if len(hex_patterns) >= 3:
                    break
        if chunk_bytes and len(hex_patterns) < 3 and sum(len(x.split()) for x in chunk_bytes) >= 6:
            hex_patterns.append((" ".join(chunk_bytes), " ; ".join(chunk_mnems[:6])))

    # Fallback: first 24 non-zero structural bytes if no disassembly
    if not hex_patterns:
        with open(path, "rb") as f:
            raw = f.read(min(size, 4096))
        nz = next((i for i in range(0, max(1, len(raw) - 24), 16) if raw[i:i + 16] != b"\x00" * 16), 0)
        hex_patterns.append((raw[nz:nz + 24].hex(" ").upper(), f"structural_bytes@0x{nz:x}"))

    # Pick high-uniqueness ASCII strings (>= 10 chars, non-generic)
    uniq_strs: list[str] = []
    for s in (insp.get("strings") or [])[:120]:
        clean = s.replace("[W] ", "").strip()
        if 10 <= len(clean) <= 64 and clean.isascii() and not clean.startswith(("http://schemas.", "Microsoft", "KERNEL32")):
            esc = clean.replace("\\", "\\\\").replace('"', '\\"')
            if esc not in uniq_strs:
                uniq_strs.append(esc)
            if len(uniq_strs) >= 4:
                break

    # Binary magic condition
    magic_cond = ""
    if fmt.startswith("PE"):
        magic_cond = "uint16(0) == 0x5A4D"
    elif fmt == "ELF":
        magic_cond = "uint32(0) == 0x464C457F"
    elif fmt == "Mach-O":
        magic_cond = "(uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA)"

    size_lo = max(1, int(size * 0.5))
    size_hi = max(size + 4096, int(size * 2.0))
    now = datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%d")

    lines = [
        f"rule {rname}",
        "{",
        "    meta:",
        f'        author = "SandAnalyze Structural YARA Generator"',
        f'        date = "{now}"',
        f'        source_file = "{fname}"',
        f'        sha256 = "{hashes.get("sha256") or hashlib.sha256(open(path, "rb").read(65536)).hexdigest()}"',
    ]
    if imphash:
        lines.append(f'        imphash = "{imphash}"')
    if rich_md5:
        lines.append(f'        rich_md5 = "{rich_md5}"')
    if fuzzy:
        lines.append(f'        ctph_fuzzy = "{fuzzy}"')

    lines.append("")
    lines.append("    strings:")
    for idx, (pat, cmt) in enumerate(hex_patterns, 1):
        lines.append(f"        $op_{idx} = {{ {pat} }} // {cmt}")
    for idx, st in enumerate(uniq_strs, 1):
        lines.append(f'        $s_{idx} = "{st}" ascii wide')

    cond_parts: list[str] = []
    if magic_cond:
        cond_parts.append(magic_cond)
    cond_parts.append(f"filesize >= {size_lo} and filesize <= {size_hi}")
    if hex_patterns and uniq_strs:
        cond_parts.append(f"({min(2, len(hex_patterns))} of ($op_*) or {min(2, len(uniq_strs))} of ($s_*))")
    elif hex_patterns:
        cond_parts.append(f"{min(2, len(hex_patterns))} of ($op_*)")
    else:
        cond_parts.append("any of them")

    lines.append("")
    lines.append("    condition:")
    lines.append("        " + " and\n        ".join(cond_parts))
    lines.append("}")
    rule_text = "\n".join(lines) + "\n"

    return {
        "rule_name": rname,
        "filename": f"{rname.lower()}.yar",
        "rule": rule_text,
        "opcode_patterns": len(hex_patterns),
        "string_patterns": len(uniq_strs),
    }
