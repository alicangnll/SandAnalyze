"""Static binary inspector for PE, ELF, Mach-O, and raw binaries/shellcode.

Works out-of-the-box with Python stdlib and enriches output when ``pefile``
and/or ``capstone`` are installed. Provides DIE-style structural analysis:
DOS Header, DOS Stub, NT/File/Optional Headers, Data Directories, Sections,
Imports, Exports, Exceptions (.pdata), TLS & Callbacks, Memory Map, Entropy
profile, Compiler/Packer Signatures, Resource/Overlay Extractor, Binary Search,
and interactive Hex slicing.
"""

from __future__ import annotations

import datetime
import hashlib
import math
import os
import re
import struct
import zipfile
import zlib
from collections import Counter
from typing import Any

from sandanalyze.safe_io import safe_zip_read

try:
    import capstone  # type: ignore
except ImportError:
    capstone = None

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

try:
    from cryptography.hazmat.primitives import hashes as crypto_hashes  # type: ignore
    from cryptography.hazmat.primitives.serialization import pkcs7  # type: ignore
except ImportError:
    pkcs7 = None
    crypto_hashes = None


ELF_MACHINES = {
    0x02: ("SPARC", "32-bit"),
    0x03: ("x86", "32-bit"),
    0x08: ("MIPS", "32-bit"),
    0x14: ("PowerPC", "32-bit"),
    0x15: ("PowerPC64", "64-bit"),
    0x28: ("ARM", "32-bit"),
    0x2B: ("SPARC", "64-bit"),
    0x3E: ("x86_64", "64-bit"),
    0xB7: ("ARM64", "64-bit"),
    0xF3: ("RISC-V", "64-bit"),
}

PE_MACHINES = {
    0x014C: ("x86", 32),
    0x8664: ("x86_64", 64),
    0x01C0: ("ARM", 32),
    0xAA64: ("ARM64", 64),
}

MACHO_CPUS = {
    0x00000007: ("x86", 32),
    0x01000007: ("x86_64", 64),
    0x0000000C: ("ARM", 32),
    0x0100000C: ("ARM64", 64),
}

PE_SUBSYSTEMS = {
    0: "UNKNOWN",
    1: "NATIVE (Driver)",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI (Console)",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    14: "XBOX",
}

PE_DATA_DIRECTORY_NAMES = [
    "IMAGE_DIRECTORY_ENTRY_EXPORT",
    "IMAGE_DIRECTORY_ENTRY_IMPORT",
    "IMAGE_DIRECTORY_ENTRY_RESOURCE",
    "IMAGE_DIRECTORY_ENTRY_EXCEPTION",
    "IMAGE_DIRECTORY_ENTRY_SECURITY",
    "IMAGE_DIRECTORY_ENTRY_BASERELOC",
    "IMAGE_DIRECTORY_ENTRY_DEBUG",
    "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE",
    "IMAGE_DIRECTORY_ENTRY_GLOBALPTR",
    "IMAGE_DIRECTORY_ENTRY_TLS",
    "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG",
    "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT",
    "IMAGE_DIRECTORY_ENTRY_IAT",
    "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
    "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR",
    "IMAGE_DIRECTORY_ENTRY_RESERVED",
]

PE_FILE_CHARACTERISTICS = [
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x0800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
]

RICH_PROD_IDS = {
    0x0001: "Import0",
    0x0002: "Linker510",
    0x0004: "Cvtomf510",
    0x000A: "Utc11_Basic (VC5)",
    0x001C: "Utc12_C (VC6)",
    0x001D: "Utc12_CPP (VC6)",
    0x005A: "Utc13_C (VS2002)",
    0x005B: "Utc13_CPP (VS2002)",
    0x006D: "Utc1310_C (VS2003)",
    0x006E: "Utc1310_CPP (VS2003)",
    0x0083: "Utc1400_C (VS2005)",
    0x0084: "Utc1400_CPP (VS2005)",
    0x0093: "Linker800 (VS2005)",
    0x00AA: "Utc1500_C (VS2008)",
    0x00AB: "Utc1500_CPP (VS2008)",
    0x00C9: "Masm1000 (VS2010)",
    0x00CA: "Utc1600_C (VS2010)",
    0x00CB: "Utc1600_CPP (VS2010)",
    0x00D9: "Utc1700_C (VS2012)",
    0x00DA: "Utc1700_CPP (VS2012)",
    0x00E0: "Utc1800_C (VS2013)",
    0x00E1: "Utc1800_CPP (VS2013)",
    0x00FE: "Masm1400 (VS2015)",
    0x0101: "Linker1400 (VS2015)",
    0x0104: "Utc1900_C (VS2015)",
    0x0105: "Utc1900_CPP (VS2015)",
    0x0103: "Export1400",
    0x0102: "Implib1400",
}


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


def compute_entropy_profile(data: bytes, blocks: int = 128) -> dict[str, Any]:
    total = len(data)
    overall = calculate_entropy(data)
    if total == 0:
        return {
            "overall": 0.0,
            "min": 0.0,
            "max": 0.0,
            "status": "Empty",
            "block_size": 0,
            "blocks": [],
            "byte_histogram": [0] * 256,
            "byte_classes": {"null": 0.0, "ascii": 0.0, "control": 0.0, "high": 0.0},
        }

    num_blocks = min(blocks, max(1, total))
    block_size = max(1, total // num_blocks)
    points: list[dict[str, Any]] = []
    ent_vals: list[float] = []
    for i in range(num_blocks):
        start = i * block_size
        end = total if i == num_blocks - 1 else min(total, start + block_size)
        chunk = data[start:end]
        e = calculate_entropy(chunk)
        ent_vals.append(e)
        points.append(
            {
                "index": i,
                "offset": f"0x{start:08x}",
                "offset_dec": start,
                "size": len(chunk),
                "entropy": e,
            }
        )

    counts = Counter(data)
    hist = [counts.get(b, 0) for b in range(256)]
    null_cnt = hist[0]
    ascii_cnt = sum(hist[32:127])
    high_cnt = sum(hist[128:256])
    ctrl_cnt = total - null_cnt - ascii_cnt - high_cnt

    if overall >= 7.2:
        status = "Packed / Encrypted (High Entropy)"
    elif overall >= 6.5:
        status = "Compressed / Partially Packed"
    else:
        status = "Not Packed (Normal)"

    return {
        "overall": overall,
        "min": round(min(ent_vals), 4) if ent_vals else 0.0,
        "max": round(max(ent_vals), 4) if ent_vals else 0.0,
        "status": status,
        "block_size": block_size,
        "blocks": points,
        "byte_histogram": hist,
        "byte_classes": {
            "null": round(null_cnt * 100.0 / total, 2),
            "ascii": round(ascii_cnt * 100.0 / total, 2),
            "control": round(ctrl_cnt * 100.0 / total, 2),
            "high": round(high_cnt * 100.0 / total, 2),
        },
    }


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
    }


def extract_strings(data: bytes, min_len: int = 4, limit: int = 300) -> list[str]:
    ascii_pattern = rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}"
    utf16_pattern = rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}"
    results: list[str] = []
    seen: set[str] = set()

    for m in re.findall(ascii_pattern, data):
        s = m.decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            results.append(s)
        if len(results) >= limit:
            return results

    for m in re.findall(utf16_pattern, data):
        s = m.decode("utf-16le", errors="ignore")
        if s not in seen:
            seen.add(s)
            results.append(f"[W] {s}")
        if len(results) >= limit:
            break
    return results


def format_hexdump(data: bytes, max_bytes: int = 1024, base_offset: int = 0) -> list[dict[str, str]]:
    chunk = data[:max_bytes]
    rows: list[dict[str, str]] = []
    for offset in range(0, len(chunk), 16):
        line = chunk[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in line)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in line)
        rows.append(
            {
                "offset": f"0x{base_offset + offset:08x}",
                "hex": hex_part.ljust(47),
                "ascii": ascii_part,
            }
        )
    return rows


def read_hex_slice(path: str, offset: int = 0, length: int = 1024) -> dict[str, Any]:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")
    file_size = os.path.getsize(path)
    offset = max(0, min(offset, max(0, file_size - 1)))
    length = max(16, min(length, 16384))
    with open(path, "rb") as f:
        f.seek(offset)
        chunk = f.read(length)
    return {
        "offset": offset,
        "offset_hex": f"0x{offset:08x}",
        "length": len(chunk),
        "file_size": file_size,
        "rows": format_hexdump(chunk, max_bytes=length, base_offset=offset),
    }


def disassemble_bytes(
    code: bytes,
    arch: str = "x86_64",
    base_addr: int = 0x10000,
    max_instructions: int = 60,
    endian: str = "little",
) -> list[dict[str, str]]:
    if capstone is None or not code:
        return []

    arch_key = arch.lower()
    end_flag = capstone.CS_MODE_BIG_ENDIAN if endian == "big" else capstone.CS_MODE_LITTLE_ENDIAN
    if arch_key in ("x86_16", "16", "dos16"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_16
    elif arch_key in ("x86", "i386", "32"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
    elif arch_key in ("x86_64", "amd64", "64"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
    elif arch_key in ("arm64", "aarch64"):
        cs_arch, cs_mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | end_flag
    elif arch_key == "arm":
        cs_arch, cs_mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | end_flag
    elif arch_key in ("mips", "mips32", "mipsel"):
        cs_arch, cs_mode = capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | end_flag
    elif arch_key in ("mips64",):
        cs_arch, cs_mode = capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 | end_flag
    elif arch_key in ("powerpc", "ppc", "ppc32"):
        cs_arch, cs_mode = capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN
    elif arch_key in ("powerpc64", "ppc64"):
        cs_arch, cs_mode = capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | end_flag
    elif arch_key in ("risc-v", "riscv", "riscv64", "rv64") and hasattr(capstone, "CS_ARCH_RISCV"):
        cs_arch, cs_mode = capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | getattr(capstone, "CS_MODE_RISCVC", 0)
    elif arch_key in ("riscv32", "rv32") and hasattr(capstone, "CS_ARCH_RISCV"):
        cs_arch, cs_mode = capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV32 | getattr(capstone, "CS_MODE_RISCVC", 0)
    elif arch_key in ("sparc", "sparc64") and hasattr(capstone, "CS_ARCH_SPARC"):
        cs_arch, cs_mode = capstone.CS_ARCH_SPARC, capstone.CS_MODE_BIG_ENDIAN
    else:
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64

    md = capstone.Cs(cs_arch, cs_mode)
    instructions: list[dict[str, str]] = []
    for idx, insn in enumerate(md.disasm(code[:2048], base_addr)):
        if idx >= max_instructions:
            break
        instructions.append(
            {
                "address": f"0x{insn.address:08x}",
                "bytes": insn.bytes.hex(" "),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
            }
        )
    return instructions


def _annotate_disassembly(
    instructions: list[dict[str, str]],
    data: bytes,
    inspection: dict[str, Any],
) -> None:
    """Multi-architecture inline String / API / Constant Propagation for disassembly listings.

    Tracks:
    - x86_64 RIP-relative (`[rip + disp]`) & x86 absolute immediates (`push 0x...`, `call [0x...]`)
    - ARM64 `adrp` + `add`/`ldr` pairs
    - ARM32 `movw` + `movt` pairs & `[pc, #disp]` literal pools
    - MIPS `lui` + `addiu`/`ori` pairs
    - RISC-V `auipc` + `addi`/`lw`/`ld` pairs
    - PowerPC `lis` + `addi`/`ori` pairs
    """
    if not instructions or not data:
        return

    # 1. Build Symbol / API VA lookup table
    sym_map: dict[int, str] = {}
    for imp in inspection.get("imports") or []:
        dll = imp.get("dll") or ""
        for fn in imp.get("functions") or []:
            if isinstance(fn, dict) and fn.get("address"):
                try:
                    va = int(str(fn["address"]), 0)
                    nm = fn.get("name") or f"ord_{fn.get('ordinal', '?')}"
                    sym_map[va] = f"API: {dll}!{nm}" if dll else f"API: {nm}"
                except Exception:
                    pass
    for exp in inspection.get("exports") or []:
        if isinstance(exp, dict) and exp.get("address") and exp.get("name"):
            try:
                sym_map[int(str(exp["address"]), 0)] = f"export: {exp['name']}"
            except Exception:
                pass
    for sym in (inspection.get("elf_info") or {}).get("symbols") or []:
        if isinstance(sym, dict) and sym.get("address") and sym.get("name"):
            try:
                va = int(str(sym["address"]), 0)
                if va:
                    sym_map.setdefault(va, f"sym: {sym['name']}")
            except Exception:
                pass

    # 2. Build VA -> File Offset mapping from sections
    img_base = 0
    try:
        img_base = int(str(inspection.get("image_base") or "0"), 0)
    except Exception:
        img_base = 0
    sec_ranges: list[tuple[int, int, int]] = []
    for sec in inspection.get("sections") or []:
        try:
            va = int(str(sec.get("virtual_address") or "0"), 0)
            if img_base and va < img_base:
                va += img_base
            vsz = max(int(str(sec.get("virtual_size") or "0"), 0), int(str(sec.get("raw_size") or "0"), 0))
            roff = int(str(sec.get("raw_offset") or "0"), 0)
            if vsz > 0:
                sec_ranges.append((va, va + vsz, roff))
        except Exception:
            continue

    def _va_to_off(va: int) -> int | None:
        for lo, hi, roff in sec_ranges:
            if lo <= va < hi:
                off = roff + (va - lo)
                if 0 <= off < len(data):
                    return off
        if 0 <= va < len(data):
            return va
        return None

    def _read_str_at(va: int) -> str | None:
        off = _va_to_off(va)
        if off is None or off + 3 >= len(data):
            return None
        chunk = data[off:off + 96]
        # ASCII C-string
        z = chunk.find(b"\x00")
        if z >= 3:
            cand = chunk[:z]
            if all(0x20 <= b <= 0x7E or b in (9, 10, 13) for b in cand):
                s = cand.decode("ascii", errors="ignore").replace("\r", "\\r").replace("\n", "\\n")
                return f'"{s[:64]}"'
        # UTF-16LE string
        if len(chunk) >= 8 and chunk[1] == 0 and 0x20 <= chunk[0] <= 0x7E:
            chars: list[str] = []
            for j in range(0, min(len(chunk) - 1, 96), 2):
                lo, hi = chunk[j], chunk[j + 1]
                if lo == 0 and hi == 0:
                    break
                if hi == 0 and 0x20 <= lo <= 0x7E:
                    chars.append(chr(lo))
                else:
                    chars = []
                    break
            if len(chars) >= 3:
                return f'L"{"".join(chars)[:64]}"'
        return None

    def _resolve(va: int) -> str:
        if va in sym_map:
            return sym_map[va]
        s = _read_str_at(va)
        if s:
            return s
        return ""

    # 3. Walk instructions & propagate high-half / page-base register constants
    reg_hi: dict[str, int] = {}
    _HEX_RE = re.compile(r"-?0x[0-9a-fA-F]+")

    for ins in instructions:
        mnem = (ins.get("mnemonic") or "").lower()
        op = ins.get("op_str") or ""
        try:
            addr = int(str(ins.get("address") or "0"), 0)
        except Exception:
            addr = 0
        insn_len = len((ins.get("bytes") or "").split()) if ins.get("bytes") else 4
        next_ip = addr + insn_len
        comment = ""

        # x86_64 RIP-relative: [rip + 0x...] or [rip - 0x...]
        m_rip = re.search(r"\[\s*rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*\]", op, re.I)
        if m_rip:
            disp = int(m_rip.group(2), 0)
            target = next_ip + disp if m_rip.group(1) == "+" else next_ip - disp
            comment = _resolve(target)

        # ARM64: adrp xN, #0xPAGE  followed by  add/ldr xM, [xN, #0xOFF]
        elif mnem == "adrp":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2:
                try:
                    reg_hi[parts[0].lower()] = int(parts[1].lstrip("#"), 0)
                except Exception:
                    pass
        elif mnem in ("add", "ldr", "ldrb", "ldrh") and reg_hi:
            parts = [p.strip() for p in op.split(",")]
            if len(parts) >= 2:
                src_reg = parts[1].lstrip("[").strip().lower()
                if src_reg in reg_hi:
                    m_imm = _HEX_RE.search(op[op.find(",") + 1:])
                    if m_imm:
                        target = reg_hi[src_reg] + int(m_imm.group(0), 0)
                        comment = _resolve(target)

        # ARM32: movw rN, #lo  +  movt rN, #hi
        elif mnem == "movw":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2:
                try:
                    reg_hi[parts[0].lower()] = int(parts[1].lstrip("#"), 0) & 0xFFFF
                except Exception:
                    pass
        elif mnem == "movt":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2 and parts[0].lower() in reg_hi:
                try:
                    full = ((int(parts[1].lstrip("#"), 0) & 0xFFFF) << 16) | reg_hi[parts[0].lower()]
                    reg_hi[parts[0].lower()] = full
                    comment = _resolve(full)
                except Exception:
                    pass

        # ARM32 PC-relative literal pool: ldr rN, [pc, #disp]
        if not comment and mnem.startswith("ldr"):
            m_pc = re.search(r"\[\s*pc\s*,\s*#?([+-]?(?:0x[0-9a-fA-F]+|\d+))\s*\]", op, re.I)
            if m_pc:
                pool_va = ((addr + 8) & ~3) + int(m_pc.group(1), 0)
                poff = _va_to_off(pool_va)
                if poff is not None and poff + 4 <= len(data):
                    ptr_va = struct.unpack_from("<I", data, poff)[0]
                    comment = _resolve(ptr_va) or _resolve(pool_va)

        # MIPS lui / PPC lis / RISC-V auipc
        if not comment and mnem in ("lui", "lis", "auipc"):
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2:
                try:
                    imm = int(parts[1].lstrip("#"), 0)
                    base_val = (addr + (imm << 12)) if mnem == "auipc" else ((imm & 0xFFFF) << 16)
                    reg_hi[parts[0].lower()] = base_val
                except Exception:
                    pass
        elif not comment and mnem in ("addiu", "addi", "ori", "lw", "ld", "lwz") and reg_hi:
            for rname, rbase in list(reg_hi.items()):
                if rname in op.lower():
                    m_imm = _HEX_RE.search(op)
                    if m_imm:
                        imm = int(m_imm.group(0), 0)
                        target = (rbase | (imm & 0xFFFF)) if mnem == "ori" else (rbase + imm)
                        comment = _resolve(target)
                        if comment:
                            break

        # Generic absolute VA immediate (x86 push/mov/call 0x40xxxx, ARM bl 0x..., etc.)
        if not comment:
            for m_hex in _HEX_RE.finditer(op):
                try:
                    val = int(m_hex.group(0), 0)
                except Exception:
                    continue
                if val >= 0x1000:
                    comment = _resolve(val)
                    if comment:
                        break

        if comment:
            ins["comment"] = comment


def _zip_prefix(zf: zipfile.ZipFile, name: str, limit: int = 1024 * 1024) -> bytes:
    """First bytes of an archive member, inflated incrementally so a zip bomb is never expanded whole."""
    with zf.open(name) as f:
        return f.read(limit)


def _detect_magic(blob: bytes) -> str:
    if len(blob) < 4:
        return "Raw"
    if blob[:2] == b"MZ":
        return "PE/MZ Executable"
    if blob[:4] == b"PK\x03\x04":
        return "ZIP Archive"
    if blob[:4] == b"\x7fELF":
        return "ELF Binary"
    if blob[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG Image"
    if blob[:2] == b"BM":
        return "BMP Image"
    if blob[:3] == b"\xff\xd8\xff":
        return "JPEG Image"
    if blob[:4] == b"\x00\x00\x01\x00":
        return "ICO Icon"
    if blob[:4] == b"%PDF":
        return "PDF Document"
    if blob[:5] in (b"<?xml", b"<asse"):
        return "XML / Manifest"
    if blob[:6] == b"Rar!\x1a\x07":
        return "RAR Archive"
    if blob[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-Zip Archive"
    if blob[:2] == b"\x1f\x8b":
        return "GZIP Stream"
    return "Raw Data"


def _parse_dos_header_and_stub(data: bytes) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return [], {}

    fields_raw = struct.unpack_from("<14H4H2H10HI", data, 0)
    e_magic = fields_raw[0]
    e_cblp = fields_raw[1]
    e_cp = fields_raw[2]
    e_crlc = fields_raw[3]
    e_cparhdr = fields_raw[4]
    e_minalloc = fields_raw[5]
    e_maxalloc = fields_raw[6]
    e_ss = fields_raw[7]
    e_sp = fields_raw[8]
    e_csum = fields_raw[9]
    e_ip = fields_raw[10]
    e_cs = fields_raw[11]
    e_lfarlc = fields_raw[12]
    e_ovno = fields_raw[13]
    e_res = fields_raw[14:18]
    e_oemid = fields_raw[18]
    e_oeminfo = fields_raw[19]
    e_res2 = fields_raw[20:30]
    e_lfanew = fields_raw[30]

    dos_header = [
        {"offset": "0x00", "name": "e_magic", "type": "WORD", "value": f"0x{e_magic:04x}", "desc": "Magic number (MZ)"},
        {"offset": "0x02", "name": "e_cblp", "type": "WORD", "value": f"0x{e_cblp:04x}", "desc": "Bytes on last page of file"},
        {"offset": "0x04", "name": "e_cp", "type": "WORD", "value": f"0x{e_cp:04x}", "desc": "Pages in file"},
        {"offset": "0x06", "name": "e_crlc", "type": "WORD", "value": f"0x{e_crlc:04x}", "desc": "Relocations"},
        {"offset": "0x08", "name": "e_cparhdr", "type": "WORD", "value": f"0x{e_cparhdr:04x}", "desc": "Size of header in paragraphs"},
        {"offset": "0x0A", "name": "e_minalloc", "type": "WORD", "value": f"0x{e_minalloc:04x}", "desc": "Minimum extra paragraphs needed"},
        {"offset": "0x0C", "name": "e_maxalloc", "type": "WORD", "value": f"0x{e_maxalloc:04x}", "desc": "Maximum extra paragraphs needed"},
        {"offset": "0x0E", "name": "e_ss", "type": "WORD", "value": f"0x{e_ss:04x}", "desc": "Initial (relative) SS value"},
        {"offset": "0x10", "name": "e_sp", "type": "WORD", "value": f"0x{e_sp:04x}", "desc": "Initial SP value"},
        {"offset": "0x12", "name": "e_csum", "type": "WORD", "value": f"0x{e_csum:04x}", "desc": "Checksum"},
        {"offset": "0x14", "name": "e_ip", "type": "WORD", "value": f"0x{e_ip:04x}", "desc": "Initial IP value"},
        {"offset": "0x16", "name": "e_cs", "type": "WORD", "value": f"0x{e_cs:04x}", "desc": "Initial (relative) CS value"},
        {"offset": "0x18", "name": "e_lfarlc", "type": "WORD", "value": f"0x{e_lfarlc:04x}", "desc": "File address of relocation table"},
        {"offset": "0x1A", "name": "e_ovno", "type": "WORD", "value": f"0x{e_ovno:04x}", "desc": "Overlay number"},
        {"offset": "0x1C", "name": "e_res[4]", "type": "WORD[4]", "value": " ".join(f"{x:04x}" for x in e_res), "desc": "Reserved words"},
        {"offset": "0x24", "name": "e_oemid", "type": "WORD", "value": f"0x{e_oemid:04x}", "desc": "OEM identifier"},
        {"offset": "0x26", "name": "e_oeminfo", "type": "WORD", "value": f"0x{e_oeminfo:04x}", "desc": "OEM information"},
        {"offset": "0x28", "name": "e_res2[10]", "type": "WORD[10]", "value": " ".join(f"{x:04x}" for x in e_res2), "desc": "Reserved words"},
        {"offset": "0x3C", "name": "e_lfanew", "type": "DWORD", "value": f"0x{e_lfanew:08x}", "desc": "File offset to PE header"},
    ]

    stub_end = min(len(data), e_lfanew) if e_lfanew > 0x40 else 0x40
    stub_bytes = data[0x40:stub_end]
    dos_stub = {
        "offset": "0x00000040",
        "size": len(stub_bytes),
        "hexdump": format_hexdump(stub_bytes, max_bytes=512, base_offset=0x40),
        "disassembly": disassemble_bytes(stub_bytes[:128], arch="x86_16", base_addr=0x0, max_instructions=32),
    }
    return dos_header, dos_stub


def _parse_rich_header(data: bytes, e_lfanew: int) -> list[dict[str, Any]]:
    region = data[0x40 : min(len(data), e_lfanew)]
    rich_pos = region.find(b"Rich")
    if rich_pos == -1 or rich_pos + 8 > len(region):
        return []
    xor_key = struct.unpack_from("<I", region, rich_pos + 4)[0]
    dan_sig = struct.pack("<I", 0x536E6144 ^ xor_key)  # "DanS"
    dan_pos = region.find(dan_sig, 0, rich_pos)
    if dan_pos == -1:
        return []

    entries: list[dict[str, Any]] = []
    for off in range(dan_pos + 16, rich_pos, 8):
        if off + 8 > rich_pos:
            break
        comp_id_enc, count_enc = struct.unpack_from("<II", region, off)
        comp_id = comp_id_enc ^ xor_key
        count = count_enc ^ xor_key
        prod_id = (comp_id >> 16) & 0xFFFF
        build_id = comp_id & 0xFFFF
        if prod_id == 0 and build_id == 0:
            continue
        entries.append(
            {
                "prod_id": f"0x{prod_id:04x}",
                "build": build_id,
                "count": count,
                "tool": RICH_PROD_IDS.get(prod_id, f"MSVC Tool 0x{prod_id:04x}"),
            }
        )
    return entries


def _detect_signatures(
    data: bytes,
    sections: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    data_directories: list[dict[str, Any]],
    rich_entries: list[dict[str, Any]],
    linker_ver: str = "",
) -> list[dict[str, str]]:
    sigs: list[dict[str, str]] = []
    sec_names = {s.get("name", "").lower() for s in sections}
    dll_names = {imp.get("dll", "").lower() for imp in imports}

    # Packer signatures
    if any(n in sec_names for n in ("upx0", "upx1", "upx2")) or b"UPX!" in data[:4096]:
        sigs.append({"category": "Packer", "name": "UPX", "detail": "UPX section/signature detected"})
    if ".mpress1" in sec_names or ".mpress2" in sec_names:
        sigs.append({"category": "Packer", "name": "MPRESS", "detail": "MPRESS packer section detected"})
    if ".aspack" in sec_names or ".adata" in sec_names:
        sigs.append({"category": "Packer", "name": "ASPack", "detail": "ASPack section detected"})
    if ".vmp0" in sec_names or ".vmp1" in sec_names:
        sigs.append({"category": "Protector", "name": "VMProtect", "detail": "VMProtect section detected"})
    if ".themida" in sec_names or ".winlice" in sec_names:
        sigs.append({"category": "Protector", "name": "Themida / WinLicense", "detail": "Themida section detected"})
    if "pebundle" in sec_names or ".petite" in sec_names:
        sigs.append({"category": "Packer", "name": "Petite / PEBundle", "detail": "Packer section detected"})

    # Installer / Bundler
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-65536:] or b"pyi-windows-manifest-filename" in data:
        sigs.append({"category": "Bundler", "name": "PyInstaller", "detail": "Python PyInstaller archive detected"})
    if b"NullsoftInst" in data[:65536] or b"Nullsoft.NSIS" in data:
        sigs.append({"category": "Installer", "name": "NSIS", "detail": "Nullsoft Scriptable Install System"})
    if b"Inno Setup" in data[:131072]:
        sigs.append({"category": "Installer", "name": "Inno Setup", "detail": "Inno Setup installer signature"})

    # .NET / CLR
    com_dir = next((d for d in data_directories if d.get("index") == 14), None)
    if (com_dir and com_dir.get("size", 0) > 0) or "mscoree.dll" in dll_names:
        sigs.append({"category": "Runtime", "name": ".NET / CLR", "detail": "COM Descriptor / mscoree.dll present"})

    # Language / Compiler heuristics
    if b"Go build ID:" in data or b"runtime.main" in data:
        sigs.append({"category": "Compiler", "name": "Go (gc)", "detail": "Go runtime symbols detected"})
    if b"rustc/" in data or b"__rust_alloc" in data:
        sigs.append({"category": "Compiler", "name": "Rust (rustc)", "detail": "Rust runtime markers detected"})
    if b"GCC: (GNU)" in data or b"mingw" in data.lower() or "libgcc_s_dw2-1.dll" in dll_names or ".CRT" in {s.get("name", "") for s in sections}:
        if b"GCC:" in data or b"mingw" in data.lower():
            sigs.append({"category": "Compiler", "name": "MinGW / GCC", "detail": "GNU/MinGW compiler signature"})
    if b"Borland" in data[:65536] or "code" in sec_names and "bss" in sec_names:
        sigs.append({"category": "Compiler", "name": "Borland / Delphi", "detail": "Borland compiler markers"})

    if rich_entries:
        top_tools = ", ".join(dict.fromkeys(e["tool"] for e in rich_entries[:4]))
        sigs.append({"category": "Compiler (Rich Header)", "name": "Microsoft Visual C/C++", "detail": top_tools})
    elif any(d.startswith(("msvcr", "vcruntime", "ucrtbase")) for d in dll_names):
        sigs.append({"category": "Compiler", "name": "Microsoft Visual C/C++", "detail": f"MSVC CRT import ({linker_ver or 'detected'})"})

    if linker_ver:
        sigs.append({"category": "Linker", "name": f"Linker {linker_ver}", "detail": "From IMAGE_OPTIONAL_HEADER"})

    return sigs


def _decode_mitigations(dll_chars: int) -> dict[str, bool]:
    return {
        "ASLR": bool(dll_chars & 0x0040),
        "HighEntropyVA": bool(dll_chars & 0x0020),
        "DEP_NX": bool(dll_chars & 0x0100),
        "CFG": bool(dll_chars & 0x4000),
        "NoSEH": bool(dll_chars & 0x0400),
        "ForceIntegrity": bool(dll_chars & 0x0080),
        "AppContainer": bool(dll_chars & 0x1000),
    }


def _decode_file_characteristics(chars: int) -> list[str]:
    return [name for bit, name in PE_FILE_CHARACTERISTICS if chars & bit]


def _parse_authenticode(data: bytes, sec_offset: int, sec_size: int) -> dict[str, Any]:
    sig_info: dict[str, Any] = {
        "signed": False,
        "offset": f"0x{sec_offset:x}" if sec_offset else None,
        "size": sec_size,
        "certificates": [],
    }
    if not sec_offset or sec_size <= 8 or sec_offset + sec_size > len(data):
        return sig_info

    sig_info["signed"] = True
    win_cert_len, revision, cert_type = struct.unpack_from("<IHH", data, sec_offset)
    sig_info["revision"] = f"0x{revision:04x}"
    sig_info["cert_type"] = "PKCS#7 (Authenticode)" if cert_type == 2 else f"0x{cert_type:04x}"

    pkcs7_blob = data[sec_offset + 8 : min(len(data), sec_offset + win_cert_len)]
    if pkcs7 is not None and pkcs7_blob:
        try:
            certs = pkcs7.load_der_pkcs7_certificates(pkcs7_blob)
            for cert in certs:
                sig_info["certificates"].append(
                    {
                        "subject": cert.subject.rfc4514_string(),
                        "issuer": cert.issuer.rfc4514_string(),
                        "serial": hex(cert.serial_number),
                        "not_before": str(getattr(cert, "not_valid_before_utc", cert.not_valid_before)),
                        "not_after": str(getattr(cert, "not_valid_after_utc", cert.not_valid_after)),
                        "sha256": cert.fingerprint(crypto_hashes.SHA256()).hex() if crypto_hashes else "",
                    }
                )
        except Exception as exc:
            sig_info["parse_note"] = f"Certificate parse note: {exc}"
    return sig_info


def _find_section_for_rva(sections: list[dict[str, Any]], rva: int) -> str:
    if rva == 0:
        return "—"
    for s in sections:
        va = int(s["virtual_address"], 16)
        vsize = max(int(s.get("virtual_size", 0)), int(s.get("raw_size", 0)))
        if va <= rva < va + vsize:
            return s["name"]
    return "—"


def _parse_pe_fallback(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "PE", "platform_hint": "windows"}
    if len(data) < 0x40:
        return info
    dos_header, dos_stub = _parse_dos_header_and_stub(data)
    info["dos_header"] = dos_header
    info["dos_stub"] = dos_stub

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return info

    machine, num_sections, timestamp, sym_ptr, num_syms, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    arch_name, bits = PE_MACHINES.get(machine, (f"0x{machine:04x}", 32))
    info["arch"] = arch_name
    info["bits"] = bits
    info["num_sections"] = num_sections
    info["timestamp"] = timestamp
    info["characteristics"] = f"0x{characteristics:04x}"

    try:
        compile_time = datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        compile_time = str(timestamp)
    info["compile_time"] = compile_time

    info["file_header"] = [
        {"name": "Machine", "type": "WORD", "value": f"0x{machine:04x}", "desc": arch_name},
        {"name": "NumberOfSections", "type": "WORD", "value": f"0x{num_sections:04x}", "desc": str(num_sections)},
        {"name": "TimeDateStamp", "type": "DWORD", "value": f"0x{timestamp:08x}", "desc": compile_time},
        {"name": "PointerToSymbolTable", "type": "DWORD", "value": f"0x{sym_ptr:08x}", "desc": "COFF symbol table offset"},
        {"name": "NumberOfSymbols", "type": "DWORD", "value": f"0x{num_syms:08x}", "desc": str(num_syms)},
        {"name": "SizeOfOptionalHeader", "type": "WORD", "value": f"0x{opt_size:04x}", "desc": f"{opt_size} bytes"},
        {"name": "Characteristics", "type": "WORD", "value": f"0x{characteristics:04x}", "desc": ", ".join(_decode_file_characteristics(characteristics))},
    ]

    opt_offset = e_lfanew + 24
    entry_rva = 0
    image_base = 0x400000
    size_of_headers = 0x400
    if opt_offset + 28 <= len(data):
        opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
        entry_rva = struct.unpack_from("<I", data, opt_offset + 16)[0]
        if opt_magic == 0x10B and opt_offset + 64 <= len(data):
            image_base = struct.unpack_from("<I", data, opt_offset + 28)[0]
            size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0]
        elif opt_magic == 0x20B and opt_offset + 64 <= len(data):
            image_base = struct.unpack_from("<Q", data, opt_offset + 24)[0]
            size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0]

    info["entry_point"] = f"0x{entry_rva:08x}"
    info["image_base"] = f"0x{image_base:x}"

    sections = []
    sec_offset = opt_offset + opt_size
    entry_file_offset = None
    last_raw_end = size_of_headers
    for i in range(min(num_sections, 64)):
        off = sec_offset + i * 40
        if off + 40 > len(data):
            break
        raw_name, vsize, vaddr, raw_size, raw_ptr, _, _, _, _, s_chars = struct.unpack_from("<8sIIIIIIHHI", data, off)
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sec_bytes = data[raw_ptr : raw_ptr + raw_size] if raw_ptr < len(data) else b""
        perms = (
            ("r" if s_chars & 0x40000000 else "-")
            + ("w" if s_chars & 0x80000000 else "-")
            + ("x" if s_chars & 0x20000000 else "-")
        )
        sections.append(
            {
                "name": name,
                "virtual_address": f"0x{vaddr:08x}",
                "virtual_size": vsize,
                "raw_offset": f"0x{raw_ptr:08x}",
                "raw_size": raw_size,
                "perms": perms,
                "characteristics": f"0x{s_chars:08x}",
                "entropy": calculate_entropy(sec_bytes),
            }
        )
        last_raw_end = max(last_raw_end, raw_ptr + raw_size)
        if vaddr <= entry_rva < vaddr + max(vsize, raw_size):
            entry_file_offset = raw_ptr + (entry_rva - vaddr)

    info["sections"] = sections
    info["memory_map"] = _build_memory_map(image_base, size_of_headers, sections)
    rich_entries = _parse_rich_header(data, e_lfanew)
    info["rich_header"] = rich_entries
    info["signatures"] = _detect_signatures(data, sections, [], [], rich_entries)
    info["extractables"] = _build_extractables(data, [], last_raw_end)

    if entry_file_offset is not None and entry_file_offset < len(data):
        info["disassembly"] = disassemble_bytes(
            data[entry_file_offset : entry_file_offset + 1024],
            arch=arch_name,
            base_addr=image_base + entry_rva,
        )
    return info


def _build_memory_map(image_base: int, size_of_headers: int, sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    mmap: list[dict[str, Any]] = [
        {
            "name": "PE Headers",
            "va_start": f"0x{image_base:08x}",
            "va_end": f"0x{image_base + size_of_headers:08x}",
            "rva": "0x00000000",
            "virtual_size": size_of_headers,
            "raw_offset": "0x00000000",
            "raw_size": size_of_headers,
            "perms": "r--",
        }
    ]
    for s in sections:
        rva = int(s["virtual_address"], 16)
        vsize = int(s["virtual_size"])
        mmap.append(
            {
                "name": s["name"],
                "va_start": f"0x{image_base + rva:08x}",
                "va_end": f"0x{image_base + rva + vsize:08x}",
                "rva": s["virtual_address"],
                "virtual_size": vsize,
                "raw_offset": s.get("raw_offset", "0x00000000"),
                "raw_size": int(s["raw_size"]),
                "perms": s.get("perms", "---"),
            }
        )
    return mmap


def _build_extractables(data: bytes, resources: list[dict[str, Any]], last_raw_end: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for idx, res in enumerate(resources):
        items.append(
            {
                "kind": "resource",
                "index": idx,
                "name": f"{res['type']}/{res['name']}",
                "offset": res.get("file_offset", "—"),
                "rva": res["rva"],
                "size": res["size"],
                "entropy": res["entropy"],
                "magic": res.get("magic", "Raw Data"),
            }
        )
    if 0 < last_raw_end < len(data):
        ov = data[last_raw_end:]
        items.append(
            {
                "kind": "overlay",
                "index": 0,
                "name": "PE Overlay (appended data)",
                "offset": f"0x{last_raw_end:08x}",
                "rva": "—",
                "size": len(ov),
                "entropy": calculate_entropy(ov[:256 * 1024]),
                "magic": _detect_magic(ov[:64]),
            }
        )
    return items


def _parse_pe_with_pefile(path: str, data: bytes) -> dict[str, Any]:
    pe = pefile.PE(path)
    dos_header, dos_stub = _parse_dos_header_and_stub(data)
    e_lfanew = pe.DOS_HEADER.e_lfanew
    rich_entries = _parse_rich_header(data, e_lfanew)

    machine = pe.FILE_HEADER.Machine
    arch_name, bits = PE_MACHINES.get(machine, (f"0x{machine:04x}", 32))
    opt = pe.OPTIONAL_HEADER
    entry_rva = opt.AddressOfEntryPoint
    image_base = opt.ImageBase
    ts = pe.FILE_HEADER.TimeDateStamp
    try:
        compile_time = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        compile_time = str(ts)

    try:
        imphash = pe.get_imphash()
    except Exception:
        imphash = ""

    subsystem_id = getattr(opt, "Subsystem", 0)
    dll_chars = getattr(opt, "DllCharacteristics", 0)
    file_chars = pe.FILE_HEADER.Characteristics
    pe_kind = "DLL" if (file_chars & 0x2000) else ("SYS (Driver)" if subsystem_id == 1 else "EXE")
    linker_ver = f"{getattr(opt, 'MajorLinkerVersion', 0)}.{getattr(opt, 'MinorLinkerVersion', 0)}"

    # IMAGE_FILE_HEADER structured rows
    file_header = [
        {"name": "Machine", "type": "WORD", "value": f"0x{machine:04x}", "desc": arch_name},
        {"name": "NumberOfSections", "type": "WORD", "value": f"0x{pe.FILE_HEADER.NumberOfSections:04x}", "desc": str(pe.FILE_HEADER.NumberOfSections)},
        {"name": "TimeDateStamp", "type": "DWORD", "value": f"0x{ts:08x}", "desc": compile_time},
        {"name": "PointerToSymbolTable", "type": "DWORD", "value": f"0x{pe.FILE_HEADER.PointerToSymbolTable:08x}", "desc": "COFF symbol table offset"},
        {"name": "NumberOfSymbols", "type": "DWORD", "value": f"0x{pe.FILE_HEADER.NumberOfSymbols:08x}", "desc": str(pe.FILE_HEADER.NumberOfSymbols)},
        {"name": "SizeOfOptionalHeader", "type": "WORD", "value": f"0x{pe.FILE_HEADER.SizeOfOptionalHeader:04x}", "desc": f"{pe.FILE_HEADER.SizeOfOptionalHeader} bytes"},
        {"name": "Characteristics", "type": "WORD", "value": f"0x{file_chars:04x}", "desc": ", ".join(_decode_file_characteristics(file_chars))},
    ]

    # IMAGE_OPTIONAL_HEADER structured rows
    opt_magic = getattr(opt, "Magic", 0)
    magic_label = "PE32 (0x10b)" if opt_magic == 0x10B else ("PE32+ / 64-bit (0x20b)" if opt_magic == 0x20B else f"0x{opt_magic:04x}")
    ptr_type = "ULONGLONG" if bits == 64 else "DWORD"
    optional_header = [
        {"name": "Magic", "type": "WORD", "value": f"0x{opt_magic:04x}", "desc": magic_label},
        {"name": "MajorLinkerVersion", "type": "BYTE", "value": f"0x{getattr(opt, 'MajorLinkerVersion', 0):02x}", "desc": str(getattr(opt, "MajorLinkerVersion", 0))},
        {"name": "MinorLinkerVersion", "type": "BYTE", "value": f"0x{getattr(opt, 'MinorLinkerVersion', 0):02x}", "desc": str(getattr(opt, "MinorLinkerVersion", 0))},
        {"name": "SizeOfCode", "type": "DWORD", "value": f"0x{getattr(opt, 'SizeOfCode', 0):08x}", "desc": f"{getattr(opt, 'SizeOfCode', 0)} bytes"},
        {"name": "SizeOfInitializedData", "type": "DWORD", "value": f"0x{getattr(opt, 'SizeOfInitializedData', 0):08x}", "desc": f"{getattr(opt, 'SizeOfInitializedData', 0)} bytes"},
        {"name": "SizeOfUninitializedData", "type": "DWORD", "value": f"0x{getattr(opt, 'SizeOfUninitializedData', 0):08x}", "desc": f"{getattr(opt, 'SizeOfUninitializedData', 0)} bytes"},
        {"name": "AddressOfEntryPoint", "type": "DWORD", "value": f"0x{entry_rva:08x}", "desc": f"VA 0x{image_base + entry_rva:x}"},
        {"name": "BaseOfCode", "type": "DWORD", "value": f"0x{getattr(opt, 'BaseOfCode', 0):08x}", "desc": "RVA of code section"},
    ]
    if hasattr(opt, "BaseOfData"):
        optional_header.append({"name": "BaseOfData", "type": "DWORD", "value": f"0x{opt.BaseOfData:08x}", "desc": "RVA of data section"})
    optional_header.extend(
        [
            {"name": "ImageBase", "type": ptr_type, "value": f"0x{image_base:x}", "desc": "Preferred load address"},
            {"name": "SectionAlignment", "type": "DWORD", "value": f"0x{getattr(opt, 'SectionAlignment', 0):08x}", "desc": f"{getattr(opt, 'SectionAlignment', 0)} bytes"},
            {"name": "FileAlignment", "type": "DWORD", "value": f"0x{getattr(opt, 'FileAlignment', 0):08x}", "desc": f"{getattr(opt, 'FileAlignment', 0)} bytes"},
            {"name": "OSVersion", "type": "WORD.WORD", "value": f"{getattr(opt, 'MajorOperatingSystemVersion', 0)}.{getattr(opt, 'MinorOperatingSystemVersion', 0)}", "desc": "Minimum OS version"},
            {"name": "ImageVersion", "type": "WORD.WORD", "value": f"{getattr(opt, 'MajorImageVersion', 0)}.{getattr(opt, 'MinorImageVersion', 0)}", "desc": "Image version"},
            {"name": "SubsystemVersion", "type": "WORD.WORD", "value": f"{getattr(opt, 'MajorSubsystemVersion', 0)}.{getattr(opt, 'MinorSubsystemVersion', 0)}", "desc": "Subsystem version"},
            {"name": "SizeOfImage", "type": "DWORD", "value": f"0x{getattr(opt, 'SizeOfImage', 0):08x}", "desc": f"{getattr(opt, 'SizeOfImage', 0)} bytes"},
            {"name": "SizeOfHeaders", "type": "DWORD", "value": f"0x{getattr(opt, 'SizeOfHeaders', 0):08x}", "desc": f"{getattr(opt, 'SizeOfHeaders', 0)} bytes"},
            {"name": "CheckSum", "type": "DWORD", "value": f"0x{getattr(opt, 'CheckSum', 0):08x}", "desc": "Image checksum"},
            {"name": "Subsystem", "type": "WORD", "value": f"0x{subsystem_id:04x}", "desc": PE_SUBSYSTEMS.get(subsystem_id, "UNKNOWN")},
            {"name": "DllCharacteristics", "type": "WORD", "value": f"0x{dll_chars:04x}", "desc": ", ".join(k for k, v in _decode_mitigations(dll_chars).items() if v) or "None"},
            {"name": "SizeOfStackReserve", "type": ptr_type, "value": f"0x{getattr(opt, 'SizeOfStackReserve', 0):x}", "desc": f"{getattr(opt, 'SizeOfStackReserve', 0)} bytes"},
            {"name": "SizeOfStackCommit", "type": ptr_type, "value": f"0x{getattr(opt, 'SizeOfStackCommit', 0):x}", "desc": f"{getattr(opt, 'SizeOfStackCommit', 0)} bytes"},
            {"name": "SizeOfHeapReserve", "type": ptr_type, "value": f"0x{getattr(opt, 'SizeOfHeapReserve', 0):x}", "desc": f"{getattr(opt, 'SizeOfHeapReserve', 0)} bytes"},
            {"name": "SizeOfHeapCommit", "type": ptr_type, "value": f"0x{getattr(opt, 'SizeOfHeapCommit', 0):x}", "desc": f"{getattr(opt, 'SizeOfHeapCommit', 0)} bytes"},
            {"name": "NumberOfRvaAndSizes", "type": "DWORD", "value": f"0x{getattr(opt, 'NumberOfRvaAndSizes', 0):08x}", "desc": str(getattr(opt, "NumberOfRvaAndSizes", 0))},
        ]
    )

    # Sections
    sections = []
    last_raw_end = getattr(opt, "SizeOfHeaders", 0)
    for s in pe.sections:
        sec_data = s.get_data()
        perms = (
            ("r" if s.Characteristics & 0x40000000 else "-")
            + ("w" if s.Characteristics & 0x80000000 else "-")
            + ("x" if s.Characteristics & 0x20000000 else "-")
        )
        sections.append(
            {
                "name": s.Name.rstrip(b"\x00").decode("ascii", errors="replace"),
                "virtual_address": f"0x{s.VirtualAddress:08x}",
                "virtual_size": s.Misc_VirtualSize,
                "raw_offset": f"0x{s.PointerToRawData:08x}",
                "raw_size": s.SizeOfRawData,
                "perms": perms,
                "characteristics": f"0x{s.Characteristics:08x}",
                "entropy": calculate_entropy(sec_data),
            }
        )
        last_raw_end = max(last_raw_end, s.PointerToRawData + s.SizeOfRawData)

    # Data Directories (all 16)
    data_directories = []
    for idx, dd in enumerate(opt.DATA_DIRECTORY):
        dname = PE_DATA_DIRECTORY_NAMES[idx] if idx < len(PE_DATA_DIRECTORY_NAMES) else f"DIR_{idx}"
        rva = dd.VirtualAddress
        sec_name = "(file offset)" if idx == 4 and rva else _find_section_for_rva(sections, rva)
        data_directories.append(
            {
                "index": idx,
                "name": dname,
                "rva": f"0x{rva:08x}",
                "size": dd.Size,
                "section": sec_name,
            }
        )

    # Digital signature (Security Data Directory index 4)
    sec_dir = opt.DATA_DIRECTORY[4] if len(opt.DATA_DIRECTORY) > 4 else None
    signature = _parse_authenticode(
        data,
        sec_dir.VirtualAddress if sec_dir else 0,
        sec_dir.Size if sec_dir else 0,
    )

    # Imports
    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT[:60]:
            dll_name = entry.dll.decode("ascii", errors="replace")
            funcs = [
                (imp.name.decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}")
                for imp in entry.imports[:120]
            ]
            imports.append({"dll": dll_name, "functions": funcs})

    # Exports
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:120]:
            exports.append(
                {
                    "ordinal": exp.ordinal,
                    "name": exp.name.decode("ascii", errors="replace") if exp.name else f"ord_{exp.ordinal}",
                    "address": f"0x{image_base + exp.address:x}",
                }
            )

    # Resources
    resources = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries[:64]:
            type_name = str(res_type.name) if res_type.name else pefile.RESOURCE_TYPE.get(res_type.struct.Id, str(res_type.struct.Id))
            if not hasattr(res_type, "directory"):
                continue
            for res_id in res_type.directory.entries:
                id_name = str(res_id.name) if res_id.name else str(res_id.struct.Id)
                if not hasattr(res_id, "directory"):
                    continue
                for res_lang in res_id.directory.entries[:32]:
                    if len(resources) >= 512:  # a padded resource tree must not cost unbounded CPU
                        break
                    ds = res_lang.data.struct
                    rva = ds.OffsetToData
                    rsize = ds.Size
                    try:
                        foff = pe.get_offset_from_rva(rva)
                    except Exception:
                        foff = 0
                    rbytes = pe.get_data(rva, min(rsize, 64 * 1024)) if rsize > 0 else b""
                    resources.append(
                        {
                            "type": type_name,
                            "name": id_name,
                            "rva": f"0x{rva:08x}",
                            "file_offset": f"0x{foff:08x}",
                            "size": rsize,
                            "entropy": calculate_entropy(rbytes),
                            "magic": _detect_magic(rbytes[:64]),
                        }
                    )

    # Version info
    version_info: dict[str, str] = {}
    if hasattr(pe, "FileInfo"):
        for fi_list in pe.FileInfo:
            for fi in fi_list:
                if hasattr(fi, "StringTable"):
                    for st in fi.StringTable:
                        for k, v in st.entries.items():
                            version_info[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")

    # Exceptions (.pdata RUNTIME_FUNCTION entries)
    exceptions: list[dict[str, Any]] = []
    if len(opt.DATA_DIRECTORY) > 3:
        exc_dir = opt.DATA_DIRECTORY[3]
        if exc_dir.VirtualAddress and exc_dir.Size >= 12:
            raw_pdata = pe.get_data(exc_dir.VirtualAddress, min(exc_dir.Size, 12 * 300))
            for idx in range(0, len(raw_pdata) - 11, 12):
                begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", raw_pdata, idx)
                if begin_rva == 0 and end_rva == 0:
                    continue
                exceptions.append(
                    {
                        "index": idx // 12,
                        "begin": f"0x{begin_rva:08x}",
                        "end": f"0x{end_rva:08x}",
                        "size": max(0, end_rva - begin_rva),
                        "unwind_info": f"0x{unwind_rva:08x}",
                    }
                )

    # TLS Directory & Callbacks
    tls_info: dict[str, Any] | None = None
    tls_callbacks: list[dict[str, str]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
        ts_struct = pe.DIRECTORY_ENTRY_TLS.struct
        tls_info = {
            "StartAddressOfRawData": f"0x{ts_struct.StartAddressOfRawData:x}",
            "EndAddressOfRawData": f"0x{ts_struct.EndAddressOfRawData:x}",
            "AddressOfIndex": f"0x{ts_struct.AddressOfIndex:x}",
            "AddressOfCallBacks": f"0x{ts_struct.AddressOfCallBacks:x}",
            "SizeOfZeroFill": f"0x{ts_struct.SizeOfZeroFill:08x}",
            "Characteristics": f"0x{ts_struct.Characteristics:08x}",
        }
        cb_va = ts_struct.AddressOfCallBacks
        if cb_va and cb_va > image_base:
            cb_rva = cb_va - image_base
            ptr_size = 8 if bits == 64 else 4
            fmt = "<Q" if bits == 64 else "<I"
            for idx in range(32):
                raw_ptr = pe.get_data(cb_rva + idx * ptr_size, ptr_size)
                if len(raw_ptr) < ptr_size:
                    break
                val = struct.unpack(fmt, raw_ptr)[0]
                if val == 0:
                    break
                rva = val - image_base if val >= image_base else val
                tls_callbacks.append(
                    {
                        "index": str(idx),
                        "va": f"0x{val:x}",
                        "rva": f"0x{rva:08x}",
                        "section": _find_section_for_rva(sections, rva),
                    }
                )

    try:
        mapped = pe.get_memory_mapped_image(max_virtual_address=min(256 * 1024 * 1024, max(entry_rva + 4096, 0x10000)))
    except TypeError:  # older pefile without the limit argument
        mapped = pe.get_memory_mapped_image()
    code_slice = mapped[entry_rva : entry_rva + 1024] if entry_rva < len(mapped) else b""

    memory_map = _build_memory_map(image_base, getattr(opt, "SizeOfHeaders", 0), sections)
    signatures = _detect_signatures(data, sections, imports, data_directories, rich_entries, linker_ver)
    extractables = _build_extractables(data, resources[:60], last_raw_end)

    return {
        "format": f"PE ({pe_kind})",
        "platform_hint": "windows",
        "arch": arch_name,
        "bits": bits,
        "num_sections": pe.FILE_HEADER.NumberOfSections,
        "entry_point": f"0x{entry_rva:08x}",
        "image_base": f"0x{image_base:x}",
        "imphash": imphash,
        "compile_time": compile_time,
        "subsystem": PE_SUBSYSTEMS.get(subsystem_id, f"0x{subsystem_id:x}"),
        "mitigations": _decode_mitigations(dll_chars),
        "signature": signature,
        "signatures": signatures,
        "rich_header": rich_entries,
        "dos_header": dos_header,
        "dos_stub": dos_stub,
        "file_header": file_header,
        "optional_header": optional_header,
        "data_directories": data_directories,
        "memory_map": memory_map,
        "version_info": version_info,
        "resources": resources[:60],
        "extractables": extractables,
        "exports": exports,
        "exceptions": exceptions,
        "tls": tls_info,
        "tls_callbacks": tls_callbacks,
        "sections": sections,
        "imports": imports,
        "disassembly": disassemble_bytes(code_slice, arch=arch_name, base_addr=image_base + entry_rva),
    }


ELF_PT_TYPES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
    4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY",
}

ELF_SH_TYPES = {
    0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB", 3: "SHT_STRTAB",
    4: "SHT_RELA", 5: "SHT_HASH", 6: "SHT_DYNAMIC", 7: "SHT_NOTE",
    8: "SHT_NOBITS", 9: "SHT_REL", 11: "SHT_DYNSYM", 14: "SHT_INIT_ARRAY",
    15: "SHT_FINI_ARRAY", 0x6FFFFFF6: "SHT_GNU_HASH",
}

ELF_DT_TAGS = {
    1: "DT_NEEDED", 2: "DT_PLTRELSZ", 3: "DT_PLTGOT", 5: "DT_STRTAB",
    6: "DT_SYMTAB", 12: "DT_INIT", 13: "DT_FINI", 14: "DT_SONAME",
    15: "DT_RPATH", 25: "DT_INIT_ARRAY", 26: "DT_FINI_ARRAY",
    29: "DT_RUNPATH", 30: "DT_FLAGS", 0x6FFFFFFB: "DT_FLAGS_1",
}


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = min(len(buf), off + 128)
    return buf[off:end].decode("utf-8", errors="replace")


def _parse_elf(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "ELF", "platform_hint": "linux"}
    if len(data) < 52:
        return info

    ei_class = data[4]
    ei_data = data[5]
    ei_osabi = data[7]
    endian = "<" if ei_data == 1 else ">"
    bits = 64 if ei_class == 2 else 32

    if bits == 64 and len(data) >= 64:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIIIIIHHHHHH", data, 16
        )

    arch_name, _ = ELF_MACHINES.get(e_machine, (f"0x{e_machine:04x}", f"{bits}-bit"))
    elf_types = {1: "REL", 2: "EXEC", 3: "DYN (PIE/Shared)", 4: "CORE"}

    if ei_osabi == 9:
        platform_hint = "freebsd"
    elif arch_name in ("ARM", "ARM64"):
        platform_hint = "android"
    else:
        platform_hint = "linux"

    elf_header = [
        {"name": "EI_CLASS", "type": "BYTE", "value": f"0x{ei_class:02x}", "desc": f"{bits}-bit ELF"},
        {"name": "EI_DATA", "type": "BYTE", "value": f"0x{ei_data:02x}", "desc": "Little Endian" if endian == "<" else "Big Endian"},
        {"name": "EI_OSABI", "type": "BYTE", "value": f"0x{ei_osabi:02x}", "desc": platform_hint},
        {"name": "e_type", "type": "Elf_Half", "value": f"0x{e_type:04x}", "desc": elf_types.get(e_type, str(e_type))},
        {"name": "e_machine", "type": "Elf_Half", "value": f"0x{e_machine:04x}", "desc": arch_name},
        {"name": "e_version", "type": "Elf_Word", "value": f"0x{e_version:08x}", "desc": "Current version"},
        {"name": "e_entry", "type": "Elf_Addr", "value": f"0x{e_entry:x}", "desc": "Entry point virtual address"},
        {"name": "e_phoff", "type": "Elf_Off", "value": f"0x{e_phoff:x}", "desc": f"Program header offset ({e_phnum} entries)"},
        {"name": "e_shoff", "type": "Elf_Off", "value": f"0x{e_shoff:x}", "desc": f"Section header offset ({e_shnum} entries)"},
        {"name": "e_flags", "type": "Elf_Word", "value": f"0x{e_flags:08x}", "desc": "Processor-specific flags"},
        {"name": "e_ehsize", "type": "Elf_Half", "value": f"0x{e_ehsize:04x}", "desc": f"{e_ehsize} bytes"},
        {"name": "e_shstrndx", "type": "Elf_Half", "value": f"0x{e_shstrndx:04x}", "desc": "Section name string table index"},
    ]

    # Program headers
    program_headers: list[dict[str, Any]] = []
    memory_map: list[dict[str, Any]] = []
    if e_phoff and e_phentsize and e_phnum:
        for i in range(min(e_phnum, 64)):
            off = e_phoff + i * e_phentsize
            if bits == 64 and off + 56 <= len(data):
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(f"{endian}IIQQQQQQ", data, off)
            elif bits == 32 and off + 32 <= len(data):
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(f"{endian}IIIIIIII", data, off)
            else:
                break
            perms = ("r" if p_flags & 4 else "-") + ("w" if p_flags & 2 else "-") + ("x" if p_flags & 1 else "-")
            tname = ELF_PT_TYPES.get(p_type, f"0x{p_type:x}")
            program_headers.append(
                {
                    "index": i,
                    "type": tname,
                    "perms": perms,
                    "offset": f"0x{p_offset:08x}",
                    "vaddr": f"0x{p_vaddr:08x}",
                    "filesz": p_filesz,
                    "memsz": p_memsz,
                    "align": f"0x{p_align:x}",
                }
            )
            if p_type == 1:  # PT_LOAD
                memory_map.append(
                    {
                        "name": f"LOAD_{i} ({perms})",
                        "va_start": f"0x{p_vaddr:08x}",
                        "va_end": f"0x{p_vaddr + p_memsz:08x}",
                        "rva": f"0x{p_vaddr:08x}",
                        "virtual_size": p_memsz,
                        "raw_offset": f"0x{p_offset:08x}",
                        "raw_size": p_filesz,
                        "perms": perms,
                    }
                )

    # Section headers
    raw_sh: list[dict[str, Any]] = []
    if e_shoff and e_shentsize and e_shnum:
        for i in range(min(e_shnum, 128)):
            off = e_shoff + i * e_shentsize
            if bits == 64 and off + 64 <= len(data):
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    f"{endian}IIQQQQIIQQ", data, off
                )
            elif bits == 32 and off + 40 <= len(data):
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    f"{endian}IIIIIIIIII", data, off
                )
            else:
                break
            raw_sh.append(
                {
                    "sh_name": sh_name, "sh_type": sh_type, "sh_flags": sh_flags,
                    "sh_addr": sh_addr, "sh_offset": sh_offset, "sh_size": sh_size,
                    "sh_link": sh_link, "sh_entsize": sh_entsize,
                }
            )

    shstrtab = b""
    if 0 <= e_shstrndx < len(raw_sh):
        s_off = raw_sh[e_shstrndx]["sh_offset"]
        s_sz = raw_sh[e_shstrndx]["sh_size"]
        if s_off + s_sz <= len(data):
            shstrtab = data[s_off : s_off + s_sz]

    sections: list[dict[str, Any]] = []
    dynamic: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    needed_libs: list[str] = []

    for idx, sh in enumerate(raw_sh):
        name = _read_cstr(shstrtab, sh["sh_name"]) or f"sec_{idx}"
        if idx == 0 and sh["sh_type"] == 0:
            continue
        sh_off, sh_sz, sh_flags = sh["sh_offset"], sh["sh_size"], sh["sh_flags"]
        sec_bytes = data[sh_off : sh_off + sh_sz] if (sh["sh_type"] != 8 and sh_off < len(data)) else b""
        perms = ("r" if sh_flags & 2 else "-") + ("w" if sh_flags & 1 else "-") + ("x" if sh_flags & 4 else "-")
        sections.append(
            {
                "name": name,
                "type": ELF_SH_TYPES.get(sh["sh_type"], f"0x{sh['sh_type']:x}"),
                "virtual_address": f"0x{sh['sh_addr']:08x}",
                "virtual_size": sh_sz,
                "raw_offset": f"0x{sh_off:08x}",
                "raw_size": 0 if sh["sh_type"] == 8 else sh_sz,
                "perms": perms,
                "characteristics": f"0x{sh_flags:x}",
                "entropy": calculate_entropy(sec_bytes),
            }
        )

        # Parse .dynamic
        if sh["sh_type"] == 6 and sh["sh_entsize"] in (8, 16):
            dynstr = b""
            if 0 <= sh["sh_link"] < len(raw_sh):
                ds = raw_sh[sh["sh_link"]]
                dynstr = data[ds["sh_offset"] : ds["sh_offset"] + ds["sh_size"]]
            step = 16 if bits == 64 else 8
            fmt = f"{endian}qQ" if bits == 64 else f"{endian}iI"
            for o in range(sh_off, min(len(data), sh_off + sh_sz) - step + 1, step):
                if len(dynamic) >= 512:
                    break
                tag, val = struct.unpack_from(fmt, data, o)
                if tag == 0:
                    break
                tag_name = ELF_DT_TAGS.get(tag, f"0x{tag:x}")
                val_str = _read_cstr(dynstr, val) if tag in (1, 14, 15, 29) else f"0x{val:x}"
                if tag == 1 and val_str:
                    needed_libs.append(val_str)
                dynamic.append({"tag": tag_name, "value": val_str})

        # Parse .dynsym / .symtab
        if sh["sh_type"] in (2, 11) and len(symbols) < 200:
            strtab = b""
            if 0 <= sh["sh_link"] < len(raw_sh):
                st = raw_sh[sh["sh_link"]]
                strtab = data[st["sh_offset"] : st["sh_offset"] + st["sh_size"]]
            step = 24 if bits == 64 else 16
            for o in range(sh_off, min(len(data), sh_off + sh_sz) - step + 1, step):
                if bits == 64:
                    st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(f"{endian}IBBHQQ", data, o)
                else:
                    st_name, st_value, st_size, st_info, _, st_shndx = struct.unpack_from(f"{endian}IIIBBH", data, o)
                sname = _read_cstr(strtab, st_name)
                if not sname:
                    continue
                bind = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(st_info >> 4, str(st_info >> 4))
                stype = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION"}.get(st_info & 0xF, str(st_info & 0xF))
                symbols.append(
                    {
                        "name": sname,
                        "bind": bind,
                        "type": stype,
                        "address": f"0x{st_value:x}",
                        "size": st_size,
                        "table": name,
                    }
                )
                if len(symbols) >= 200:
                    break

    imports = [{"dll": lib, "functions": [s["name"] for s in symbols if s["address"] == "0x0" and s["type"] == "FUNC"][:40]} for lib in needed_libs] if needed_libs else []

    info.update(
        {
            "arch": arch_name,
            "bits": bits,
            "endian": "little" if endian == "<" else "big",
            "elf_type": elf_types.get(e_type, str(e_type)),
            "entry_point": f"0x{e_entry:x}",
            "platform_hint": platform_hint,
            "elf_header": elf_header,
            "program_headers": program_headers,
            "sections": sections,
            "dynamic": dynamic[:100],
            "symbols": symbols,
            "imports": imports,
            "memory_map": memory_map,
        }
    )

    offset = e_entry if 0 < e_entry < len(data) else 0x100
    if offset >= len(data):
        offset = 0
    info["disassembly"] = disassemble_bytes(
        data[offset : offset + 1024],
        arch=arch_name,
        base_addr=e_entry or offset,
        endian="little" if endian == "<" else "big",
    )
    return info


MACHO_LC_NAMES = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB",
    0xD: "LC_ID_DYLIB", 0xE: "LC_LOAD_DYLINKER", 0x19: "LC_SEGMENT_64",
    0x1B: "LC_UUID", 0x1D: "LC_CODE_SIGNATURE", 0x22: "LC_DYLD_INFO",
    0x80000022: "LC_DYLD_INFO_ONLY", 0x80000028: "LC_MAIN", 0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS", 0x29: "LC_DATA_IN_CODE",
    0x2A: "LC_SOURCE_VERSION", 0x32: "LC_BUILD_VERSION", 0x80000018: "LC_LOAD_WEAK_DYLIB",
    0x8000001F: "LC_REEXPORT_DYLIB", 0x8000001C: "LC_RPATH",
    0x80000033: "LC_DYLD_EXPORTS_TRIE", 0x80000034: "LC_DYLD_CHAINED_FIXUPS",
}

MACHO_FILETYPES = {
    1: "MH_OBJECT", 2: "MH_EXECUTE", 6: "MH_DYLIB", 7: "MH_DYLINKER", 8: "MH_BUNDLE",
}


def _parse_macho(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "Mach-O", "platform_hint": "ios"}
    if len(data) < 28:
        return info

    base_off = 0
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == 0xCAFEBABE and len(data) >= 28:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat > 0 and 8 + 20 <= len(data):
            _, _, slice_off, _, _ = struct.unpack_from(">IIIII", data, 8)
            if slice_off + 32 <= len(data):
                base_off = slice_off

    magic = struct.unpack_from("<I", data, base_off)[0]
    endian = "<" if magic in (0xFEEDFACE, 0xFEEDFACF) else ">"
    is_64 = magic in (0xFEEDFACF, 0xCFFAEDFE)
    hdr_size = 32 if is_64 else 28
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(f"{endian}IIIIII", data, base_off + 4)
    arch_name, bits = MACHO_CPUS.get(cputype, (f"0x{cputype:x}", 64 if is_64 else 32))

    macho_header = [
        {"name": "magic", "type": "uint32", "value": f"0x{magic:08x}", "desc": "Mach-O 64-bit" if is_64 else "Mach-O 32-bit"},
        {"name": "cputype", "type": "cpu_type_t", "value": f"0x{cputype:08x}", "desc": arch_name},
        {"name": "cpusubtype", "type": "cpu_subtype_t", "value": f"0x{cpusubtype:08x}", "desc": str(cpusubtype)},
        {"name": "filetype", "type": "uint32", "value": f"0x{filetype:08x}", "desc": MACHO_FILETYPES.get(filetype, str(filetype))},
        {"name": "ncmds", "type": "uint32", "value": f"0x{ncmds:08x}", "desc": f"{ncmds} load commands"},
        {"name": "sizeofcmds", "type": "uint32", "value": f"0x{sizeofcmds:08x}", "desc": f"{sizeofcmds} bytes"},
        {"name": "flags", "type": "uint32", "value": f"0x{flags:08x}", "desc": "Mach-O header flags"},
    ]

    load_commands_list: list[dict[str, Any]] = []
    segments: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    dylibs: list[dict[str, Any]] = []
    memory_map: list[dict[str, Any]] = []
    entry_off = 0x1000

    off = base_off + hdr_size
    for idx in range(min(ncmds, 256)):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        cname = MACHO_LC_NAMES.get(cmd, f"0x{cmd:x}")
        detail = ""

        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname_b, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                f"{endian}16sQQQQIIII", data, off + 8
            )
            segname = segname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            perms = ("r" if initprot & 1 else "-") + ("w" if initprot & 2 else "-") + ("x" if initprot & 4 else "-")
            detail = f"{segname} vm=0x{vmaddr:x} size={vmsize} ({perms})"
            segments.append(
                {
                    "name": segname, "vmaddr": f"0x{vmaddr:x}", "vmsize": vmsize,
                    "fileoff": f"0x{fileoff:08x}", "filesize": filesize, "perms": perms, "nsects": nsects,
                }
            )
            if vmsize > 0:
                memory_map.append(
                    {
                        "name": segname, "va_start": f"0x{vmaddr:x}", "va_end": f"0x{vmaddr + vmsize:x}",
                        "rva": f"0x{vmaddr:x}", "virtual_size": vmsize, "raw_offset": f"0x{fileoff:08x}",
                        "raw_size": filesize, "perms": perms,
                    }
                )
            sec_off = off + 72
            for _ in range(min(nsects, 64)):
                if sec_off + 80 > off + cmdsize:
                    break
                sn_b, sgn_b, s_addr, s_size, s_off = struct.unpack_from(f"{endian}16s16sQQI", data, sec_off)
                sn = sn_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                sgn = sgn_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                s_bytes = data[base_off + s_off : base_off + s_off + min(s_size, 1024 * 1024)] if (s_off and base_off + s_off < len(data)) else b""
                sections.append(
                    {
                        "name": f"{sgn},{sn}", "virtual_address": f"0x{s_addr:x}", "virtual_size": s_size,
                        "raw_offset": f"0x{s_off:08x}", "raw_size": s_size, "perms": perms,
                        "characteristics": f"0x{initprot:x}", "entropy": calculate_entropy(s_bytes),
                    }
                )
                sec_off += 80
        elif cmd in (0xC, 0xD, 0x80000018, 0x8000001F) and cmdsize >= 24:
            str_off, ts, cur_ver, compat_ver = struct.unpack_from(f"{endian}IIII", data, off + 8)
            dpath = _read_cstr(data, off + str_off)
            ver = f"{(cur_ver >> 16) & 0xFFFF}.{(cur_ver >> 8) & 0xFF}.{cur_ver & 0xFF}"
            detail = f"{dpath} ({ver})"
            dylibs.append({"cmd": cname, "path": dpath, "version": ver})
        elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
            entryoff, stacksize = struct.unpack_from(f"{endian}QQ", data, off + 8)
            entry_off = entryoff
            detail = f"entryoff=0x{entryoff:x} stacksize=0x{stacksize:x}"
        elif cmd == 0x1B and cmdsize >= 24:  # LC_UUID
            detail = data[off + 8 : off + 24].hex()

        load_commands_list.append({"index": idx, "cmd": cname, "size": cmdsize, "detail": detail})
        off += cmdsize

    imports = [{"dll": d["path"], "functions": []} for d in dylibs]

    info.update(
        {
            "arch": arch_name,
            "bits": bits,
            "load_commands": ncmds,
            "flags": f"0x{flags:08x}",
            "entry_point": f"0x{entry_off:x}",
            "platform_hint": "ios" if arch_name in ("ARM", "ARM64") else "macos",
            "macho_header": macho_header,
            "load_commands_list": load_commands_list,
            "segments": segments,
            "dylibs": dylibs,
            "sections": sections,
            "imports": imports,
            "memory_map": memory_map,
            "disassembly": disassemble_bytes(
                data[base_off + entry_off : base_off + entry_off + 1024] if base_off + entry_off < len(data) else data[base_off + hdr_size : base_off + hdr_size + 512],
                arch=arch_name,
                base_addr=entry_off,
            ),
        }
    )
    return info


def search_binary(path: str, query: str, mode: str = "ascii", max_hits: int = 200) -> dict[str, Any]:
    """Search for ASCII, UTF-16LE, or Hex byte patterns inside a binary."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")
    if not query:
        raise ValueError("Search query cannot be empty")

    mode_l = (mode or "ascii").lower()
    if mode_l == "hex":
        cleaned = re.sub(r"[^0-9a-fA-F]", "", query)
        if not cleaned or len(cleaned) % 2 != 0:
            raise ValueError("Hex query must contain an even number of hex digits (e.g. '4d 5a 90 00')")
        needle = bytes.fromhex(cleaned)
    elif mode_l in ("utf16", "utf-16", "utf16le", "unicode"):
        needle = query.encode("utf-16le")
    else:
        needle = query.encode("utf-8")

    with open(path, "rb") as f:
        data = f.read()

    hits: list[dict[str, Any]] = []
    start = 0
    while len(hits) < max_hits:
        pos = data.find(needle, start)
        if pos == -1:
            break
        ctx_start = max(0, pos - 8)
        ctx_end = min(len(data), pos + len(needle) + 16)
        ctx = data[ctx_start:ctx_end]
        hits.append(
            {
                "offset": f"0x{pos:08x}",
                "offset_dec": pos,
                "hex": ctx.hex(" "),
                "ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in ctx),
            }
        )
        start = pos + 1

    return {
        "query": query,
        "mode": mode_l,
        "pattern_hex": needle.hex(" "),
        "count": len(hits),
        "truncated": len(hits) >= max_hits,
        "hits": hits,
    }


def _extract_axml_strings(manifest_bytes: bytes) -> list[str]:
    """Extract UTF-16LE & ASCII strings from Android binary XML (AndroidManifest.xml)."""
    found: list[str] = []
    seen: set[str] = set()
    for m in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", manifest_bytes):
        s = m.decode("utf-16le", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            found.append(s)
    for m in re.findall(rb"[\x20-\x7e]{5,}", manifest_bytes):
        s = m.decode("ascii", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            found.append(s)
    return found


def _parse_apk(path: str, data: bytes) -> dict[str, Any]:
    """Parse an Android APK archive: DEX files, native .so libraries, permissions & cert."""
    dex_files: list[dict[str, Any]] = []
    native_libs: list[dict[str, Any]] = []
    permissions: list[str] = []
    extractables: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    strings_out: list[str] = []
    abis: set[str] = set()
    sig_info: dict[str, Any] = {"signed": False, "certificates": []}

    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        ext_idx = 0

        for zi in infos:
            name = zi.filename
            if name == "AndroidManifest.xml":
                raw = _zip_prefix(zf, name, 16 * 1024 * 1024)
                m_strs = _extract_axml_strings(raw)
                for s in m_strs:
                    if "permission." in s or s.startswith("android.permission."):
                        if s not in permissions:
                            permissions.append(s)
                strings_out.extend(m_strs[:120])
            elif name.endswith(".dex"):
                raw = _zip_prefix(zf, name)  # entropy/strings only need the head of the entry
                ent = calculate_entropy(raw[:256 * 1024])
                dex_files.append({"name": name, "size": zi.file_size, "entropy": ent})
                sections.append({
                    "name": name, "virtual_address": "0x00000000", "virtual_size": zi.file_size,
                    "raw_offset": f"0x{zi.header_offset:08x}", "raw_size": zi.compress_size,
                    "perms": "r-x", "characteristics": "DEX", "entropy": ent,
                })
                extractables.append({
                    "kind": "apk_entry", "index": ext_idx, "name": name,
                    "offset": f"0x{zi.header_offset:08x}", "rva": "—", "size": zi.file_size,
                    "entropy": ent, "magic": "Android DEX Bytecode",
                })
                ext_idx += 1
                if len(strings_out) < 300:
                    strings_out.extend(extract_strings(raw[:512 * 1024], min_len=5, limit=150))
            elif name.startswith("lib/") and name.endswith(".so"):
                parts = name.split("/")
                abi = parts[1] if len(parts) >= 3 else "unknown"
                abis.add(abi)
                raw = _zip_prefix(zf, name)
                ent = calculate_entropy(raw[:256 * 1024])
                native_libs.append({"abi": abi, "name": name, "size": zi.file_size, "entropy": ent})
                sections.append({
                    "name": os.path.basename(name), "virtual_address": "0x00000000", "virtual_size": zi.file_size,
                    "raw_offset": f"0x{zi.header_offset:08x}", "raw_size": zi.compress_size,
                    "perms": "r-x", "characteristics": f"ELF ({abi})", "entropy": ent,
                })
                extractables.append({
                    "kind": "apk_entry", "index": ext_idx, "name": name,
                    "offset": f"0x{zi.header_offset:08x}", "rva": "—", "size": zi.file_size,
                    "entropy": ent, "magic": f"ELF Native Lib ({abi})",
                })
                ext_idx += 1
            elif name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                raw = _zip_prefix(zf, name, 4 * 1024 * 1024)
                sig_info["signed"] = True
                sig_info["cert_type"] = f"APK v1 ({os.path.basename(name)})"
                sig_info["size"] = len(raw)
                if pkcs7 is not None:
                    try:
                        for cert in pkcs7.load_der_pkcs7_certificates(raw):
                            sig_info["certificates"].append({
                                "subject": cert.subject.rfc4514_string(),
                                "issuer": cert.issuer.rfc4514_string(),
                                "serial": hex(cert.serial_number),
                                "not_before": str(getattr(cert, "not_valid_before_utc", cert.not_valid_before)),
                                "not_after": str(getattr(cert, "not_valid_after_utc", cert.not_valid_after)),
                                "sha256": cert.fingerprint(crypto_hashes.SHA256()).hex() if crypto_hashes else "",
                            })
                    except Exception:
                        pass

    if "arm64-v8a" in abis:
        arch, bits = "ARM64", 64
    elif "armeabi-v7a" in abis or "armeabi" in abis:
        arch, bits = "ARM", 32
    elif "x86_64" in abis:
        arch, bits = "x86_64", 64
    elif "x86" in abis:
        arch, bits = "x86", 32
    else:
        arch, bits = "Dalvik/DEX", 64

    sigs = [
        {"category": "Package", "name": "Android APK", "detail": f"{len(dex_files)} DEX file(s), {len(native_libs)} native .so lib(s), {len(permissions)} permission(s)"},
    ]
    if abis:
        sigs.append({"category": "Native ABIs", "name": ", ".join(sorted(abis)), "detail": "Extract any .so in Extractor -> Load Sample for ELF/CFG/Pseudo-C"})

    imports = []
    if permissions:
        imports.append({"dll": "AndroidManifest.xml (Permissions)", "functions": permissions[:80]})
    if native_libs:
        imports.append({"dll": "Native Libraries (.so)", "functions": [n["name"] for n in native_libs[:80]]})

    dedup_strings = list(dict.fromkeys(strings_out))[:300]

    smali_disasm: list[dict[str, str]] = []
    try:
        from sandanalyze.dex_analyzer import disassemble_dex_preview

        smali_disasm = disassemble_dex_preview(path, max_instructions=90)
    except Exception:
        pass

    return {
        "format": "APK (Android)",
        "platform_hint": "android",
        "arch": arch,
        "bits": bits,
        "entry_point": "classes.dex",
        "signature": sig_info,
        "signatures": sigs,
        "sections": sections[:60],
        "imports": imports,
        "extractables": extractables[:80],
        "strings": dedup_strings,
        "disassembly": smali_disasm,
        "apk_info": {
            "dex_files": dex_files,
            "native_libs": native_libs,
            "abis": sorted(abis),
            "permissions": permissions,
        },
    }


def _parse_ipa(path: str, data: bytes) -> dict[str, Any]:
    """Parse an iOS app archive (an IPA or a zipped .app): identity, entitlements, signing, embedded code."""
    from sandanalyze.ios_analyzer import analyze_ipa

    info = analyze_ipa(path)
    archs = info.get("archs") or []
    if len(archs) == 1:
        arch = {"arm64": "ARM64", "x86_64": "x86_64"}.get(archs[0], archs[0].upper())
        bits = 32 if archs[0] in ("x86", "arm") else 64
    elif archs:
        arch, bits = f"Universal ({', '.join(archs)})", 64
    else:
        arch, bits = "iOS App", None

    labels = {
        "executable": "App executable", "extension": "App extension", "framework": "Framework",
        "privacy manifest": "Privacy manifest", "provisioning profile": "Provisioning profile", "Info.plist": "Info.plist",
    }
    sections: list[dict[str, Any]] = []
    extractables: list[dict[str, Any]] = []
    strings_out: list[str] = []
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        for index, member in enumerate(info.get("members", [])):
            try:
                head = _zip_prefix(zf, member["path"], 512 * 1024)
            except Exception:
                head = b""
            entropy = calculate_entropy(head[:256 * 1024])
            code = member["kind"] in ("executable", "extension", "framework")
            sections.append({
                "name": os.path.basename(member["path"]), "virtual_address": "0x00000000", "virtual_size": member["size"],
                "raw_offset": f"0x{member['offset']:08x}", "raw_size": member["compressed"],
                "perms": "r-x" if code else "r--", "characteristics": labels[member["kind"]], "entropy": entropy,
            })
            extractables.append({
                "kind": "ipa_entry", "index": index, "name": member["path"], "offset": f"0x{member['offset']:08x}",
                "rva": "—", "size": member["size"], "entropy": entropy, "magic": labels[member["kind"]],
            })
        executable_path = (info.get("executable") or {}).get("path") or ""
        if executable_path in names:
            strings_out = extract_strings(_zip_prefix(zf, executable_path, 4 * 1024 * 1024), min_len=5, limit=300)

    signature = info.get("code_signature") or {}
    directories = signature.get("code_directories") or []
    team = next((entry["team_id"] for entry in directories if entry.get("team_id")), "")
    provisioning = info.get("provisioning") or {}
    security = info.get("security") or {}
    signatures = [
        {
            "category": "Package",
            "name": "iOS App (IPA)",
            "detail": f"{len(info.get('frameworks', []))} framework(s), {len(info.get('extensions', []))} extension(s), "
            f"{len(info.get('permissions', []))} declared permission(s)",
        }
    ]
    if provisioning.get("present"):
        devices = provisioning.get("device_count")
        signatures.append(
            {
                "category": "Provisioning",
                "name": f"{provisioning.get('distribution', '')} profile".strip(),
                "detail": f"{provisioning.get('team_name', '')} ({provisioning.get('team_id', '')}), "
                f"{devices if devices is not None else 'all'} device(s), expires {str(provisioning.get('expires', ''))[:10]}",
            }
        )
    if signature.get("present"):
        hashes = ", ".join(sorted({entry["hash_type"] for entry in directories}))
        signatures.append({"category": "Code Signature", "name": team or "no team identifier", "detail": f"{hashes or 'unknown hash'}, {len(signature.get('certificates', []))} certificate(s)"})

    imports: list[dict[str, Any]] = []
    if info.get("linked_libraries"):
        imports.append({"dll": "Linked frameworks and libraries", "functions": [item["path"] for item in info["linked_libraries"]][:80]})
    if info.get("imports"):
        imports.append({"dll": "Imported symbols", "functions": info["imports"][:200]})

    return {
        "format": "IPA (iOS App)",
        "platform_hint": "ios",
        "arch": arch,
        "bits": bits,
        "entry_point": os.path.basename((info.get("executable") or {}).get("path") or ""),
        "signature": {
            "signed": bool(signature.get("present")),
            "cert_type": "Apple code signature" if signature.get("present") else "",
            "certificates": provisioning.get("certificates") or signature.get("certificates") or [],
        },
        "signatures": signatures,
        "sections": sections[:60],
        "imports": imports,
        "extractables": extractables[:80],
        "strings": strings_out,
        "mitigations": _ios_mitigations(security),
        "ios_info": info,
    }


def _ios_mitigations(security: dict[str, Any]) -> dict[str, bool]:
    if not security:
        return {}
    return {
        "PIE (ASLR)": bool(security.get("pie")),
        "Stack Canary": bool(security.get("stack_canary")),
        "Heap Execution Blocked": bool(security.get("heap_execution_blocked")),
        "Hardened Runtime": bool(security.get("hardened_runtime")),
    }


def _add_ios_analysis(path: str, result: dict[str, Any]) -> None:
    """What a bare Mach-O reveals beyond its structure: platform, imported symbols and, for iOS, the app analysis."""
    from sandanalyze.ios_analyzer import analyze_ios_binary

    try:
        info = analyze_ios_binary(path)
    except Exception as exc:
        result["parse_warning"] = f"iOS analysis warning: {exc}"
        return
    if not info.get("is_macho"):
        return
    if info.get("platform"):
        result["platform_hint"] = "ios" if info["platform"].startswith("iOS") else info["platform"].split(" (")[0].lower().replace(" ", "")
    # The Mach-O parser lists the linked libraries but leaves their symbol table out.
    if info.get("imports"):
        result["imports"] = [{"dll": "Imported symbols", "functions": info["imports"][:400]}]
    if info.get("platform_id") in (2, 3, 4, 5, 7, 8, 9):
        result["ios_info"] = info
        result["mitigations"] = _ios_mitigations(info.get("security") or {})


def extract_artifact(path: str, kind: str, index: int = 0) -> tuple[str, bytes]:
    """Extract a PE resource, PE overlay, or APK DEX/.so entry as raw bytes."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as f:
        data = f.read()

    base = os.path.splitext(os.path.basename(path))[0]

    if kind == "mem_module":
        from sandanalyze.memory_forensics import extract_memory_module

        return extract_memory_module(path, index=index)

    if kind == "apk_entry":
        with zipfile.ZipFile(path, "r") as zf:
            entries = [zi for zi in zf.infolist() if zi.filename.endswith(".dex") or (zi.filename.startswith("lib/") and zi.filename.endswith(".so"))]
            if index < 0 or index >= len(entries):
                raise ValueError(f"APK entry index {index} not found")
            zi = entries[index]
            raw = safe_zip_read(zf, zi.filename, max_bytes=64 * 1024 * 1024)
            safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{base}_{os.path.basename(zi.filename)}")
            return safe_name, raw

    if kind == "ipa_entry":
        from sandanalyze.ios_analyzer import ipa_members
        from sandanalyze.safe_io import assert_bounded_zip

        assert_bounded_zip(path)
        with zipfile.ZipFile(path, "r") as zf:
            members = ipa_members(zf)
            if index < 0 or index >= len(members):
                raise ValueError(f"IPA entry index {index} not found")
            member = members[index]
            raw = safe_zip_read(zf, member["path"], max_bytes=128 * 1024 * 1024, max_ratio=2000)
        leaf = os.path.basename(member["path"])
        stem = leaf if "." in leaf else f"{base}_{re.sub(r'[^a-zA-Z0-9_.-]+', '_', leaf)}"
        return stem, raw

    if kind == "overlay":
        if pefile is not None and data[:2] == b"MZ":
            pe = pefile.PE(path)
            ov_off = pe.get_overlay_data_start_offset()
            if ov_off is None or ov_off >= len(data):
                raise ValueError("No overlay present in PE")
            return f"{base}_overlay.bin", data[ov_off:]
        raise ValueError("Overlay extraction requires a PE file with pefile")

    if kind == "resource":
        if pefile is None or data[:2] != b"MZ":
            raise ValueError("Resource extraction requires a PE file with pefile")
        pe = pefile.PE(path)
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            raise ValueError("No resources present in PE")
        cur = 0
        for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries[:64]:
            type_name = str(res_type.name) if res_type.name else pefile.RESOURCE_TYPE.get(res_type.struct.Id, str(res_type.struct.Id))
            if not hasattr(res_type, "directory"):
                continue
            for res_id in res_type.directory.entries:
                id_name = str(res_id.name) if res_id.name else str(res_id.struct.Id)
                if not hasattr(res_id, "directory"):
                    continue
                for res_lang in res_id.directory.entries:
                    if cur == index:
                        ds = res_lang.data.struct
                        raw = pe.get_data(ds.OffsetToData, ds.Size)
                        safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{base}_res_{type_name}_{id_name}")
                        ext = ".zip" if raw[:4] == b"PK\x03\x04" else (".exe" if raw[:2] == b"MZ" else ".bin")
                        return f"{safe_name}{ext}", raw
                    cur += 1
        raise ValueError(f"Resource index {index} not found")

    raise ValueError(f"Unsupported artifact kind: {kind}")


def _compute_hashes_streaming(path: str) -> dict[str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def inspect_binary(path: str) -> dict[str, Any]:
    """Perform comprehensive static analysis on a file (with fast streaming path for large RAM dumps)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    file_size = os.path.getsize(path)
    from sandanalyze.disk_image import detect_disk_container
    from sandanalyze.memory_forensics import detect_memory_image

    with open(path, "rb") as f:
        head4k = f.read(4096)
    mem_det_pre = detect_memory_image(path, head=head4k)
    disk_det_pre = detect_disk_container(path, head=head4k)

    # For large RAM/disk images (>32 MB), avoid loading 512 MB+ into memory for entropy/strings
    structured = (
        head4k[:2] == b"MZ" or head4k[:4] == b"\x7fELF" or head4k[:4] == b"dex\n" or head4k[:4] == b"PK\x03\x04"
        or head4k[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe")
    )
    big_blob = file_size > 64 * 1024 * 1024 and not structured
    if (mem_det_pre["is_memory_image"] or disk_det_pre["is_container"] or big_blob) and file_size > 32 * 1024 * 1024:
        with open(path, "rb") as f:
            data = f.read(16 * 1024 * 1024)
        hashes = _compute_hashes_streaming(path)
    else:
        with open(path, "rb") as f:
            data = f.read()
        hashes = compute_hashes(data)

    result: dict[str, Any] = {
        "filename": os.path.basename(path),
        "path": path,
        "size": file_size,
        "entropy": calculate_entropy(data),
        "entropy_profile": compute_entropy_profile(data),
        "hashes": hashes,
        "strings": extract_strings(data),
        "hexdump": format_hexdump(data, max_bytes=1024),
        "format": "Raw / Binary",
        "arch": "unknown",
        "bits": None,
        "platform_hint": "windows_disk",
        "sections": [],
        "imports": [],
        "exports": [],
        "exceptions": [],
        "data_directories": [],
        "memory_map": [],
        "signatures": [],
        "extractables": [],
        "disassembly": [],
    }

    if data[:2] == b"MZ":
        try:
            if pefile is not None:
                result.update(_parse_pe_with_pefile(path, data))
            else:
                result.update(_parse_pe_fallback(data))
        except Exception as exc:
            result["parse_warning"] = f"PE parse warning: {exc}"
            result.update(_parse_pe_fallback(data))
    elif data[:4] == b"\x7fELF" and not (len(data) >= 20 and struct.unpack_from("<H", data, 16)[0] == 4):
        result.update(_parse_elf(data))
    elif data[:4] in (
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
    ) and not (
        len(data) >= 16
        and data[:4] != b"\xca\xfe\xba\xbe"
        and struct.unpack_from(("<" if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else ">") + "I", data, 12)[0] == 4
    ):
        result.update(_parse_macho(data))
        _add_ios_analysis(path, result)
    elif data[:4] == b"dex\n":
        try:
            from sandanalyze.dex_analyzer import DexFile, disassemble_dex_preview

            dex = DexFile(data)
            result.update(
                {
                    "format": "DEX (Dalvik)",
                    "platform_hint": "android",
                    "arch": "Dalvik/Smali",
                    "bits": 32,
                    "entry_point": dex.defined_methods[0]["address"] if dex.defined_methods else "0x0",
                    "strings": dex.strings[:300],
                    "disassembly": disassemble_dex_preview(path, max_instructions=90),
                    "signatures": [{"category": "Bytecode", "name": "Android DEX", "detail": f"{len(dex.defined_methods)} methods, {len(dex.strings)} strings"}],
                }
            )
        except Exception as exc:
            result["parse_warning"] = f"DEX parse warning: {exc}"
    elif data[:4] == b"PK\x03\x04":
        try:
            from sandanalyze.doc_analyzer import analyze_document_file, detect_document_file
            from sandanalyze.ufed_analyzer import analyze_ufed_image, detect_ufed_image

            doc_det = detect_document_file(path, head=data[:2048])
            ufed_det = detect_ufed_image(path, head=data[:4096]) if not doc_det["is_doc"] else {"is_ufed": False}
            if doc_det["is_doc"]:
                dc = analyze_document_file(path)
                result["doc_info"] = dc
                result["format"] = dc["format"]
                result["arch"] = "Document (OOXML)"
                result["platform_hint"] = "document"
            elif ufed_det["is_ufed"]:
                uf = analyze_ufed_image(path)
                result["ufed_info"] = uf
                result["format"] = uf["format"]
                result["arch"] = "Mobile Forensics (UFED)"
                result["platform_hint"] = "mobile"
                result.setdefault("signatures", []).append(
                    {
                        "category": "Mobile Forensics",
                        "name": uf["format"],
                        "detail": (
                            f"Msgs={uf['summary']['message_count']} | Calls={uf['summary']['call_count']} | "
                            f"Contacts={uf['summary']['contact_count']} | Apps={uf['summary']['app_count']} | "
                            f"SQLite={uf['summary']['sqlite_count']} | Files={uf['summary']['file_count']}"
                        ),
                    }
                )
            else:
                with zipfile.ZipFile(path, "r") as zf:
                    names = set(zf.namelist())
                if "AndroidManifest.xml" in names or "classes.dex" in names or path.lower().endswith(".apk"):
                    result.update(_parse_apk(path, data))
                elif any(name.startswith("Payload/") and name.endswith(".app/Info.plist") for name in names) or path.lower().endswith(".ipa"):
                    result.update(_parse_ipa(path, data))
        except Exception as exc:
            result["parse_warning"] = f"APK/IPA/ZIP/UFED parse warning: {exc}"
    else:
        from sandanalyze.browser_artifacts import analyze_browser_artifact, detect_browser_artifact
        from sandanalyze.doc_analyzer import analyze_document_file, detect_document_file
        from sandanalyze.docker_analyzer import analyze_docker_image, detect_docker_image
        from sandanalyze.mbr_analyzer import analyze_mbr_image, detect_mbr_image
        from sandanalyze.memory_forensics import analyze_memory_image, detect_memory_image
        from sandanalyze.pcap_analyzer import analyze_pcap_file, detect_pcap_file
        from sandanalyze.ufed_analyzer import analyze_ufed_image, detect_ufed_image
        from sandanalyze.win_artifacts import analyze_windows_artifact, detect_windows_artifact

        doc_det = detect_document_file(path, head=data[:2048])
        pcap_det = detect_pcap_file(path, head=data[:16]) if not doc_det["is_doc"] else {"is_pcap": False}
        docker_det = detect_docker_image(path, head=data[:512]) if not (doc_det["is_doc"] or pcap_det["is_pcap"]) else {"is_docker": False}
        ufed_det = detect_ufed_image(path, head=data[:4096]) if not (doc_det["is_doc"] or pcap_det["is_pcap"] or docker_det["is_docker"]) else {"is_ufed": False}
        browser_det = detect_browser_artifact(path, head=data[:512]) if not (doc_det["is_doc"] or pcap_det["is_pcap"] or docker_det["is_docker"] or ufed_det["is_ufed"]) else {"is_browser": False}
        winart_det = detect_windows_artifact(path, head=data[:4096]) if not (doc_det["is_doc"] or pcap_det["is_pcap"] or docker_det["is_docker"] or ufed_det["is_ufed"] or browser_det["is_browser"]) else {"is_win_artifact": False}
        mbr_det = detect_mbr_image(path, head=data[:1024]) if not (doc_det["is_doc"] or pcap_det["is_pcap"] or docker_det["is_docker"] or ufed_det["is_ufed"] or browser_det["is_browser"] or winart_det["is_win_artifact"]) else {"is_mbr": False}
        if doc_det["is_doc"]:
            dc = analyze_document_file(path)
            result["doc_info"] = dc
            result["format"] = dc["format"]
            result["arch"] = f"Document ({dc['kind'].upper()})"
            result["platform_hint"] = "document"
        elif pcap_det["is_pcap"]:
            pc = analyze_pcap_file(path)
            result["pcap_info"] = pc
            result["pcap_analysis"] = pc
            result["format"] = pc["format"]
            result["arch"] = "Network Capture (PCAP)"
            result["platform_hint"] = "network"
            result.setdefault("signatures", []).append(
                {
                    "category": "Network Capture",
                    "name": pc["format"],
                    "detail": (
                        f"Packets={pc['summary']['packet_count']} | Flows={pc['summary']['flow_count']} | "
                        f"DNS={pc['summary']['dns_count']} | HTTP={pc['summary']['http_count']} | "
                        f"TLS={pc['summary']['tls_count']} | SMB={pc['summary'].get('smb_count', 0)} | "
                        f"Auth={pc['summary'].get('auth_count', 0)} | Carved={pc['summary']['carved_count']}"
                    ),
                }
            )
        elif docker_det["is_docker"]:
            dk = analyze_docker_image(path)
            result["docker_info"] = dk
            result["format"] = dk["format"]
            result["arch"] = f"Container ({dk['meta']['os']}/{dk['meta']['arch']})"
            result["platform_hint"] = "linux"
            result.setdefault("signatures", []).append(
                {
                    "category": "Container Image",
                    "name": dk["format"],
                    "detail": (
                        f"Layers={dk['summary']['layer_count']} | Files={dk['summary']['file_count']} | "
                        f"Execs={dk['summary']['exec_count']} | DeletedRecoverable={dk['summary']['recoverable_deleted_count']} | "
                        f"SUID={dk['summary']['suid_count']}"
                    ),
                }
            )
        elif ufed_det["is_ufed"]:
            uf = analyze_ufed_image(path)
            result["ufed_info"] = uf
            result["format"] = uf["format"]
            result["arch"] = "Mobile Forensics (UFED)"
            result["platform_hint"] = "mobile"
        elif browser_det["is_browser"]:
            br = analyze_browser_artifact(path)
            result["browser_info"] = br
            result["format"] = br["format"]
            result["arch"] = f"Browser ({br['browser']})"
            result["platform_hint"] = "browser"
            result.setdefault("signatures", []).append(
                {
                    "category": "Browser Forensics",
                    "name": br["format"],
                    "detail": ", ".join(f"{k}={v}" for k, v in (br.get("summary") or {}).items()),
                }
            )
        elif winart_det["is_win_artifact"]:
            wa = analyze_windows_artifact(path)
            result["win_artifact_info"] = wa
            result["format"] = wa["format"]
            result["arch"] = f"Windows Artifact ({wa['kind'].upper()})"
            result["platform_hint"] = "windows"
            result.setdefault("signatures", []).append(
                {
                    "category": "Windows Artifact",
                    "name": wa["format"],
                    "detail": ", ".join(f"{k}={v}" for k, v in (wa.get("summary") or {}).items()),
                }
            )
        elif mbr_det["is_mbr"]:
            mb = analyze_mbr_image(path)
            result["mbr_info"] = mb
            result["format"] = mb["format"]
            result["arch"] = "x86 16-bit Real Mode (MBR/GPT)"
            result["platform_hint"] = "disk"
            result.setdefault("signatures", []).append(
                {
                    "category": "Disk / Boot Sector",
                    "name": mb["format"],
                    "detail": (
                        f"DiskSig={mb['disk_signature']} | Sig={mb['signature_hex']} ({'valid' if mb['signature_valid'] else 'invalid'}) | "
                        f"MBR Parts={mb['summary']['used_partitions']}/4 | GPT Parts={mb['summary']['gpt_partitions']} | "
                        f"Anomalies={mb['summary']['anomaly_count']}"
                    ),
                }
            )
            if mb.get("boot_code_disasm"):
                result["disassembly"] = mb["boot_code_disasm"]
        else:
            mem_det = detect_memory_image(path, head=data[:4096])
            if mem_det["is_memory_image"]:
                mf = analyze_memory_image(path)
                result["memory_forensics"] = mf
                result["format"] = mf["format"]
                result["arch"] = f"{mf['os_hint']} RAM ({mf['bits']}-bit)"
                result["bits"] = mf["bits"]
                result["platform_hint"] = mf["os_hint"].lower() if mf["os_hint"] != "Unknown" else "raw"
                result.setdefault("signatures", []).append(
                    {
                        "category": "Memory Image",
                        "name": mf["format"],
                        "detail": (
                            f"OS={mf['os_hint']} | Procs={mf['summary']['process_count']} | "
                            f"Modules={mf['summary']['module_count']} | Hives={mf['summary']['hive_count']} | "
                            f"URLs={mf['summary']['url_count']} | IPs={mf['summary']['ip_count']}"
                        ),
                    }
                )
                for mod in mf.get("modules", [])[:30]:
                    result.setdefault("extractables", []).append(
                        {
                            "kind": "mem_module",
                            "index": mod["index"],
                            "name": f"mem_{mod['offset']}_{mod['kind'].replace(' ', '_')}",
                            "size": mod.get("size_of_image") or 0,
                            "detail": f"{mod['kind']} ({mod['arch']}) @ {mod['offset']}",
                        }
                    )
            else:
                result["disassembly"] = disassemble_bytes(data[:1024], arch="x86", base_addr=0x0)

    # Also detect ELF Core Dump (ET_CORE) for Volatility-style RAM analysis
    if data[:4] == b"\x7fELF" and len(data) >= 20 and struct.unpack_from("<H", data, 16)[0] == 4:
        try:
            from sandanalyze.memory_forensics import analyze_memory_image

            mf = analyze_memory_image(path)
            result["memory_forensics"] = mf
            result["format"] = mf["format"]
        except Exception:
            pass

    # Pure-Python .NET (CLR/CIL) & Go/Rust enrichment
    if data[:2] == b"MZ":
        try:
            from sandanalyze.dotnet_analyzer import inspect_dotnet
            dn = inspect_dotnet(path)
            if dn:
                result["dotnet_info"] = dn
                result.setdefault("signatures", []).append({
                    "category": "Runtime / Managed",
                    "name": f".NET CLR ({dn.get('runtime_version', '')})",
                    "detail": f"Assembly={dn.get('assembly_name')} | Types={dn['counts']['types']} | Methods={dn['counts']['methods']} | #US={dn['counts']['user_strings']}",
                })
        except Exception:
            pass

    if data[:2] == b"MZ" or data[:4] == b"\x7fELF" or data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe"):
        try:
            from sandanalyze.gorust_analyzer import inspect_go_rust
            gr = inspect_go_rust(path)
            if gr:
                result["gorust_info"] = gr
                if gr.get("go"):
                    g = gr["go"]
                    result.setdefault("signatures", []).append({
                        "category": "Compiler / Runtime",
                        "name": f"Go ({g.get('go_version', 'unknown')})",
                        "detail": f".gopclntab ({g.get('pclntab_version') or 'detected'}) | {g.get('total_functions', 0)} functions",
                    })
                if gr.get("rust"):
                    ru = gr["rust"]
                    result.setdefault("signatures", []).append({
                        "category": "Compiler / Runtime",
                        "name": f"Rust (rustc {ru.get('rustc_version', 'unknown')})",
                        "detail": f"{ru['counts']['crates']} crates | {ru['counts']['demangled_symbols']} demangled symbols",
                    })
        except Exception:
            pass

    # Pattern-free structural, information-theoretic & Capstone semantic heuristics
    if "memory_forensics" not in result:
        try:
            from sandanalyze.heuristic_engine import analyze_binary_heuristics

            result["heuristics"] = analyze_binary_heuristics(path, inspection=result)
        except Exception:
            pass
    else:
        result["heuristics"] = result["memory_forensics"].get("heuristics", {})

    # Linux & macOS binary forensic artifact auto-detection (bplist00, .DS_Store, LC_CODE_SIGNATURE, TCC.db, utmp/wtmp, .journal)
    if "memory_forensics" not in result and "ufed_info" not in result:
        try:
            from sandanalyze.unix_artifacts import analyze_unix_artifact, detect_unix_artifact

            if detect_unix_artifact(path, head=data[:512]):
                result["unix_artifact_info"] = analyze_unix_artifact(path)
        except Exception:
            pass

    # PE Rich Header, ASN.1 Authenticode & CTPH Fuzzy Hash (fast, pure Python)
    if "memory_forensics" not in result:
        try:
            from sandanalyze.pe_fingerprint import analyze_pe_fingerprint

            result["fingerprint"] = analyze_pe_fingerprint(path, data=data[:16 * 1024 * 1024])
        except Exception:
            pass

    # Multi-architecture inline String / API / Constant Propagation for disassembly
    if result.get("disassembly"):
        try:
            _annotate_disassembly(result["disassembly"], data, result)
        except Exception:
            pass

    return result
