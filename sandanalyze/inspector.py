"""Static binary inspector for PE, ELF, Mach-O, and raw binaries/shellcode.

Works out-of-the-box with Python stdlib and enriches output when ``pefile``
and/or ``capstone`` are installed.
"""

from __future__ import annotations

import datetime
import hashlib
import math
import os
import re
import struct
from collections import Counter
from typing import Any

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
    0x03: ("x86", "32-bit"),
    0x08: ("MIPS", "32-bit"),
    0x14: ("PowerPC", "32-bit"),
    0x28: ("ARM", "32-bit"),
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


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def extract_strings(data: bytes, min_len: int = 4, limit: int = 200) -> list[str]:
    pattern = rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}"
    matches = re.findall(pattern, data)
    results: list[str] = []
    seen: set[str] = set()
    for m in matches:
        s = m.decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            results.append(s)
        if len(results) >= limit:
            break
    return results


def format_hexdump(data: bytes, max_bytes: int = 512, base_offset: int = 0) -> list[dict[str, str]]:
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


def disassemble_bytes(
    code: bytes,
    arch: str = "x86_64",
    base_addr: int = 0x10000,
    max_instructions: int = 60,
) -> list[dict[str, str]]:
    if capstone is None or not code:
        return []

    arch_key = arch.lower()
    if arch_key in ("x86", "i386", "32"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
    elif arch_key in ("x86_64", "amd64", "64"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
    elif arch_key in ("arm64", "aarch64"):
        cs_arch, cs_mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
    elif arch_key == "arm":
        cs_arch, cs_mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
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


def _parse_pe_fallback(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "PE", "platform_hint": "windows"}
    if len(data) < 0x40:
        return info
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return info

    machine, num_sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    arch_name, bits = PE_MACHINES.get(machine, (f"0x{machine:04x}", 32))
    info["arch"] = arch_name
    info["bits"] = bits
    info["num_sections"] = num_sections
    info["timestamp"] = timestamp
    info["characteristics"] = f"0x{characteristics:04x}"

    opt_offset = e_lfanew + 24
    entry_rva = 0
    image_base = 0x400000
    if opt_offset + 28 <= len(data):
        opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
        entry_rva = struct.unpack_from("<I", data, opt_offset + 16)[0]
        if opt_magic == 0x10B and opt_offset + 32 <= len(data):
            image_base = struct.unpack_from("<I", data, opt_offset + 28)[0]
        elif opt_magic == 0x20B and opt_offset + 32 <= len(data):
            image_base = struct.unpack_from("<Q", data, opt_offset + 24)[0]

    info["entry_point"] = f"0x{entry_rva:08x}"
    info["image_base"] = f"0x{image_base:x}"

    sections = []
    sec_offset = opt_offset + opt_size
    entry_file_offset = None
    for i in range(min(num_sections, 64)):
        off = sec_offset + i * 40
        if off + 40 > len(data):
            break
        raw_name, vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<8sIIII", data, off)
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sec_bytes = data[raw_ptr : raw_ptr + raw_size] if raw_ptr < len(data) else b""
        sections.append(
            {
                "name": name,
                "virtual_address": f"0x{vaddr:08x}",
                "virtual_size": vsize,
                "raw_size": raw_size,
                "entropy": calculate_entropy(sec_bytes),
            }
        )
        if vaddr <= entry_rva < vaddr + max(vsize, raw_size):
            entry_file_offset = raw_ptr + (entry_rva - vaddr)

    info["sections"] = sections
    if entry_file_offset is not None and entry_file_offset < len(data):
        info["disassembly"] = disassemble_bytes(
            data[entry_file_offset : entry_file_offset + 1024],
            arch=arch_name,
            base_addr=image_base + entry_rva,
        )
    return info


PE_SUBSYSTEMS = {
    1: "NATIVE (Driver)",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI (Console)",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    14: "XBOX",
}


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
    # WIN_CERTIFICATE header: dwLength (4), wRevision (2), wCertificateType (2), bCertificate[...]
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


def _parse_pe_with_pefile(path: str, data: bytes) -> dict[str, Any]:
    pe = pefile.PE(path)
    machine = pe.FILE_HEADER.Machine
    arch_name, bits = PE_MACHINES.get(machine, (f"0x{machine:04x}", 32))
    entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    image_base = pe.OPTIONAL_HEADER.ImageBase
    ts = pe.FILE_HEADER.TimeDateStamp
    try:
        compile_time = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        compile_time = str(ts)

    try:
        imphash = pe.get_imphash()
    except Exception:
        imphash = ""

    subsystem_id = getattr(pe.OPTIONAL_HEADER, "Subsystem", 0)
    dll_chars = getattr(pe.OPTIONAL_HEADER, "DllCharacteristics", 0)
    file_chars = pe.FILE_HEADER.Characteristics
    pe_kind = "DLL" if (file_chars & 0x2000) else ("SYS (Driver)" if subsystem_id == 1 else "EXE")

    # Digital signature (Security Data Directory index 4)
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else None
    signature = _parse_authenticode(
        data,
        sec_dir.VirtualAddress if sec_dir else 0,
        sec_dir.Size if sec_dir else 0,
    )

    sections = []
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
                "raw_size": s.SizeOfRawData,
                "perms": perms,
                "entropy": calculate_entropy(sec_data),
            }
        )

    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT[:40]:
            dll_name = entry.dll.decode("ascii", errors="replace")
            funcs = [
                (imp.name.decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}")
                for imp in entry.imports[:40]
            ]
            imports.append({"dll": dll_name, "functions": funcs})

    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:80]:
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
        for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            type_name = str(res_type.name) if res_type.name else pefile.RESOURCE_TYPE.get(res_type.struct.Id, str(res_type.struct.Id))
            if not hasattr(res_type, "directory"):
                continue
            for res_id in res_type.directory.entries:
                id_name = str(res_id.name) if res_id.name else str(res_id.struct.Id)
                if not hasattr(res_id, "directory"):
                    continue
                for res_lang in res_id.directory.entries:
                    ds = res_lang.data.struct
                    rva = ds.OffsetToData
                    rsize = ds.Size
                    rbytes = pe.get_data(rva, min(rsize, 256 * 1024)) if rsize > 0 else b""
                    resources.append(
                        {
                            "type": type_name,
                            "name": id_name,
                            "rva": f"0x{rva:x}",
                            "size": rsize,
                            "entropy": calculate_entropy(rbytes),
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

    # TLS Callbacks
    tls_callbacks: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
        cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        if cb_va and cb_va > image_base:
            cb_rva = cb_va - image_base
            ptr_size = 8 if bits == 64 else 4
            fmt = "<Q" if bits == 64 else "<I"
            for idx in range(16):
                raw_ptr = pe.get_data(cb_rva + idx * ptr_size, ptr_size)
                if len(raw_ptr) < ptr_size:
                    break
                val = struct.unpack(fmt, raw_ptr)[0]
                if val == 0:
                    break
                tls_callbacks.append(f"0x{val:x}")

    mapped = pe.get_memory_mapped_image()
    code_slice = mapped[entry_rva : entry_rva + 1024] if entry_rva < len(mapped) else b""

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
        "version_info": version_info,
        "resources": resources[:60],
        "exports": exports,
        "tls_callbacks": tls_callbacks,
        "sections": sections,
        "imports": imports,
        "disassembly": disassemble_bytes(code_slice, arch=arch_name, base_addr=image_base + entry_rva),
    }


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
        e_type, e_machine, _, e_entry, e_phoff, e_shoff = struct.unpack_from(f"{endian}HHIQQQ", data, 16)
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff = struct.unpack_from(f"{endian}HHIIII", data, 16)

    arch_name, _ = ELF_MACHINES.get(e_machine, (f"0x{e_machine:04x}", f"{bits}-bit"))
    elf_types = {1: "REL", 2: "EXEC", 3: "DYN (PIE/Shared)", 4: "CORE"}

    if ei_osabi == 9:
        platform_hint = "freebsd"
    elif arch_name in ("ARM", "ARM64"):
        platform_hint = "android"
    else:
        platform_hint = "linux"

    info.update(
        {
            "arch": arch_name,
            "bits": bits,
            "endian": "little" if endian == "<" else "big",
            "elf_type": elf_types.get(e_type, str(e_type)),
            "entry_point": f"0x{e_entry:x}",
            "platform_hint": platform_hint,
        }
    )

    # Disassemble starting around entry offset if it maps within file size
    offset = e_entry if 0 < e_entry < len(data) else 0x100
    if offset >= len(data):
        offset = 0
    info["disassembly"] = disassemble_bytes(
        data[offset : offset + 1024],
        arch=arch_name,
        base_addr=e_entry or offset,
    )
    return info


def _parse_macho(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "Mach-O", "platform_hint": "ios"}
    if len(data) < 28:
        return info

    magic = struct.unpack_from("<I", data, 0)[0]
    endian = "<" if magic in (0xFEEDFACE, 0xFEEDFACF) else ">"
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(f"{endian}IIIIII", data, 4)
    arch_name, bits = MACHO_CPUS.get(cputype, (f"0x{cputype:x}", 64))

    info.update(
        {
            "arch": arch_name,
            "bits": bits,
            "load_commands": ncmds,
            "flags": f"0x{flags:08x}",
            "platform_hint": "ios" if arch_name in ("ARM", "ARM64") else "macos",
            "disassembly": disassemble_bytes(data[0x1000:0x1400] if len(data) > 0x1000 else data[32:544], arch=arch_name, base_addr=0x1000),
        }
    )
    return info


def inspect_binary(path: str) -> dict[str, Any]:
    """Perform comprehensive static analysis on a file."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as f:
        data = f.read()

    result: dict[str, Any] = {
        "filename": os.path.basename(path),
        "path": path,
        "size": len(data),
        "entropy": calculate_entropy(data),
        "hashes": compute_hashes(data),
        "strings": extract_strings(data),
        "hexdump": format_hexdump(data),
        "format": "Raw / Binary",
        "arch": "unknown",
        "bits": None,
        "platform_hint": "windows_disk",
        "sections": [],
        "imports": [],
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
    elif data[:4] == b"\x7fELF":
        result.update(_parse_elf(data))
    elif data[:4] in (
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
    ):
        result.update(_parse_macho(data))
    else:
        result["disassembly"] = disassemble_bytes(data[:1024], arch="x86", base_addr=0x0)

    return result
