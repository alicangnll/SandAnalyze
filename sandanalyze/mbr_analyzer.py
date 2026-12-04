"""Pure-Python Master Boot Record (MBR), GPT & Bootkit Forensics Engine.

Parses:
- Standard 512-byte Master Boot Record (MBR):
  * Boot Code (bytes 0-439) + 16-bit Real-Mode x86 Capstone disassembly @ 0x7C00
  * Disk Signature (bytes 440-443) & Copy-Protect bytes (444-445)
  * 4 Primary Partition Entries (bytes 446-509): Boot flag, Start/End CHS (C/H/S),
    Partition Type, Start LBA, Sector Count, End LBA, Size in Bytes
  * Boot Signature (bytes 510-511: 0x55AA)
- Protective MBR (0xEE) -> Full EFI GPT Header (Sector 1 `EFI PART`) & GPT Partition Entries
- Volume Boot Record (VBR) filesystem signature probing (NTFS, FAT32, exFAT, ext2/3/4, LUKS)
- Structural Bootkit & Partition Anomalies (ZERO keyword/signature lists):
  * Overlapping or out-of-bounds partition LBA ranges
  * Large hidden unallocated gap between MBR (LBA 0) and first partition
  * Multiple active (0x80) or invalid boot flags
  * Boot code BIOS Data Area (`0x413`) memory-size tampering or `int 0x13` hooking traits
  * High-entropy / encrypted boot code
"""

from __future__ import annotations

import os
import struct
import uuid
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE
from sandanalyze.disk_image import detect_disk_container, open_disk_image
from sandanalyze.heuristic_engine import shannon_entropy

try:
    from capstone import CS_ARCH_X86, CS_MODE_16, Cs
except Exception:  # pragma: no cover
    Cs = None  # type: ignore[assignment]

MBR_PARTITION_TYPES: dict[int, str] = {
    0x00: "Unused",
    0x01: "DOS 12-bit FAT",
    0x04: "DOS 3.0+ 16-bit FAT (up to 32M)",
    0x05: "DOS 3.3+ Extended Partition",
    0x06: "DOS 3.31+ 16-bit FAT (over 32M)",
    0x07: "Windows NT NTFS / exFAT",
    0x0B: "WIN95 OSR2 FAT32",
    0x0C: "WIN95 OSR2 FAT32 (LBA)",
    0x0E: "WIN95 DOS 16-bit FAT (LBA)",
    0x0F: "WIN95 Extended Partition (LBA)",
    0x11: "Hidden DOS 12-bit FAT",
    0x14: "Hidden DOS 16-bit FAT",
    0x17: "Hidden NTFS / exFAT",
    0x18: "AST SmartSleep Partition",
    0x1B: "Hidden FAT32",
    0x1C: "Hidden FAT32 (LBA)",
    0x27: "Windows RE / PQservice Hidden NTFS",
    0x39: "Plan 9 Partition",
    0x3C: "PartitionMagic Recovery",
    0x42: "Windows Dynamic Disk (LDM)",
    0x44: "GoBack Partition",
    0x51: "Novell",
    0x52: "CP/M",
    0x63: "Unix System V",
    0x64: "PC-ARMOUR Protected",
    0x82: "Linux Swap / Solaris x86",
    0x83: "Linux Native (ext2/3/4/xfs)",
    0x84: "Hibernation Partition",
    0x8E: "Linux LVM",
    0x9F: "BSD/OS",
    0xA0: "Laptop Hibernation",
    0xA1: "Laptop Hibernation",
    0xA5: "FreeBSD / NetBSD / BSD/386",
    0xA6: "OpenBSD",
    0xA7: "NeXTStep",
    0xA8: "macOS UFS",
    0xAB: "macOS Boot Partition",
    0xAF: "macOS HFS / HFS+",
    0xB7: "BSDI Filesystem",
    0xB8: "BSDI Swap",
    0xBB: "Boot Wizard Hidden",
    0xBE: "Solaris 8 Boot",
    0xD8: "CP/M-86",
    0xDE: "Dell Utilities (FAT)",
    0xDF: "DG/UX Virtual Disk Manager",
    0xEB: "BeOS BFS",
    0xEE: "GPT Protective MBR (EFI Header at LBA 1)",
    0xEF: "EFI System Partition (FAT)",
    0xFB: "VMware VMFS",
    0xFC: "VMware Swap",
    0xFD: "Linux RAID Autodetect",
}

_GPT_TYPE_GUIDS: dict[str, str] = {
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI System Partition",
    "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft Reserved (MSR)",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft Basic Data (NTFS/FAT)",
    "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "Windows Recovery Environment",
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux Filesystem Data",
    "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux Swap",
    "E6D6D379-F507-44C2-A23C-238F2A3DF928": "Linux LVM",
    "48465300-0000-11AA-AA11-00306543ECAC": "Apple HFS+",
    "7C3457EF-0000-11AA-AA11-00306543ECAC": "Apple APFS Container",
}


def _decode_chs(b0: int, b1: int, b2: int) -> dict[str, int]:
    head = b0
    sector = b1 & 0x3F
    cylinder = ((b1 & 0xC0) << 2) | b2
    return {"cylinder": cylinder, "head": head, "sector": sector}


def _decode_guid_le(raw16: bytes) -> str:
    if len(raw16) < 16 or raw16 == b"\x00" * 16:
        return ""
    return str(uuid.UUID(bytes_le=raw16)).upper()


def detect_mbr_image(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect whether a file is an MBR/GPT disk image or forensic/virtual disk container (E01/QCOW2/VHDX/VMDK)."""
    ext = os.path.splitext(path)[1].lower()
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(1024)
        except OSError:
            head = b""

    c_det = detect_disk_container(path, head=head)
    if c_det["is_container"]:
        return {"is_mbr": True, "format": c_det["format"], "has_gpt": False, "container": c_det["kind"]}

    if len(head) < 512:
        return {"is_mbr": False, "format": "", "has_gpt": False}

    # Never misclassify normal executables/archives/PCAP/crash dumps
    if head[:2] == b"MZ" or head[:4] in (b"\x7fELF", b"PK\x03\x04", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"PAGE", b"EMiL"):
        return {"is_mbr": False, "format": "", "has_gpt": False}

    sig_valid = head[510:512] == b"\x55\xaa"
    has_gpt = len(head) >= 520 and head[512:520] == b"EFI PART"

    if not sig_valid and ext != ".mbr":
        return {"is_mbr": False, "format": "", "has_gpt": False}

    # Validate partition table structural sanity (all 4 boot flags in {0x00, 0x80} and >=1 non-zero partition OR explicit .mbr ext)
    valid_flags = True
    non_empty = 0
    for i in range(4):
        base = 446 + i * 16
        bf = head[base]
        ptype = head[base + 4]
        lba_start, lba_size = struct.unpack_from("<II", head, base + 8)
        if bf not in (0x00, 0x80):
            valid_flags = False
        if ptype != 0x00 and (lba_start > 0 or lba_size > 0):
            non_empty += 1

    file_size = os.path.getsize(path) if os.path.isfile(path) else len(head)
    if ext == ".mbr" or (sig_valid and (has_gpt or (valid_flags and non_empty >= 1) or file_size == 512)):
        fmt = "GPT Disk Image (Protective MBR + EFI PART)" if has_gpt else ("Master Boot Record (512-byte MBR)" if file_size == 512 else "Disk Image (MBR)")
        return {"is_mbr": True, "format": fmt, "has_gpt": has_gpt}
    return {"is_mbr": False, "format": "", "has_gpt": False}


def _disassemble_boot_code(boot_code: bytes) -> tuple[list[dict[str, str]], dict[str, bool]]:
    """Disassemble 16-bit Real-Mode x86 MBR boot code at BIOS load address 0x7C00."""
    insns_out: list[dict[str, str]] = []
    traits = {"int13_disk_io": False, "bda_413_mem_tamper": False, "far_jump": False}
    if Cs is None or not boot_code or boot_code == b"\x00" * len(boot_code):
        return insns_out, traits
    try:
        md = Cs(CS_ARCH_X86, CS_MODE_16)
        for ins in md.disasm(boot_code, 0x7C00):
            m = ins.mnemonic.lower()
            op = ins.op_str.lower()
            if m == "int" and "0x13" in op:
                traits["int13_disk_io"] = True
            if "0x413" in op:
                traits["bda_413_mem_tamper"] = True
            if m in ("ljmp", "lcall", "retf"):
                traits["far_jump"] = True
            if len(insns_out) < 120:
                insns_out.append({
                    "address": f"0x{ins.address:04x}",
                    "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic,
                    "op_str": ins.op_str,
                })
    except Exception:
        pass
    return insns_out, traits


def _probe_vbr(fh: Any, lba_start: int, disk_size: int) -> str:
    """Probe the first sector of a partition inside a disk image for filesystem magic."""
    off = lba_start * 512
    if off <= 0 or off + 2048 > disk_size:
        return ""
    try:
        fh.seek(off)
        sec = fh.read(2048)
        if sec[3:11] == b"NTFS    ":
            return "NTFS"
        if sec[3:11] == b"EXFAT   ":
            return "exFAT"
        if sec[82:90] == b"FAT32   ":
            return "FAT32"
        if sec[54:62] in (b"FAT16   ", b"FAT12   "):
            return sec[54:62].decode("ascii").strip()
        if len(sec) >= 1082 and sec[1080:1082] == b"\x53\xef":
            return "Linux ext2/3/4"
        if sec[:6] == b"LUKS\xba\xbe":
            return "LUKS Encrypted"
        if sec[32:36] == b"NXSB":
            return "Apple APFS"
    except Exception:
        pass
    return ""


def _parse_gpt(fh: Any, disk_size: int) -> dict[str, Any] | None:
    if disk_size < 1024:
        return None
    fh.seek(512)
    hdr = fh.read(92)
    if len(hdr) < 92 or hdr[:8] != b"EFI PART":
        return None
    rev, hdr_size, crc32, _res, cur_lba, bak_lba, first_lba, last_lba = struct.unpack_from("<IIIIQQQQ", hdr, 8)
    disk_guid = _decode_guid_le(hdr[56:72])
    part_lba, num_entries, entry_size, part_crc = struct.unpack_from("<QIII", hdr, 72)

    entries: list[dict[str, Any]] = []
    if 128 <= entry_size <= 512 and part_lba * 512 < disk_size:
        fh.seek(part_lba * 512)
        raw_tbl = fh.read(min(num_entries, 128) * entry_size)
        for i in range(min(num_entries, len(raw_tbl) // entry_size)):
            ent = raw_tbl[i * entry_size : (i + 1) * entry_size]
            t_guid = _decode_guid_le(ent[0:16])
            if not t_guid:
                continue
            u_guid = _decode_guid_le(ent[16:32])
            s_lba, e_lba, attrs = struct.unpack_from("<QQQ", ent, 32)
            pname = ent[56:128].decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
            sectors = (e_lba - s_lba + 1) if e_lba >= s_lba else 0
            entries.append({
                "index": i + 1,
                "name": pname or "—",
                "type_guid": t_guid,
                "type_name": _GPT_TYPE_GUIDS.get(t_guid, "Unknown GPT Type"),
                "unique_guid": u_guid,
                "start_lba": s_lba,
                "end_lba": e_lba,
                "sectors": sectors,
                "size_bytes": sectors * 512,
                "attributes": f"0x{attrs:016x}",
                "vbr_fs": _probe_vbr(fh, s_lba, disk_size),
            })

    return {
        "signature": "EFI PART",
        "revision": f"0x{rev:08x}",
        "disk_guid": disk_guid,
        "current_lba": cur_lba,
        "backup_lba": bak_lba,
        "first_usable_lba": first_lba,
        "last_usable_lba": last_lba,
        "num_entries": num_entries,
        "entry_size": entry_size,
        "partitions": entries,
    }


def analyze_mbr_image(path: str) -> dict[str, Any]:
    """Parse MBR, 16-bit x86 boot code, GPT (if present), VBR filesystems, and bootkit anomalies."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"MBR/Disk image not found: {path}")
    st = os.stat(path)
    cache_key = f"mbr:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_mbr_uncached(path))


def _analyze_mbr_uncached(path: str) -> dict[str, Any]:
    phys_size = os.path.getsize(path)
    with open_disk_image(path) as img:
        disk_size = img.size
        container_meta = dict(img.metadata)
        container_kind = img.container_kind
        container_fmt = img.format_name
        img.seek(0)
        mbr = img.read(512)
        if len(mbr) < 512:
            raise ValueError(f"File is smaller than one 512-byte sector ({len(mbr)} bytes)")

        boot_code = mbr[0:440]
        disk_sig = mbr[440:444]
        unused_2 = mbr[444:446]
        sig_bytes = mbr[510:512]
        sig_val = struct.unpack_from("<H", mbr, 510)[0]
        sig_valid = sig_val == 0xAA55

        boot_ent = round(shannon_entropy(boot_code), 3)
        boot_disasm, boot_traits = _disassemble_boot_code(boot_code)

        partitions: list[dict[str, Any]] = []
        active_count = 0
        invalid_flags: list[int] = []

        for i in range(4):
            base = 446 + i * 16
            bf = mbr[base]
            s_chs = _decode_chs(mbr[base + 1], mbr[base + 2], mbr[base + 3])
            ptype = mbr[base + 4]
            e_chs = _decode_chs(mbr[base + 5], mbr[base + 6], mbr[base + 7])
            s_lba, sz_sec = struct.unpack_from("<II", mbr, base + 8)
            end_lba = (s_lba + sz_sec - 1) if sz_sec > 0 else 0

            if bf == 0x80:
                active_count += 1
                bf_label = "active (bootable)"
            elif bf == 0x00:
                bf_label = "not active"
            else:
                invalid_flags.append(i + 1)
                bf_label = f"invalid (0x{bf:02x})"

            partitions.append({
                "index": i + 1,
                "offset": f"0x{base:03x}",
                "boot_flag": f"0x{bf:02x}",
                "boot_flag_label": bf_label,
                "active": bf == 0x80,
                "start_chs": s_chs,
                "end_chs": e_chs,
                "type_hex": f"0x{ptype:02x}",
                "type_name": MBR_PARTITION_TYPES.get(ptype, "Unknown / Unlisted Partition Type"),
                "start_lba": s_lba,
                "end_lba": end_lba,
                "sectors": sz_sec,
                "size_bytes": sz_sec * 512,
                "vbr_fs": _probe_vbr(img, s_lba, disk_size) if ptype not in (0x00, 0xEE) and sz_sec > 0 else "",
            })

        gpt = _parse_gpt(img, disk_size)

    # Structural Bootkit & Partition Geometry Anomalies (ZERO keyword lists!)
    anomalies: list[dict[str, str]] = []
    if not sig_valid:
        anomalies.append({
            "severity": "high",
            "category": "invalid_signature",
            "title": f"Invalid MBR Boot Signature (0x{sig_val:04X})",
            "detail": "Bytes 510-511 do not match standard 0x55AA signature (corrupted, wiped, or encrypted MBR).",
        })
    if active_count > 1:
        anomalies.append({
            "severity": "medium",
            "category": "multiple_active",
            "title": f"Multiple Active Partitions ({active_count})",
            "detail": "More than one MBR partition entry has boot flag 0x80 set.",
        })
    if invalid_flags:
        anomalies.append({
            "severity": "high",
            "category": "invalid_boot_flag",
            "title": f"Non-Standard Boot Flag in Partition(s) {invalid_flags}",
            "detail": "Valid MBR boot flags are strictly 0x00 or 0x80; other values may indicate tampering or hidden metadata.",
        })
    if boot_traits["bda_413_mem_tamper"]:
        anomalies.append({
            "severity": "high",
            "category": "bootkit_bda_413",
            "title": "BIOS Data Area (0x413) Memory Size Manipulation in Boot Code",
            "detail": "16-bit boot code references BDA 0x413 (conventional memory KB) — classic real-mode MBR bootkit memory reservation technique.",
        })
    if boot_ent >= 7.0:
        anomalies.append({
            "severity": "high",
            "category": "high_entropy_bootcode",
            "title": f"High-Entropy Boot Code (H={boot_ent})",
            "detail": "MBR boot code exhibits near-random entropy — possible encrypted/obfuscated bootloader or ransomware MBR.",
        })

    # Partition overlap & large MBR-to-P1 hidden gap check
    used_parts = [p for p in partitions if p["sectors"] > 0 and p["type_hex"] != "0x00"]
    used_parts_sorted = sorted(used_parts, key=lambda x: x["start_lba"])
    for idx_u in range(len(used_parts_sorted) - 1):
        a, b = used_parts_sorted[idx_u], used_parts_sorted[idx_u + 1]
        if a["end_lba"] >= b["start_lba"]:
            anomalies.append({
                "severity": "high",
                "category": "overlapping_partitions",
                "title": f"Overlapping MBR Partitions (#{a['index']} and #{b['index']})",
                "detail": f"Partition #{a['index']} ends at LBA {a['end_lba']} >= Partition #{b['index']} start LBA {b['start_lba']}.",
            })
    if used_parts_sorted and not gpt and used_parts_sorted[0]["start_lba"] > 4096:
        gap_mb = round((used_parts_sorted[0]["start_lba"] * 512) / (1024 * 1024), 2)
        anomalies.append({
            "severity": "medium",
            "category": "large_unallocated_gap",
            "title": f"Large Unallocated Gap Before Partition #1 ({used_parts_sorted[0]['start_lba']} sectors / {gap_mb} MB)",
            "detail": "Unusually large unallocated space between MBR (LBA 0) and first partition — inspect for hidden bootkit stages or concealed data.",
        })

    base_fmt = "GPT Disk Image (Protective MBR + EFI PART)" if gpt else ("Master Boot Record (512-byte MBR)" if disk_size == 512 else "Disk Image (MBR)")
    full_fmt = f"{container_fmt} [{base_fmt}]" if container_kind != "raw" else base_fmt

    return {
        "filename": os.path.basename(path),
        "file_size": phys_size,
        "virtual_size": disk_size,
        "container": container_meta,
        "format": full_fmt,
        "disk_signature": "0x" + "-".join(f"{b:02X}" for b in disk_sig),
        "disk_signature_le": f"0x{struct.unpack_from('<I', disk_sig, 0)[0]:08x}",
        "unused_bytes": "0x" + "-".join(f"{b:02X}" for b in unused_2),
        "signature_hex": f"0x{sig_bytes[0]:02X}-{sig_bytes[1]:02X}",
        "signature_valid": sig_valid,
        "boot_code_entropy": boot_ent,
        "boot_code_hex": boot_code.hex(),
        "boot_code_traits": boot_traits,
        "boot_code_disasm": boot_disasm,
        "partitions": partitions,
        "gpt": gpt,
        "anomalies": anomalies,
        "summary": {
            "active_partitions": active_count,
            "used_partitions": len(used_parts),
            "gpt_partitions": len(gpt["partitions"]) if gpt else 0,
            "boot_insns": len(boot_disasm),
            "anomaly_count": len(anomalies),
            "container_kind": container_kind,
        },
    }
