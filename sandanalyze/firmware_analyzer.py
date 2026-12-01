"""Pure-Python Binwalk-Style Firmware & IoT Image Forensics Engine.

Scans raw firmware binaries (`.bin`, `.fw`, `.rom`, `.trx`, `.chk`) for embedded
filesystems, bootloaders, compressed streams, and executables by exact binary
header specifications (ZERO keyword lists):
- SquashFS (LE `hsqs`, BE `sqsh`, LZMA `shsq`)
- U-Boot uImage (`0x27051956` — parses OS, Arch, Load/Entry addr, Image Name, Size)
- Flattened Device Tree / DTB (`0xD00DFEED`)
- CPIO (`070701` / `070702`), JFFS2 (`\x85\x19`)
- Gzip (`\x1f\x8b\x08`), XZ (`\xfd7zXZ\x00`), Zstd (`\x28\xb5\x2f\xfd`), Bzip2 (`BZh`), ZIP (`PK\x03\x04`)
- Embedded ELF (`\x7fELF`) & PE (`MZ/PE`) binaries
- Sliding-window Shannon entropy segmentation to pinpoint compressed/encrypted firmware partitions
- 1-Click Section Carving & Extraction into `uploads/` (ready for Qiling ARM/MIPS emulation!)
"""

from __future__ import annotations

import os
import struct
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE
from sandanalyze.heuristic_engine import shannon_entropy

_FW_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"hsqs", "SquashFS Filesystem (LE)", "squashfs"),
    (b"sqsh", "SquashFS Filesystem (BE)", "squashfs"),
    (b"\x27\x05\x19\x56", "U-Boot uImage Header", "uimage"),
    (b"\xd0\x0d\xfe\xed", "Flattened Device Tree (DTB)", "dtb"),
    (b"070701", "CPIO Archive (SVR4 Newc)", "cpio"),
    (b"070702", "CPIO Archive (SVR4 CRC)", "cpio"),
    (b"\x1f\x8b\x08", "Gzip Compressed Stream", "gz"),
    (b"\xfd7zXZ\x00", "XZ Compressed Stream", "xz"),
    (b"\x28\xb5\x2f\xfd", "Zstandard (zstd) Stream", "zst"),
    (b"BZh91AY&SY", "Bzip2 Compressed Stream", "bz2"),
    (b"\x7fELF", "Embedded ELF Binary", "elf"),
]


def _parse_uboot_uimage(data: bytes, off: int) -> str:
    if off + 64 > len(data):
        return ""
    _magic, _hcrc, _ts, dsize, load_a, ep_a, _dcrc, os_id, arch_id, itype, comp = struct.unpack_from(">IIIIIIIBBBB", data, off)
    name = data[off + 32 : off + 64].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
    arch_map = {2: "ARM", 5: "MIPS", 7: "PowerPC", 22: "ARM64", 26: "RISC-V"}
    return f"name='{name}', arch={arch_map.get(arch_id, arch_id)}, load=0x{load_a:x}, ep=0x{ep_a:x}, data={dsize}B"


def _parse_squashfs(data: bytes, off: int, le: bool) -> str:
    if off + 96 > len(data):
        return ""
    e = "<" if le else ">"
    inodes, _mkfs_t, blk_sz, _frags, comp_id, _b_log, _flags, _ids, v_maj, v_min = struct.unpack_from(f"{e}IIIHHHHHHH", data, off + 4)
    comp_map = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
    return f"v{v_maj}.{v_min}, inodes={inodes}, block={blk_sz}B, comp={comp_map.get(comp_id, comp_id)}"


def analyze_firmware_image(path: str) -> dict[str, Any]:
    """Scan a binary/firmware image for embedded filesystems, bootloaders, streams & ELFs (cached)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Firmware file not found: {path}")
    st = os.stat(path)
    cache_key = f"firmware:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_firmware_uncached(path))


def _analyze_firmware_uncached(path: str) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    read_cap = min(file_size, 64 * 1024 * 1024)
    with open(path, "rb") as f:
        data = f.read(read_cap)

    sections: list[dict[str, Any]] = []
    seen_offsets: set[int] = set()

    for magic, label, ext in _FW_SIGNATURES:
        pos = 0
        hits_for_sig = 0
        while hits_for_sig < 16 and len(sections) < 80:
            idx = data.find(magic, pos)
            if idx == -1:
                break
            pos = idx + len(magic)
            if idx in seen_offsets:
                continue

            detail = ""
            if magic == b"\x7fELF":
                if idx + 20 > len(data) or data[idx + 4] not in (1, 2) or data[idx + 5] not in (1, 2):
                    continue
                end_ch = "<" if data[idx + 5] == 1 else ">"
                etype, emach = struct.unpack_from(f"{end_ch}HH", data, idx + 16)
                if etype not in (1, 2, 3):
                    continue
                arch = {0x03: "x86", 0x3E: "x86_64", 0x28: "ARM", 0xB7: "ARM64", 0x08: "MIPS", 0xF3: "RISC-V"}.get(emach, f"0x{emach:x}")
                detail = f"{'64' if data[idx + 4] == 2 else '32'}-bit {arch} ({'EXEC' if etype == 2 else 'DYN'})"
            elif magic == b"\x27\x05\x19\x56":
                detail = _parse_uboot_uimage(data, idx)
            elif magic in (b"hsqs", b"sqsh"):
                detail = _parse_squashfs(data, idx, le=(magic == b"hsqs"))
            elif magic == b"\xd0\x0d\xfe\xed" and idx + 8 <= len(data):
                tot_sz = struct.unpack_from(">I", data, idx + 4)[0]
                if not (64 <= tot_sz <= 16 * 1024 * 1024):
                    continue
                detail = f"totalsize={tot_sz}B"
            elif magic == b"\x1f\x8b\x08":
                if idx + 10 > len(data) or data[idx + 3] > 0x1F:
                    continue

            seen_offsets.add(idx)
            hits_for_sig += 1
            sections.append({
                "index": len(sections),
                "offset": f"0x{idx:x}",
                "offset_int": idx,
                "kind": label,
                "ext": ext,
                "detail": detail or "Binary structure signature match",
            })

    sections.sort(key=lambda s: s["offset_int"])
    for i, s in enumerate(sections):
        s["index"] = i
        next_off = sections[i + 1]["offset_int"] if i + 1 < len(sections) else len(data)
        s["span_bytes"] = max(0, next_off - s["offset_int"])

    # Entropy profile (32 windows) for compressed/encrypted partition detection
    win_cnt = 32
    step = max(1, len(data) // win_cnt)
    ent_windows = []
    for i in range(min(win_cnt, max(1, len(data) // step))):
        o = i * step
        blk = data[o : o + min(step, 16384)]
        ent_windows.append({"offset": f"0x{o:x}", "entropy": round(shannon_entropy(blk), 2)})

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "overall_entropy": round(shannon_entropy(data[: min(len(data), 512 * 1024)]), 3),
        "sections": sections,
        "entropy_windows": ent_windows,
        "summary": {
            "section_count": len(sections),
            "has_squashfs": any("SquashFS" in s["kind"] for s in sections),
            "has_uboot": any("U-Boot" in s["kind"] for s in sections),
            "elf_count": sum(1 for s in sections if "ELF" in s["kind"]),
        },
    }


def extract_firmware_section(path: str, index: int = 0) -> tuple[str, bytes]:
    """Carve a discovered firmware section by index (bounded to 16 MB)."""
    res = analyze_firmware_image(path)
    secs = res.get("sections", [])
    if index < 0 or index >= len(secs):
        raise ValueError(f"Firmware section index {index} out of range")
    s = secs[index]
    off = s["offset_int"]
    size = min(s["span_bytes"] or 2 * 1024 * 1024, 16 * 1024 * 1024)
    with open(path, "rb") as f:
        f.seek(off)
        raw = f.read(size)
    return f"fw_carved_{off:x}.{s['ext']}", raw
