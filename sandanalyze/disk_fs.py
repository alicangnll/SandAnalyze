"""Pure-Python Disk Image Filesystem Explorer (FAT16/FAT32, NTFS, EXT2/3/4) + Deleted File Recovery.

Zero external tools, zero keyword heuristics — parses on-disk binary filesystem
specifications directly from raw disk images or partition slices:
- FAT16 / FAT32: BPB, FAT cluster chain, 8.3 & LFN (0x0F) entries, deleted (0xE5) recovery
- NTFS: VBR -> $MFT FILE records ($STANDARD_INFORMATION, $FILE_NAME, $DATA resident & data runs), deleted records
- EXT2/3/4: Superblock (0xEF53), BGDT, Inode #2 root directory (direct blocks & extent tree 0xF30A)
"""

from __future__ import annotations

import datetime
import os
import struct
import uuid
from typing import Any

from sandanalyze.disk_image import open_disk_image


def _filetime_iso(ft: int) -> str:
    if not ft or ft < 116444736000000000:
        return ""
    try:
        ts = (ft - 116444736000000000) / 1e7
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _dos_dt_iso(dos_date: int, dos_time: int) -> str:
    if not dos_date:
        return ""
    y = ((dos_date >> 9) & 0x7F) + 1980
    m = max(1, min(12, (dos_date >> 5) & 0x0F))
    d = max(1, min(31, dos_date & 0x1F))
    hh = min(23, (dos_time >> 11) & 0x1F)
    mm = min(59, (dos_time >> 5) & 0x3F)
    ss = min(59, (dos_time & 0x1F) * 2)
    return f"{y:04d}-{m:02d}-{d:02d} {hh:02d}:{mm:02d}:{ss:02d}"


def _unix_iso(ts: int) -> str:
    if not ts or ts <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _ext_block_size(sb: bytes) -> int | None:
    """ext log block size; a value above 64 KiB comes from a corrupt or hostile superblock."""
    try:
        log2 = struct.unpack_from("<I", sb, 24)[0]
    except struct.error:
        return None
    return (1024 << log2) if log2 <= 6 else None


def _decode_ntfs_runs(buf: bytes) -> list[tuple[int, int]]:
    """Decode NTFS non-resident data runs -> list of (lcn, cluster_count)."""
    runs: list[tuple[int, int]] = []
    pos = 0
    cur_lcn = 0
    while pos < len(buf):
        hdr = buf[pos]
        if hdr == 0:
            break
        len_sz = hdr & 0x0F
        off_sz = (hdr >> 4) & 0x0F
        pos += 1
        if pos + len_sz + off_sz > len(buf) or len_sz == 0:
            break
        cl_len = int.from_bytes(buf[pos:pos + len_sz], "little", signed=False)
        pos += len_sz
        if off_sz:
            cl_off = int.from_bytes(buf[pos:pos + off_sz], "little", signed=True)
            pos += off_sz
            cur_lcn += cl_off
            runs.append((cur_lcn, cl_len))
        else:
            runs.append((-1, cl_len))  # sparse run
    return runs


def _detect_fs_at(f, part_off: int, file_size: int) -> str:
    if part_off + 512 > file_size:
        return "unknown"
    f.seek(part_off)
    vbr = f.read(512)
    if vbr[32:36] == b"NXSB":
        return "apfs"
    if vbr[3:11] == b"NTFS    ":
        return "ntfs"
    if vbr[82:90] == b"FAT32   ":
        return "fat32"
    if vbr[54:62] in (b"FAT16   ", b"FAT12   ", b"FAT     "):
        return "fat16"
    if part_off + 2048 <= file_size:
        f.seek(part_off + 1024)
        sb = f.read(1024)
        if len(sb) >= 60 and struct.unpack_from("<H", sb, 56)[0] == 0xEF53:
            return "ext4"
    # Fallback FAT check via BPB invariants
    bps = struct.unpack_from("<H", vbr, 11)[0]
    spc = vbr[13]
    if bps in (512, 1024, 2048, 4096) and spc in (1, 2, 4, 8, 16, 32, 64, 128) and vbr[510:512] == b"\x55\xaa":
        if struct.unpack_from("<H", vbr, 17)[0] == 0 and struct.unpack_from("<I", vbr, 36)[0] > 0:
            return "fat32"
        if struct.unpack_from("<H", vbr, 17)[0] > 0:
            return "fat16"
    return "unknown"


# ---------------------------------------------------------------------------
# FAT16 / FAT32
# ---------------------------------------------------------------------------
def _parse_fat(f, part_off: int, file_size: int, is_fat32: bool, max_entries: int) -> dict[str, Any]:
    f.seek(part_off)
    bpb = f.read(512)
    bps = struct.unpack_from("<H", bpb, 11)[0] or 512
    spc = bpb[13] or 1
    reserved = struct.unpack_from("<H", bpb, 14)[0]
    num_fats = bpb[16] or 2
    root_entries = struct.unpack_from("<H", bpb, 17)[0]
    fat_sz16 = struct.unpack_from("<H", bpb, 22)[0]
    fat_sz32 = struct.unpack_from("<I", bpb, 36)[0] if is_fat32 else 0
    fat_sz = fat_sz32 if is_fat32 else fat_sz16
    root_cluster = struct.unpack_from("<I", bpb, 44)[0] if is_fat32 else 0
    vol_label = (bpb[71:82] if is_fat32 else bpb[43:54]).decode("ascii", errors="replace").strip()

    cluster_size = bps * spc
    fat_off = part_off + reserved * bps
    root_dir_sectors = ((root_entries * 32) + (bps - 1)) // bps if not is_fat32 else 0
    first_data_off = fat_off + num_fats * fat_sz * bps + root_dir_sectors * bps

    if is_fat32:
        dir_off = first_data_off + max(0, root_cluster - 2) * cluster_size
        dir_len = min(cluster_size * 4, max(0, file_size - dir_off))
    else:
        dir_off = fat_off + num_fats * fat_sz * bps
        dir_len = min(root_dir_sectors * bps, max(0, file_size - dir_off))

    f.seek(dir_off)
    raw_dir = f.read(dir_len)

    entries: list[dict[str, Any]] = []
    lfn_parts: list[str] = []
    for off in range(0, len(raw_dir) - 31, 32):
        ent = raw_dir[off:off + 32]
        first_b = ent[0]
        if first_b == 0x00:
            break
        attr = ent[11]
        if attr == 0x0F:  # VFAT Long File Name entry
            chars = ent[1:11] + ent[14:26] + ent[28:32]
            part = chars.decode("utf-16le", errors="ignore").split("\x00", 1)[0].rstrip("\uffff")
            lfn_parts.insert(0, part)
            continue
        if attr & 0x08:  # Volume label
            lfn_parts.clear()
            continue

        deleted = first_b == 0xE5
        short_n = ent[0:8].decode("ascii", errors="replace").rstrip()
        short_e = ent[8:11].decode("ascii", errors="replace").rstrip()
        if deleted:
            short_n = "?" + short_n[1:]
        short_name = f"{short_n}.{short_e}" if short_e else short_n
        name = "".join(lfn_parts).strip() if lfn_parts else short_name
        lfn_parts.clear()

        if name in (".", ".."):
            continue
        hi_cl = struct.unpack_from("<H", ent, 20)[0] if is_fat32 else 0
        lo_cl = struct.unpack_from("<H", ent, 26)[0]
        cluster = (hi_cl << 16) | lo_cl
        fsize = struct.unpack_from("<I", ent, 28)[0]
        mtime = struct.unpack_from("<H", ent, 22)[0]
        mdate = struct.unpack_from("<H", ent, 24)[0]
        is_dir = bool(attr & 0x10)
        data_off = first_data_off + max(0, cluster - 2) * cluster_size if cluster >= 2 else 0

        entries.append({
            "id": f"fat:{cluster}:{fsize}:{1 if deleted else 0}:{name}",
            "name": name,
            "is_dir": is_dir,
            "deleted": deleted,
            "size": fsize,
            "cluster": cluster,
            "data_offset": f"0x{data_off:x}" if data_off else "",
            "modified": _dos_dt_iso(mdate, mtime),
            "extractable": (not is_dir and cluster >= 2 and fsize > 0),
        })
        if len(entries) >= max_entries:
            break

    return {
        "filesystem": "FAT32" if is_fat32 else "FAT16",
        "partition_offset": f"0x{part_off:x}",
        "volume_label": vol_label,
        "bytes_per_sector": bps,
        "cluster_size": cluster_size,
        "entries": entries,
        "deleted_count": sum(1 for e in entries if e["deleted"]),
        "total_entries": len(entries),
    }


def _extract_fat(f, part_off: int, file_size: int, is_fat32: bool, file_id: str) -> tuple[str, bytes]:
    parts = file_id.split(":", 4)
    cluster = int(parts[1])
    fsize = min(int(parts[2]), 16 * 1024 * 1024)
    deleted = parts[3] == "1"
    name = parts[4].lstrip("?") or f"fat_cl{cluster}.bin"

    f.seek(part_off)
    bpb = f.read(512)
    bps = struct.unpack_from("<H", bpb, 11)[0] or 512
    spc = bpb[13] or 1
    reserved = struct.unpack_from("<H", bpb, 14)[0]
    num_fats = bpb[16] or 2
    root_entries = struct.unpack_from("<H", bpb, 17)[0]
    fat_sz = struct.unpack_from("<I", bpb, 36)[0] if is_fat32 else struct.unpack_from("<H", bpb, 22)[0]
    cluster_size = bps * spc
    fat_off = part_off + reserved * bps
    root_dir_sectors = ((root_entries * 32) + (bps - 1)) // bps if not is_fat32 else 0
    first_data_off = fat_off + num_fats * fat_sz * bps + root_dir_sectors * bps

    out = bytearray()
    cur = cluster
    seen: set[int] = set()
    eoc = 0x0FFFFFF8 if is_fat32 else 0xFFF8
    while len(out) < fsize and cur >= 2 and cur not in seen:
        seen.add(cur)
        doff = first_data_off + (cur - 2) * cluster_size
        if doff >= file_size:
            break
        f.seek(doff)
        out.extend(f.read(min(cluster_size, fsize - len(out))))
        if deleted:
            cur += 1  # Contiguous recovery for unallocated FAT entries
            continue
        ent_off = fat_off + cur * (4 if is_fat32 else 2)
        if ent_off + 4 > file_size:
            break
        f.seek(ent_off)
        nxt = (struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF) if is_fat32 else struct.unpack("<H", f.read(2))[0]
        if nxt >= eoc or nxt < 2:
            break
        cur = nxt
    return name, bytes(out[:fsize])


# ---------------------------------------------------------------------------
# NTFS ($MFT Walker)
# ---------------------------------------------------------------------------
def _parse_ntfs(f, part_off: int, file_size: int, max_entries: int) -> dict[str, Any]:
    f.seek(part_off)
    vbr = f.read(512)
    bps = struct.unpack_from("<H", vbr, 11)[0] or 512
    spc = vbr[13] or 8
    mft_lcn = struct.unpack_from("<Q", vbr, 48)[0]
    cluster_size = bps * spc
    mft_off = part_off + mft_lcn * cluster_size

    entries: list[dict[str, Any]] = []
    scan_records = min(512, max(0, (file_size - mft_off) // 1024))
    for rec_idx in range(scan_records):
        rec_off = mft_off + rec_idx * 1024
        if rec_off + 1024 > file_size:
            break
        f.seek(rec_off)
        rec = f.read(1024)
        if rec[:4] != b"FILE":
            continue
        attr_off = struct.unpack_from("<H", rec, 20)[0]
        flags = struct.unpack_from("<H", rec, 22)[0]
        in_use = bool(flags & 0x01)
        is_dir = bool(flags & 0x02)

        fname = ""
        fsize = 0
        mtime = ""
        has_data = False
        pos = attr_off
        while 0 < pos <= 1016:
            atype = struct.unpack_from("<I", rec, pos)[0]
            if atype == 0xFFFFFFFF:
                break
            alen = struct.unpack_from("<I", rec, pos + 4)[0]
            if alen < 16 or pos + alen > 1024:
                break
            non_res = rec[pos + 8]
            if atype == 0x10 and not non_res:
                c_off = struct.unpack_from("<H", rec, pos + 20)[0]
                if pos + c_off + 16 <= 1024:
                    mtime = _filetime_iso(struct.unpack_from("<Q", rec, pos + c_off + 8)[0])
            elif atype == 0x30 and not non_res:
                c_off = struct.unpack_from("<H", rec, pos + 20)[0]
                if pos + c_off + 66 <= 1024:
                    nlen = rec[pos + c_off + 64]
                    ns = rec[pos + c_off + 65]
                    cand = rec[pos + c_off + 66:pos + c_off + 66 + nlen * 2].decode("utf-16le", errors="ignore")
                    if cand and (not fname or ns in (1, 3)):
                        fname = cand
            elif atype == 0x80:
                has_data = True
                if not non_res:
                    fsize = max(fsize, struct.unpack_from("<I", rec, pos + 16)[0])
                elif pos + 56 <= 1024:
                    fsize = max(fsize, struct.unpack_from("<Q", rec, pos + 48)[0])
            pos += alen

        if not fname:
            continue
        entries.append({
            "id": f"ntfs:{rec_idx}:{fname}",
            "name": fname,
            "is_dir": is_dir,
            "deleted": not in_use,
            "size": fsize,
            "mft_record": rec_idx,
            "data_offset": f"0x{rec_off:x}",
            "modified": mtime,
            "extractable": (not is_dir and has_data and fsize > 0),
        })
        if len(entries) >= max_entries:
            break

    return {
        "filesystem": "NTFS",
        "partition_offset": f"0x{part_off:x}",
        "bytes_per_sector": bps,
        "cluster_size": cluster_size,
        "mft_offset": f"0x{mft_off:x}",
        "entries": entries,
        "deleted_count": sum(1 for e in entries if e["deleted"]),
        "total_entries": len(entries),
    }


def _extract_ntfs(f, part_off: int, file_size: int, file_id: str) -> tuple[str, bytes]:
    _, rec_s, name = file_id.split(":", 2)
    rec_idx = int(rec_s)
    f.seek(part_off)
    vbr = f.read(512)
    bps = struct.unpack_from("<H", vbr, 11)[0] or 512
    spc = vbr[13] or 8
    mft_lcn = struct.unpack_from("<Q", vbr, 48)[0]
    cluster_size = bps * spc
    rec_off = part_off + mft_lcn * cluster_size + rec_idx * 1024
    f.seek(rec_off)
    rec = f.read(1024)
    if rec[:4] != b"FILE":
        raise ValueError("Invalid NTFS MFT record.")
    pos = struct.unpack_from("<H", rec, 20)[0]
    while 0 < pos <= 1016:
        atype = struct.unpack_from("<I", rec, pos)[0]
        if atype == 0xFFFFFFFF:
            break
        alen = struct.unpack_from("<I", rec, pos + 4)[0]
        if alen < 16 or pos + alen > 1024:
            break
        if atype == 0x80:
            non_res = rec[pos + 8]
            if not non_res:
                c_len = struct.unpack_from("<I", rec, pos + 16)[0]
                c_off = struct.unpack_from("<H", rec, pos + 20)[0]
                return name, rec[pos + c_off:pos + c_off + c_len]
            real_sz = min(struct.unpack_from("<Q", rec, pos + 48)[0], 16 * 1024 * 1024)
            run_off = struct.unpack_from("<H", rec, pos + 32)[0]
            runs = _decode_ntfs_runs(rec[pos + run_off:pos + alen])
            out = bytearray()
            for lcn, cnt in runs:
                take = min(cnt * cluster_size, max(0, real_sz - len(out)))
                if take <= 0:
                    break
                if lcn < 0:
                    out.extend(b"\x00" * take)
                else:
                    doff = part_off + lcn * cluster_size
                    if doff < file_size:
                        f.seek(doff)
                        out.extend(f.read(take))
            return name, bytes(out[:real_sz])
        pos += alen
    raise ValueError("No $DATA attribute found in NTFS MFT record.")


# ---------------------------------------------------------------------------
# EXT2 / EXT3 / EXT4
# ---------------------------------------------------------------------------
def _ext_read_inode_data(f, part_off: int, file_size: int, block_size: int, inode: bytes, max_bytes: int) -> bytes:
    i_flags = struct.unpack_from("<I", inode, 32)[0]
    i_block = inode[40:100]
    out = bytearray()
    # Extent tree (EXT4_EXTENTS_FL = 0x80000) or magic 0xF30A
    if (i_flags & 0x80000) or struct.unpack_from("<H", i_block, 0)[0] == 0xF30A:
        eh_entries = struct.unpack_from("<H", i_block, 2)[0]
        eh_depth = struct.unpack_from("<H", i_block, 6)[0]
        if eh_depth == 0:
            for i in range(min(eh_entries, 4)):
                eo = 12 + i * 12
                ee_len = struct.unpack_from("<H", i_block, eo + 4)[0] & 0x7FFF
                ee_hi = struct.unpack_from("<H", i_block, eo + 6)[0]
                ee_lo = struct.unpack_from("<I", i_block, eo + 8)[0]
                blk = (ee_hi << 32) | ee_lo
                doff = part_off + blk * block_size
                take = min(ee_len * block_size, max_bytes - len(out))
                if take <= 0 or doff >= file_size:
                    break
                f.seek(doff)
                out.extend(f.read(take))
    else:
        for i in range(12):
            blk = struct.unpack_from("<I", i_block, i * 4)[0]
            if not blk:
                continue
            doff = part_off + blk * block_size
            take = min(block_size, max_bytes - len(out))
            if take <= 0 or doff >= file_size:
                break
            f.seek(doff)
            out.extend(f.read(take))
    return bytes(out[:max_bytes])


def _parse_ext(f, part_off: int, file_size: int, max_entries: int) -> dict[str, Any]:
    f.seek(part_off + 1024)
    sb = f.read(1024)
    inodes_count = struct.unpack_from("<I", sb, 0)[0]
    blocks_count = struct.unpack_from("<I", sb, 4)[0]
    block_size = _ext_block_size(sb)
    if not block_size:
        raise ValueError("Corrupt or hostile ext superblock (block size out of range)")
    inodes_per_group = struct.unpack_from("<I", sb, 40)[0] or 1
    rev_level = struct.unpack_from("<I", sb, 76)[0]
    inode_size = struct.unpack_from("<H", sb, 88)[0] if rev_level >= 1 else 128
    vol_name = sb[120:136].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

    bgdt_off = part_off + (2048 if block_size == 1024 else block_size)
    f.seek(bgdt_off)
    bgd = f.read(32)
    inode_table_blk = struct.unpack_from("<I", bgd, 8)[0]
    inode_table_off = part_off + inode_table_blk * block_size

    # Root inode is #2 (index 1)
    root_ino_off = inode_table_off + inode_size
    f.seek(root_ino_off)
    root_ino = f.read(inode_size)
    root_sz = struct.unpack_from("<I", root_ino, 4)[0] or block_size
    dir_bytes = _ext_read_inode_data(f, part_off, file_size, block_size, root_ino, min(root_sz, 65536))

    entries: list[dict[str, Any]] = []
    pos = 0
    while pos + 8 <= len(dir_bytes):
        ino_num, rec_len, name_len, ftype = struct.unpack_from("<IHBB", dir_bytes, pos)
        if rec_len < 8:
            break
        if ino_num and name_len and pos + 8 + name_len <= len(dir_bytes):
            name = dir_bytes[pos + 8:pos + 8 + name_len].decode("utf-8", errors="replace")
            if name not in (".", ".."):
                ino_off = inode_table_off + (ino_num - 1) * inode_size
                fsize = 0
                mtime = ""
                deleted = False
                is_dir = ftype == 2
                if ino_off + inode_size <= file_size:
                    f.seek(ino_off)
                    ib = f.read(inode_size)
                    imode = struct.unpack_from("<H", ib, 0)[0]
                    fsize = struct.unpack_from("<I", ib, 4)[0]
                    mtime = _unix_iso(struct.unpack_from("<I", ib, 16)[0])
                    dtime = struct.unpack_from("<I", ib, 20)[0]
                    deleted = dtime != 0
                    if (imode & 0xF000) == 0x4000:
                        is_dir = True
                entries.append({
                    "id": f"ext:{ino_num}:{name}",
                    "name": name,
                    "inode": ino_num,
                    "is_dir": is_dir,
                    "deleted": deleted,
                    "size": fsize,
                    "data_offset": f"0x{ino_off:x}",
                    "modified": mtime,
                    "extractable": (not is_dir and fsize > 0),
                })
                if len(entries) >= max_entries:
                    break
        pos += rec_len

    return {
        "filesystem": "EXT2/3/4",
        "partition_offset": f"0x{part_off:x}",
        "volume_label": vol_name,
        "block_size": block_size,
        "inodes_count": inodes_count,
        "blocks_count": blocks_count,
        "entries": entries,
        "deleted_count": sum(1 for e in entries if e["deleted"]),
        "total_entries": len(entries),
    }


def _extract_ext(f, part_off: int, file_size: int, file_id: str) -> tuple[str, bytes]:
    _, ino_s, name = file_id.split(":", 2)
    ino_num = int(ino_s)
    f.seek(part_off + 1024)
    sb = f.read(1024)
    block_size = _ext_block_size(sb)
    if not block_size:
        raise ValueError("Corrupt or hostile ext superblock (block size out of range)")
    rev_level = struct.unpack_from("<I", sb, 76)[0]
    inode_size = struct.unpack_from("<H", sb, 88)[0] if rev_level >= 1 else 128
    bgdt_off = part_off + (2048 if block_size == 1024 else block_size)
    f.seek(bgdt_off)
    inode_table_blk = struct.unpack_from("<I", f.read(32), 8)[0]
    ino_off = part_off + inode_table_blk * block_size + (ino_num - 1) * inode_size
    f.seek(ino_off)
    inode = f.read(inode_size)
    fsize = min(struct.unpack_from("<I", inode, 4)[0], 16 * 1024 * 1024)
    return name, _ext_read_inode_data(f, part_off, file_size, block_size, inode, fsize)


# ---------------------------------------------------------------------------
# Apple APFS Container (`NXSB`) & Volume Superblocks (`APSB`)
# ---------------------------------------------------------------------------
def _apfs_ns_iso(ns: int) -> str:
    if not ns or ns < 1_000_000_000:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ns / 1e9, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _parse_apfs(f, part_off: int, file_size: int, max_entries: int) -> dict[str, Any]:
    f.seek(part_off)
    nx = f.read(4096)
    block_size = struct.unpack_from("<I", nx, 36)[0] if len(nx) >= 40 else 4096
    if block_size not in (4096, 8192, 16384, 32768, 65536):
        block_size = 4096
    block_count = struct.unpack_from("<Q", nx, 40)[0] if len(nx) >= 48 else 0
    nx_uuid = str(uuid.UUID(bytes=nx[72:88])).upper() if len(nx) >= 88 else ""
    omap_oid = struct.unpack_from("<Q", nx, 160)[0] if len(nx) >= 168 else 0

    volumes: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    scan_limit = min(file_size - part_off, 16 * 1024 * 1024)
    seen_uuids: set[str] = set()
    for blk_off in range(block_size, scan_limit, block_size):
        if len(volumes) >= max_entries:
            break
        f.seek(part_off + blk_off)
        blk = f.read(min(1024, file_size - (part_off + blk_off)))
        if len(blk) < 960 or blk[32:36] != b"APSB":
            continue
        vol_uuid = str(uuid.UUID(bytes=blk[240:256])).upper()
        if vol_uuid in seen_uuids:
            continue
        seen_uuids.add(vol_uuid)
        fs_flags = struct.unpack_from("<Q", blk, 80)[0]
        unencrypted = bool(fs_flags & 0x01)
        num_files = struct.unpack_from("<Q", blk, 184)[0]
        num_dirs = struct.unpack_from("<Q", blk, 192)[0]
        formatted_by = blk[256:288].split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
        create_ns = struct.unpack_from("<Q", blk, 288)[0]
        vol_name = blk[704:960].split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip() or f"APFS_Volume_{len(volumes) + 1}"
        vol_obj = {
            "name": vol_name,
            "uuid": vol_uuid,
            "encrypted": not unencrypted,
            "num_files": num_files,
            "num_directories": num_dirs,
            "formatted_by": formatted_by,
            "created_utc": _apfs_ns_iso(create_ns),
            "block_offset": f"0x{part_off + blk_off:x}",
        }
        volumes.append(vol_obj)
        entries.append({
            "id": f"apfs:{blk_off}:{vol_name}",
            "name": f"{vol_name} ({'Encrypted/FileVault' if not unencrypted else 'Unencrypted'}, {num_files} files, {num_dirs} dirs)",
            "is_dir": True,
            "deleted": False,
            "size": num_files,
            "data_offset": f"0x{part_off + blk_off:x}",
            "modified": vol_obj["created_utc"],
            "extractable": False,
        })

    return {
        "filesystem": "Apple APFS",
        "partition_offset": f"0x{part_off:x}",
        "container_uuid": nx_uuid,
        "block_size": block_size,
        "block_count": block_count,
        "omap_oid": omap_oid,
        "volumes": volumes,
        "entries": entries,
        "deleted_count": 0,
        "total_entries": len(entries),
    }


# ---------------------------------------------------------------------------
# Public Entry Points
# ---------------------------------------------------------------------------
def browse_disk_partition(path: str, partition_offset: int = 0, max_entries: int = 200) -> dict[str, Any]:
    """Browse a FAT16/FAT32, NTFS, EXT2/3/4, or APFS filesystem at `partition_offset` in a raw or container disk image."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Disk image not found: {path}")
    with open_disk_image(path) as f:
        file_size = f.size
        fs = _detect_fs_at(f, partition_offset, file_size)
        if fs == "fat32":
            res = _parse_fat(f, partition_offset, file_size, True, max_entries)
        elif fs == "fat16":
            res = _parse_fat(f, partition_offset, file_size, False, max_entries)
        elif fs == "ntfs":
            res = _parse_ntfs(f, partition_offset, file_size, max_entries)
        elif fs == "ext4":
            res = _parse_ext(f, partition_offset, file_size, max_entries)
        elif fs == "apfs":
            res = _parse_apfs(f, partition_offset, file_size, max_entries)
        else:
            res = {
                "filesystem": "Unsupported / Unformatted",
                "partition_offset": f"0x{partition_offset:x}",
                "entries": [],
                "deleted_count": 0,
                "total_entries": 0,
            }
        if f.container_kind != "raw":
            res["container"] = f.metadata
        return res


def extract_disk_file(path: str, partition_offset: int, file_id: str) -> tuple[str, bytes]:
    """Extract a regular or deleted file from a FAT16/FAT32, NTFS, or EXT2/3/4 partition (raw or E01/QCOW2/VHDX/VMDK)."""
    with open_disk_image(path) as f:
        file_size = f.size
        fs = _detect_fs_at(f, partition_offset, file_size)
        if fs == "fat32":
            return _extract_fat(f, partition_offset, file_size, True, file_id)
        if fs == "fat16":
            return _extract_fat(f, partition_offset, file_size, False, file_id)
        if fs == "ntfs":
            return _extract_ntfs(f, partition_offset, file_size, file_id)
        if fs == "ext4":
            return _extract_ext(f, partition_offset, file_size, file_id)
    raise ValueError(f"Unsupported filesystem at offset 0x{partition_offset:x}")
