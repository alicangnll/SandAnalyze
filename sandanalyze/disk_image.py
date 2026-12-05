"""Pure-Python Virtual Disk & Forensic Image Container Reader.

Provides a transparent, seekable, read-only file-like stream (`open_disk_image`)
over forensic and virtual disk container formats with zero external CLI tools:
- E01 / EWF (Expert Witness Format: `EVF\\x09\\x0d\\x0a\\xff\\x00`, multi-segment & zlib chunks)
- QCOW2 (`QFI\\xfb` v2/v3: L1/L2 cluster tables, sparse & deflate-compressed clusters)
- VHDX (`vhdxfile`: dual headers, Region Table, Metadata items, BAT with chunk-ratio skip)
- VMDK (`KDMV` monolithic/streamOptimized sparse GD->GT + text descriptor extents)
- Raw Disk Image fallback
"""

from __future__ import annotations

import bisect
import collections
import io
import os
import re
import struct
import uuid
import zlib
from typing import Any

from sandanalyze.safe_io import safe_zlib_decompress

_EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
_QCOW2_MAGIC = b"QFI\xfb"
_VHDX_MAGIC = b"vhdxfile"
_VMDK_SPARSE_MAGIC = b"KDMV"

_VHDX_BAT_GUID = "2DC27766-F623-4200-9D64-115E9BFD4A08"
_VHDX_META_GUID = "8B7CA206-4790-4B9A-B8FE-575F050F886E"
_VHDX_FILE_PARAMS_GUID = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B"
_VHDX_VDISK_SIZE_GUID = "2FA54224-CD1B-4876-B211-5DBED83BF4B8"
_VHDX_LOGICAL_SEC_GUID = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F"


def _guid_le(raw16: bytes) -> str:
    if len(raw16) < 16:
        return ""
    return str(uuid.UUID(bytes_le=raw16)).upper()


def detect_disk_container(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect whether a file is an E01/EWF, QCOW2, VHDX, or VMDK virtual/forensic disk image."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(512)
        except OSError:
            head = b""

    if len(head) >= 8 and head[:8] == _EWF_MAGIC:
        return {"is_container": True, "kind": "e01", "format": "Expert Witness Forensic Image (E01 / EWF)"}
    if len(head) >= 4 and head[:4] == _QCOW2_MAGIC:
        ver = struct.unpack_from(">I", head, 4)[0] if len(head) >= 8 else 0
        if ver in (2, 3):
            return {"is_container": True, "kind": "qcow2", "format": f"QEMU QCOW2 Virtual Disk (v{ver})"}
    if len(head) >= 8 and head[:8] == _VHDX_MAGIC:
        return {"is_container": True, "kind": "vhdx", "format": "Microsoft Hyper-V VHDX Virtual Disk"}
    if len(head) >= 4 and head[:4] == _VMDK_SPARSE_MAGIC:
        return {"is_container": True, "kind": "vmdk_sparse", "format": "VMware VMDK Sparse Virtual Disk"}
    if len(head) >= 22 and head.lstrip().startswith(b"# Disk DescriptorFile"):
        return {"is_container": True, "kind": "vmdk_desc", "format": "VMware VMDK Descriptor"}
    return {"is_container": False, "kind": "", "format": ""}


class _BaseDiskStream:
    """Common seek/tell/read wrapper over block/chunk-addressed disk containers."""

    format_name: str = "Raw Disk Image"
    container_kind: str = "raw"

    def __init__(self, path: str) -> None:
        self.path = path
        self.size = 0
        self._pos = 0
        self.metadata: dict[str, Any] = {}
        self._cache: collections.OrderedDict[int, bytes] = collections.OrderedDict()
        self._cache_limit = 64

    def _cache_get(self, key: int) -> bytes | None:
        val = self._cache.get(key)
        if val is not None:
            self._cache.move_to_end(key)
        return val

    def _cache_put(self, key: int, data: bytes) -> None:
        self._cache[key] = data
        self._cache.move_to_end(key)
        while len(self._cache) > self._cache_limit:
            self._cache.popitem(last=False)

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self.size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        self._pos = max(0, target)
        return self._pos

    def _read_at(self, offset: int, length: int) -> bytes:
        raise NotImplementedError

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self.size:
            return b""
        if size is None or size < 0:
            to_read = min(self.size - self._pos, 32 * 1024 * 1024)
        else:
            to_read = min(size, self.size - self._pos)
        if to_read <= 0:
            return b""
        data = self._read_at(self._pos, to_read)
        self._pos += len(data)
        return data

    def close(self) -> None:
        pass

    def __enter__(self) -> "_BaseDiskStream":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()


class RawDiskStream(_BaseDiskStream):
    format_name = "Raw Disk Image"
    container_kind = "raw"

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._fh = open(path, "rb")
        self.size = os.path.getsize(path)
        self.metadata = {"container": "raw", "virtual_size": self.size, "physical_size": self.size}

    def _read_at(self, offset: int, length: int) -> bytes:
        self._fh.seek(offset)
        return self._fh.read(length)

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 1. Expert Witness Format (E01 / EWF)
# ---------------------------------------------------------------------------
def _find_ewf_segments(path: str) -> list[str]:
    """Discover sibling EWF segments (.E01, .E02, ..., .E99, .EAA...) in the same directory."""
    base, ext = os.path.splitext(path)
    if len(ext) == 4 and ext[1].lower() == "e" and ext[2:].isdigit():
        segs: list[str] = [path]
        d = os.path.dirname(path) or "."
        prefix = os.path.basename(base)
        upper = ext[1].isupper()
        for num in range(int(ext[2:]) + 1, 100):
            cand = os.path.join(d, f"{prefix}.{'E' if upper else 'e'}{num:02d}")
            if os.path.isfile(cand):
                segs.append(cand)
            else:
                break
        return segs
    return [path]


def _parse_ewf_header_text(raw_comp: bytes, utf16: bool = False) -> dict[str, str]:
    try:
        dec = safe_zlib_decompress(raw_comp, max_bytes=256 * 1024)
    except Exception:
        return {}
    text = dec.decode("utf-16le" if utf16 else "latin-1", errors="ignore").lstrip("﻿")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    field_map = {
        "a": "description",
        "c": "case_number",
        "n": "evidence_number",
        "e": "examiner",
        "t": "notes",
        "m": "acquired_date",
        "u": "system_date",
        "av": "acquiry_version",
        "ov": "acquiry_os",
        "md": "model",
        "sn": "serial_number",
    }
    out: dict[str, str] = {}
    for idx in range(len(lines) - 1):
        keys = lines[idx].split("\t")
        vals = lines[idx + 1].split("\t")
        if len(keys) >= 2 and all(k in field_map or len(k) <= 3 for k in keys):
            if any(k in field_map for k in keys):
                for k, v in zip(keys, vals):
                    if k in field_map and v:
                        out[field_map[k]] = v
                break
    return out


class E01DiskStream(_BaseDiskStream):
    format_name = "Expert Witness Forensic Image (E01 / EWF)"
    container_kind = "e01"

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._seg_paths = _find_ewf_segments(path)
        self._fhs = [open(p, "rb") for p in self._seg_paths]
        self._tables: list[tuple[int, int, int, int, int, int]] = []  # (seg_idx, table_base, entries_off, count, sectors_end, table_sec_pos)
        self._table_starts: list[int] = []  # first global chunk index of each table
        self._total_chunks = 0
        self._bytes_per_sector = 512
        self._sectors_per_chunk = 64
        self._chunk_size = 32768
        self._sector_count = 0
        self._chunk_count = 0
        self._header_meta: dict[str, str] = {}
        self._stored_md5 = ""
        self._stored_sha1 = ""
        self._parse_all_segments()

    def _parse_all_segments(self) -> None:
        for seg_idx, fh in enumerate(self._fhs):
            fsize = os.path.getsize(self._seg_paths[seg_idx])
            fh.seek(0)
            hdr = fh.read(13)
            if len(hdr) < 13 or hdr[:8] != _EWF_MAGIC:
                continue
            pos = 13
            seen_pos: set[int] = set()
            last_sectors_end = 0
            while pos + 76 <= fsize and pos not in seen_pos:
                seen_pos.add(pos)
                fh.seek(pos)
                sec = fh.read(76)
                if len(sec) < 76:
                    break
                stype = sec[:16].split(b"\x00", 1)[0].decode("ascii", errors="ignore").lower()
                next_off, sec_size = struct.unpack_from("<QQ", sec, 16)
                data_start = pos + 76
                data_end = min(fsize, pos + sec_size) if sec_size >= 76 else (next_off if next_off > pos else fsize)

                if stype == "header" and not self._header_meta and data_end > data_start:
                    fh.seek(data_start)
                    self._header_meta.update(_parse_ewf_header_text(fh.read(min(65536, data_end - data_start)), utf16=False))
                elif stype == "header2" and data_end > data_start:
                    fh.seek(data_start)
                    parsed2 = _parse_ewf_header_text(fh.read(min(65536, data_end - data_start)), utf16=True)
                    if parsed2:
                        self._header_meta.update(parsed2)
                elif stype in ("volume", "disk", "data") and data_end - data_start >= 24:
                    fh.seek(data_start)
                    vbuf = fh.read(min(1052, data_end - data_start))
                    cc, spc, bps = struct.unpack_from("<III", vbuf, 4)
                    sc = struct.unpack_from("<Q", vbuf, 16)[0]
                    if bps in (512, 1024, 2048, 4096):
                        self._bytes_per_sector = bps
                    if 1 <= spc <= 4096:
                        self._sectors_per_chunk = spc
                    self._chunk_size = self._bytes_per_sector * self._sectors_per_chunk
                    if cc > 0:
                        self._chunk_count = cc
                    if sc > 0:
                        self._sector_count = sc
                elif stype == "sectors":
                    last_sectors_end = data_end
                elif stype == "table" and data_end - data_start >= 24:
                    # Only the table header is recorded; entries are resolved per chunk on demand,
                    # so a multi-million-entry table never becomes a list in memory.
                    fh.seek(data_start)
                    thdr = fh.read(24)
                    entry_cnt = struct.unpack_from("<I", thdr, 0)[0]
                    table_base = struct.unpack_from("<Q", thdr, 8)[0]
                    entry_cnt = min(entry_cnt, max(0, (data_end - (data_start + 24)) // 4))
                    self._tables.append((seg_idx, table_base, data_start + 24, entry_cnt, last_sectors_end, pos))
                    self._table_starts.append(self._total_chunks)
                    self._total_chunks += entry_cnt
                elif stype == "hash" and data_end - data_start >= 16:
                    fh.seek(data_start)
                    self._stored_md5 = fh.read(16).hex()
                elif stype == "digest" and data_end - data_start >= 36:
                    fh.seek(data_start)
                    d = fh.read(36)
                    self._stored_md5 = d[:16].hex()
                    self._stored_sha1 = d[16:36].hex()
                elif stype in ("done", "next"):
                    break

                if next_off <= pos or next_off >= fsize:
                    break
                pos = next_off

        if self._sector_count > 0:
            self.size = self._sector_count * self._bytes_per_sector
        else:
            self.size = self._total_chunks * self._chunk_size
        # The chunk cache is budgeted in bytes, not entries (chunks can be as large as 16 MB).
        self._cache_limit = max(2, min(64, (256 * 1024 * 1024) // max(1, self._chunk_size)))

        self.metadata = {
            "container": "e01",
            "format": self.format_name,
            "segments": len(self._seg_paths),
            "virtual_size": self.size,
            "physical_size": sum(os.path.getsize(p) for p in self._seg_paths),
            "bytes_per_sector": self._bytes_per_sector,
            "sectors_per_chunk": self._sectors_per_chunk,
            "chunk_size": self._chunk_size,
            "chunk_count": self._total_chunks,
            "stored_md5": self._stored_md5,
            "stored_sha1": self._stored_sha1,
            **self._header_meta,
        }

    def _read_chunk(self, idx: int) -> bytes:
        cached = self._cache_get(idx)
        if cached is not None:
            return cached
        if idx < 0 or idx >= self._total_chunks:
            return b"\x00" * self._chunk_size
        fh, off, clen, comp = self._chunk_location(idx)
        fh.seek(off)
        raw = fh.read(min(clen, self._chunk_size + 65536))
        if comp:
            try:
                out = safe_zlib_decompress(raw, max_bytes=self._chunk_size + 4096)
            except Exception:
                out = b"\x00" * self._chunk_size
        else:
            # Uncompressed EWF chunks carry a trailing 4-byte Adler-32 checksum
            out = raw[: self._chunk_size]
        if len(out) < self._chunk_size:
            out = out + b"\x00" * (self._chunk_size - len(out))
        elif len(out) > self._chunk_size:
            out = out[: self._chunk_size]
        self._cache_put(idx, out)
        return out

    def _chunk_location(self, idx: int) -> tuple[Any, int, int, bool]:
        """Resolve chunk `idx` to (file handle, byte offset, stored length, compressed) with two small reads."""
        t_i = bisect.bisect_right(self._table_starts, idx) - 1
        seg_idx, table_base, ent_off, cnt, sectors_end, table_sec_pos = self._tables[t_i]
        i = idx - self._table_starts[t_i]
        fh = self._fhs[seg_idx]
        fh.seek(ent_off + i * 4)
        raw = fh.read(8 if i + 1 < cnt else 4)
        ent = struct.unpack_from("<I", raw, 0)[0]
        comp = bool(ent & 0x80000000)
        off = table_base + (ent & 0x7FFFFFFF)
        if i + 1 < cnt:
            clen = max(0, table_base + (struct.unpack_from("<I", raw, 4)[0] & 0x7FFFFFFF) - off)
        else:
            end_ref = sectors_end if sectors_end > off else table_sec_pos
            clen = max(0, end_ref - off)
            if clen == 0 or clen > self._chunk_size + 4096:
                clen = min(self._chunk_size + 1024, max(0, os.path.getsize(self._seg_paths[seg_idx]) - off))
        return fh, off, clen, comp

    def _read_at(self, offset: int, length: int) -> bytes:
        out = bytearray()
        cur = offset
        rem = length
        csz = self._chunk_size
        while rem > 0 and cur < self.size:
            cidx = cur // csz
            in_off = cur % csz
            chunk = self._read_chunk(cidx)
            take = min(rem, csz - in_off, self.size - cur)
            out.extend(chunk[in_off : in_off + take])
            cur += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        for fh in self._fhs:
            try:
                fh.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 2. QEMU QCOW2 (v2 & v3)
# ---------------------------------------------------------------------------
class Qcow2DiskStream(_BaseDiskStream):
    format_name = "QEMU QCOW2 Virtual Disk"
    container_kind = "qcow2"

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._fh = open(path, "rb")
        self._file_size = os.path.getsize(path)
        hdr = self._fh.read(104)
        if len(hdr) < 72 or hdr[:4] != _QCOW2_MAGIC:
            self.close()
            raise ValueError("Invalid QCOW2 header")
        (
            _magic,
            self._version,
            backing_off,
            backing_sz,
            self._cluster_bits,
            self.size,
            self._crypt_method,
            self._l1_size,
            self._l1_offset,
        ) = struct.unpack_from(">4sIQIIQIIQ", hdr, 0)
        if not (9 <= self._cluster_bits <= 21) or self.size > (1 << 50):
            self.close()
            raise ValueError(f"Unsupported QCOW2 cluster_bits={self._cluster_bits}")
        self._cluster_size = 1 << self._cluster_bits
        self._l2_entries = self._cluster_size // 8
        self._backing_file = ""
        if backing_off and backing_sz and backing_off + backing_sz <= self._file_size:
            self._fh.seek(backing_off)
            self._backing_file = self._fh.read(min(backing_sz, 512)).decode("utf-8", errors="ignore")

        self._l1_table: list[int] = []
        if self._l1_offset and self._l1_size and self._l1_offset < self._file_size:
            self._fh.seek(self._l1_offset)
            n = min(self._l1_size, max(0, (self._file_size - self._l1_offset) // 8), 262144)
            raw_l1 = self._fh.read(n * 8)
            self._l1_table = list(struct.unpack(f">{n}Q", raw_l1))

        self._l2_cache: dict[int, list[int]] = {}
        self.format_name = f"QEMU QCOW2 Virtual Disk (v{self._version})"
        self.metadata = {
            "container": "qcow2",
            "format": self.format_name,
            "version": self._version,
            "virtual_size": self.size,
            "physical_size": self._file_size,
            "cluster_size": self._cluster_size,
            "l1_entries": len(self._l1_table),
            "encrypted": self._crypt_method != 0,
            "backing_file": self._backing_file,
        }

    def _get_l2_table(self, l2_offset: int) -> list[int]:
        tbl = self._l2_cache.get(l2_offset)
        if tbl is not None:
            return tbl
        if l2_offset <= 0 or l2_offset + self._cluster_size > self._file_size:
            return []
        self._fh.seek(l2_offset)
        raw = self._fh.read(self._cluster_size)
        tbl = list(struct.unpack(f">{len(raw) // 8}Q", raw))
        if len(self._l2_cache) > 32:
            self._l2_cache.pop(next(iter(self._l2_cache)))
        self._l2_cache[l2_offset] = tbl
        return tbl

    def _read_cluster(self, cluster_idx: int) -> bytes:
        cached = self._cache_get(cluster_idx)
        if cached is not None:
            return cached
        l1_idx = cluster_idx // self._l2_entries
        l2_idx = cluster_idx % self._l2_entries
        if l1_idx >= len(self._l1_table):
            return b"\x00" * self._cluster_size
        l2_off = self._l1_table[l1_idx] & 0x00FFFFFFFFFFFE00
        if l2_off == 0:
            return b"\x00" * self._cluster_size
        l2_tbl = self._get_l2_table(l2_off)
        if l2_idx >= len(l2_tbl):
            return b"\x00" * self._cluster_size
        entry = l2_tbl[l2_idx]
        if entry == 0:
            return b"\x00" * self._cluster_size
        if entry & (1 << 62):  # Compressed cluster (raw deflate)
            x = 62 - (self._cluster_bits - 8)
            coff = entry & ((1 << x) - 1)
            csectors = ((entry >> x) & ((1 << (62 - x)) - 1)) + 1
            if coff < self._file_size:
                self._fh.seek(coff)
                comp_buf = self._fh.read(min(csectors * 512, self._file_size - coff))
                try:
                    dobj = zlib.decompressobj(-15)
                    out = dobj.decompress(comp_buf, self._cluster_size)
                except Exception:
                    out = b"\x00" * self._cluster_size
            else:
                out = b"\x00" * self._cluster_size
        else:
            if self._version >= 3 and (entry & 1):  # Explicit zero cluster
                out = b"\x00" * self._cluster_size
            else:
                host_off = entry & 0x00FFFFFFFFFFFE00
                if host_off == 0 or host_off >= self._file_size:
                    out = b"\x00" * self._cluster_size
                else:
                    self._fh.seek(host_off)
                    out = self._fh.read(self._cluster_size)
        if len(out) < self._cluster_size:
            out = out + b"\x00" * (self._cluster_size - len(out))
        self._cache_put(cluster_idx, out)
        return out

    def _read_at(self, offset: int, length: int) -> bytes:
        out = bytearray()
        cur = offset
        rem = length
        csz = self._cluster_size
        while rem > 0 and cur < self.size:
            cidx = cur >> self._cluster_bits
            in_off = cur & (csz - 1)
            cluster = self._read_cluster(cidx)
            take = min(rem, csz - in_off, self.size - cur)
            out.extend(cluster[in_off : in_off + take])
            cur += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 3. Microsoft Hyper-V VHDX
# ---------------------------------------------------------------------------
class VhdxDiskStream(_BaseDiskStream):
    format_name = "Microsoft Hyper-V VHDX Virtual Disk"
    container_kind = "vhdx"

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._fh = open(path, "rb")
        self._file_size = os.path.getsize(path)
        self._fh.seek(0)
        if self._fh.read(8) != _VHDX_MAGIC:
            self.close()
            raise ValueError("Invalid VHDX header")

        # Parse Region Table (try 0x30000 then 0x40000)
        bat_off = bat_len = meta_off = meta_len = 0
        for rt_off in (0x30000, 0x40000):
            if rt_off + 16 > self._file_size:
                continue
            self._fh.seek(rt_off)
            rt = self._fh.read(16)
            if rt[:4] != b"regi":
                continue
            ecnt = struct.unpack_from("<I", rt, 8)[0]
            raw_e = self._fh.read(min(ecnt, 256) * 32)
            for i in range(len(raw_e) // 32):
                ent = raw_e[i * 32 : (i + 1) * 32]
                g = _guid_le(ent[:16])
                foff, flen = struct.unpack_from("<QI", ent, 16)
                if g == _VHDX_BAT_GUID:
                    bat_off, bat_len = foff, flen
                elif g == _VHDX_META_GUID:
                    meta_off, meta_len = foff, flen
            if bat_off and meta_off:
                break

        self._block_size = 32 * 1024 * 1024
        self._logical_sector_size = 512
        self._has_parent = False

        if meta_off and meta_off + 32 <= self._file_size:
            self._fh.seek(meta_off)
            mhdr = self._fh.read(32)
            if mhdr[:8] == b"metadata":
                mcnt = struct.unpack_from("<H", mhdr, 10)[0]
                raw_m = self._fh.read(min(mcnt, 256) * 32)
                for i in range(len(raw_m) // 32):
                    ent = raw_m[i * 32 : (i + 1) * 32]
                    ig = _guid_le(ent[:16])
                    ioff, ilen = struct.unpack_from("<II", ent, 16)
                    abs_off = meta_off + ioff
                    if abs_off + ilen > self._file_size:
                        continue
                    self._fh.seek(abs_off)
                    val = self._fh.read(min(ilen, 64))
                    if ig == _VHDX_FILE_PARAMS_GUID and len(val) >= 8:
                        bs, flags = struct.unpack_from("<II", val, 0)
                        if 1024 * 1024 <= bs <= 256 * 1024 * 1024:
                            self._block_size = bs
                        self._has_parent = bool(flags & 0x02)
                    elif ig == _VHDX_VDISK_SIZE_GUID and len(val) >= 8:
                        self.size = struct.unpack_from("<Q", val, 0)[0]
                    elif ig == _VHDX_LOGICAL_SEC_GUID and len(val) >= 4:
                        lss = struct.unpack_from("<I", val, 0)[0]
                        if lss in (512, 4096):
                            self._logical_sector_size = lss

        self._chunk_ratio = max(1, ((1 << 23) * self._logical_sector_size) // self._block_size)
        self._bat: list[int] = []
        if bat_off and bat_len and bat_off < self._file_size:
            self._fh.seek(bat_off)
            raw_bat = self._fh.read(min(bat_len, self._file_size - bat_off, 16 * 1024 * 1024))
            self._bat = list(struct.unpack(f"<{len(raw_bat) // 8}Q", raw_bat[: (len(raw_bat) // 8) * 8]))

        self.metadata = {
            "container": "vhdx",
            "format": self.format_name,
            "virtual_size": self.size,
            "physical_size": self._file_size,
            "block_size": self._block_size,
            "logical_sector_size": self._logical_sector_size,
            "bat_entries": len(self._bat),
            "differencing_disk": self._has_parent,
        }

    def _read_at(self, offset: int, length: int) -> bytes:
        out = bytearray()
        cur = offset
        rem = length
        bsz = self._block_size
        while rem > 0 and cur < self.size:
            blk_idx = cur // bsz
            in_off = cur % bsz
            take = min(rem, bsz - in_off, self.size - cur)
            bat_idx = blk_idx + (blk_idx // self._chunk_ratio)
            if bat_idx < len(self._bat):
                entry = self._bat[bat_idx]
                state = entry & 0x7
                host_mb = (entry >> 20) & 0xFFFFFFFFFFF
                host_off = (host_mb << 20) + in_off
                if state == 6 and host_mb > 0 and host_off < self._file_size:
                    self._fh.seek(host_off)
                    chunk = self._fh.read(take)
                    if len(chunk) < take:
                        chunk += b"\x00" * (take - len(chunk))
                    out.extend(chunk)
                else:
                    out.extend(b"\x00" * take)
            else:
                out.extend(b"\x00" * take)
            cur += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 4. VMware VMDK (Monolithic / StreamOptimized Sparse & Descriptor)
# ---------------------------------------------------------------------------
class VmdkSparseDiskStream(_BaseDiskStream):
    format_name = "VMware VMDK Sparse Virtual Disk"
    container_kind = "vmdk"

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self._fh = open(path, "rb")
        self._file_size = os.path.getsize(path)
        hdr = self._fh.read(80)
        if len(hdr) < 77 or hdr[:4] != _VMDK_SPARSE_MAGIC:
            self.close()
            raise ValueError("Invalid VMDK sparse header")
        (
            _magic,
            self._version,
            self._flags,
            capacity_sec,
            grain_sec,
            desc_off,
            desc_sz,
            self._gtes_per_gt,
            _rgd_off,
            gd_off,
            _overhead,
            _unclean,
            _c1,
            _c2,
            _c3,
            _c4,
            self._compress_alg,
        ) = struct.unpack_from("<4sIIQQQQIQQQBBBBB H".replace(" ", ""), hdr, 0)
        if grain_sec == 0 or grain_sec > 65536 or capacity_sec > (1 << 40):
            self.close()
            raise ValueError(f"Invalid VMDK sparse geometry (grain_sec={grain_sec}, capacity_sec={capacity_sec})")
        self._grain_sectors = grain_sec
        self._grain_bytes = self._grain_sectors * 512
        self._gtes_per_gt = max(1, min(self._gtes_per_gt, 65536))
        self.size = capacity_sec * 512

        descriptor_preview = ""
        if desc_off and desc_sz and desc_off * 512 < self._file_size:
            self._fh.seek(desc_off * 512)
            descriptor_preview = self._fh.read(min(desc_sz * 512, 8192)).split(b"\x00", 1)[0].decode("ascii", errors="ignore")

        num_grains = (capacity_sec + self._grain_sectors - 1) // self._grain_sectors
        num_gtes_tables = (num_grains + self._gtes_per_gt - 1) // self._gtes_per_gt
        self._gd: list[int] = []
        if gd_off and gd_off * 512 < self._file_size:
            self._fh.seek(gd_off * 512)
            cnt = min(num_gtes_tables, max(0, (self._file_size - gd_off * 512) // 4), 262144)
            raw_gd = self._fh.read(cnt * 4)
            self._gd = list(struct.unpack(f"<{len(raw_gd) // 4}I", raw_gd))

        self._gt_cache: dict[int, list[int]] = {}
        self.metadata = {
            "container": "vmdk",
            "format": self.format_name,
            "version": self._version,
            "virtual_size": self.size,
            "physical_size": self._file_size,
            "grain_size": self._grain_bytes,
            "compressed": self._compress_alg != 0,
            "gd_entries": len(self._gd),
            "descriptor_preview": descriptor_preview[:600],
        }

    def _get_gt(self, gt_sector: int) -> list[int]:
        tbl = self._gt_cache.get(gt_sector)
        if tbl is not None:
            return tbl
        gt_off = gt_sector * 512
        if gt_off <= 0 or gt_off >= self._file_size:
            return []
        self._fh.seek(gt_off)
        raw = self._fh.read(min(self._gtes_per_gt * 4, self._file_size - gt_off))
        tbl = list(struct.unpack(f"<{len(raw) // 4}I", raw[: (len(raw) // 4) * 4]))
        if len(self._gt_cache) > 32:
            self._gt_cache.pop(next(iter(self._gt_cache)))
        self._gt_cache[gt_sector] = tbl
        return tbl

    def _read_grain(self, grain_idx: int) -> bytes:
        cached = self._cache_get(grain_idx)
        if cached is not None:
            return cached
        gd_idx = grain_idx // self._gtes_per_gt
        gte_idx = grain_idx % self._gtes_per_gt
        if gd_idx >= len(self._gd) or self._gd[gd_idx] == 0:
            return b"\x00" * self._grain_bytes
        gt = self._get_gt(self._gd[gd_idx])
        if gte_idx >= len(gt):
            return b"\x00" * self._grain_bytes
        gsec = gt[gte_idx]
        if gsec <= 1 or gsec * 512 >= self._file_size:
            return b"\x00" * self._grain_bytes
        self._fh.seek(gsec * 512)
        if self._compress_alg == 1:  # streamOptimized zlib grain marker (lba:8 + size:4)
            mh = self._fh.read(12)
            if len(mh) < 12:
                return b"\x00" * self._grain_bytes
            _lba, csize = struct.unpack("<QI", mh)
            comp = self._fh.read(min(csize, self._grain_bytes + 65536))
            try:
                out = safe_zlib_decompress(comp, max_bytes=self._grain_bytes + 4096)
            except Exception:
                out = b"\x00" * self._grain_bytes
        else:
            out = self._fh.read(self._grain_bytes)
        if len(out) < self._grain_bytes:
            out = out + b"\x00" * (self._grain_bytes - len(out))
        self._cache_put(grain_idx, out)
        return out

    def _read_at(self, offset: int, length: int) -> bytes:
        out = bytearray()
        cur = offset
        rem = length
        gsz = self._grain_bytes
        while rem > 0 and cur < self.size:
            gidx = cur // gsz
            in_off = cur % gsz
            grain = self._read_grain(gidx)
            take = min(rem, gsz - in_off, self.size - cur)
            out.extend(grain[in_off : in_off + take])
            cur += take
            rem -= take
        return bytes(out)

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


def _open_vmdk_descriptor(path: str) -> _BaseDiskStream:
    with open(path, "r", encoding="latin-1", errors="ignore") as f:
        txt = f.read(16384)
    base_dir = os.path.dirname(os.path.abspath(path))
    m = re.search(r'^(?:RW|RDONLY)\s+(\d+)\s+(FLAT|SPARSE|VMFS|ZERO)\s+"([^"]+)"', txt, re.MULTILINE)
    if m:
        ext_kind = m.group(2).upper()
        rel_name = os.path.basename(m.group(3))
        cand = os.path.join(base_dir, rel_name)
        if os.path.isfile(cand):
            if ext_kind == "SPARSE":
                st = VmdkSparseDiskStream(cand)
            else:
                st = RawDiskStream(cand)
            st.metadata["descriptor_file"] = os.path.basename(path)
            return st
    return RawDiskStream(path)


def open_disk_image(path: str) -> _BaseDiskStream:
    """Open any raw or virtual/forensic disk image (E01, QCOW2, VHDX, VMDK, raw) as a seekable stream."""
    det = detect_disk_container(path)
    kind = det["kind"]
    if kind == "e01":
        return E01DiskStream(path)
    if kind == "qcow2":
        return Qcow2DiskStream(path)
    if kind == "vhdx":
        return VhdxDiskStream(path)
    if kind == "vmdk_sparse":
        return VmdkSparseDiskStream(path)
    if kind == "vmdk_desc":
        return _open_vmdk_descriptor(path)
    return RawDiskStream(path)
