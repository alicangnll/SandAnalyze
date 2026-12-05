"""Pure-Python Structural Raw File Carver (PhotoRec-style) for Disk & RAM Images.

Zero external tools, zero keyword heuristics — carves embedded/deleted files from
unallocated disk sectors, raw RAM dumps, or firmware blobs via binary header +
structural length/footer validation:
- PE Executables (`MZ` + valid `PE\\0\\0` + section extent)
- ELF Binaries (`\\x7fELF` + section/program header extent)
- PDF Documents (`%PDF-` .. `%%EOF`)
- ZIP / OOXML / APK (`PK\\x03\\x04` .. `PK\\x05\\x06` EOCD)
- SQLite 3 Databases (`SQLite format 3\\0` + header `page_size * page_count`)
- Windows Registry Hives (`regf` + `hbin` @ +4096 + `bins_size`)
- Windows Event Logs (`ElfFile\\0` + chunk count * 64 KB)
- PNG Images (`\\x89PNG` chunk walk to `IEND` + CRC)
- JPEG Images (`\\xff\\xd8\\xff` .. `\\xff\\xd9` EOI)
"""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Any


_MAX_CARVE_BYTES = 16 * 1024 * 1024  # 16 MB cap per carved file


def _validate_pe(f, off: int, file_size: int) -> tuple[int, str] | None:
    if off + 0x100 > file_size:
        return None
    f.seek(off)
    hdr = f.read(0x1000)
    if len(hdr) < 0x80 or hdr[:2] != b"MZ":
        return None
    lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    if lfanew < 0x40 or lfanew > 0x400 or lfanew + 24 > len(hdr):
        return None
    if hdr[lfanew:lfanew + 4] != b"PE\x00\x00":
        return None
    mach = struct.unpack_from("<H", hdr, lfanew + 4)[0]
    if mach not in (0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64):
        return None
    nsec = struct.unpack_from("<H", hdr, lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", hdr, lfanew + 20)[0]
    if nsec == 0 or nsec > 64 or opt_sz < 96:
        return None
    sec_off = lfanew + 24 + opt_sz
    end_off = sec_off + nsec * 40
    for i in range(nsec):
        so = sec_off + i * 40
        if so + 40 > len(hdr):
            break
        rsize, roff = struct.unpack_from("<II", hdr, so + 16)
        if roff and rsize and roff + rsize <= _MAX_CARVE_BYTES:
            end_off = max(end_off, roff + rsize)
    size = min(max(end_off, 0x400), file_size - off, _MAX_CARVE_BYTES)
    arch = "x64" if mach == 0x8664 else ("ARM64" if mach == 0xAA64 else "x86")
    return size, f"PE ({arch}, {nsec} sections)"


def _validate_elf(f, off: int, file_size: int) -> tuple[int, str] | None:
    if off + 64 > file_size:
        return None
    f.seek(off)
    hdr = f.read(64)
    if hdr[:4] != b"\x7fELF" or hdr[4] not in (1, 2) or hdr[5] not in (1, 2):
        return None
    is64 = hdr[4] == 2
    end = "<" if hdr[5] == 1 else ">"
    if is64:
        e_shoff = struct.unpack_from(f"{end}Q", hdr, 40)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{end}HH", hdr, 58)
        e_phoff = struct.unpack_from(f"{end}Q", hdr, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{end}HH", hdr, 54)
    else:
        e_shoff = struct.unpack_from(f"{end}I", hdr, 32)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{end}HH", hdr, 46)
        e_phoff = struct.unpack_from(f"{end}I", hdr, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{end}HH", hdr, 42)
    est = 64
    if 0 < e_shoff < _MAX_CARVE_BYTES and e_shnum <= 256:
        est = max(est, e_shoff + e_shentsize * e_shnum)
    if 0 < e_phoff < _MAX_CARVE_BYTES and e_phnum <= 64:
        est = max(est, e_phoff + e_phentsize * e_phnum)
    if est <= 64:
        return None
    size = min(est, file_size - off, _MAX_CARVE_BYTES)
    return size, f"ELF {'64-bit' if is64 else '32-bit'} ({'LE' if end == '<' else 'BE'})"


def _validate_pdf(f, off: int, file_size: int) -> tuple[int, str] | None:
    f.seek(off)
    win = f.read(min(4 * 1024 * 1024, file_size - off))
    if not (win.startswith(b"%PDF-1.") or win.startswith(b"%PDF-2.")):
        return None
    eof_idx = win.find(b"%%EOF")
    if eof_idx < 16:
        return None
    size = min(eof_idx + 7, len(win))
    ver = win[5:8].decode("ascii", errors="replace")
    return size, f"PDF v{ver}"


def _validate_zip(f, off: int, file_size: int) -> tuple[int, str] | None:
    f.seek(off)
    win = f.read(min(4 * 1024 * 1024, file_size - off))
    if len(win) < 30 or win[:4] != b"PK\x03\x04":
        return None
    fname_len = struct.unpack_from("<H", win, 26)[0]
    if fname_len == 0 or fname_len > 260 or 30 + fname_len > len(win):
        return None
    eocd = win.find(b"PK\x05\x06", 30)
    if eocd < 0 or eocd + 22 > len(win):
        return None
    cmt_len = struct.unpack_from("<H", win, eocd + 20)[0]
    size = min(eocd + 22 + cmt_len, len(win))
    first_entry = win[30:30 + min(fname_len, 40)].decode("utf-8", errors="replace")
    return size, f"ZIP Archive (first='{first_entry}')"


def _validate_sqlite(f, off: int, file_size: int) -> tuple[int, str] | None:
    if off + 100 > file_size:
        return None
    f.seek(off)
    hdr = f.read(100)
    if hdr[:16] != b"SQLite format 3\x00":
        return None
    ps = struct.unpack_from(">H", hdr, 16)[0]
    if ps == 1:
        ps = 65536
    if ps < 512 or (ps & (ps - 1)) != 0:
        return None
    pages = struct.unpack_from(">I", hdr, 28)[0]
    if pages == 0 or pages > 65536:
        pages = 4
    size = min(ps * pages, file_size - off, _MAX_CARVE_BYTES)
    return size, f"SQLite 3 DB ({pages} pages × {ps}B)"


def _validate_regf(f, off: int, file_size: int) -> tuple[int, str] | None:
    if off + 4100 > file_size:
        return None
    f.seek(off)
    hdr = f.read(4100)
    if hdr[:4] != b"regf" or hdr[4096:4100] != b"hbin":
        return None
    bins_sz = struct.unpack_from("<I", hdr, 40)[0]
    if bins_sz < 4096 or bins_sz > _MAX_CARVE_BYTES:
        bins_sz = 4096
    size = min(4096 + bins_sz, file_size - off, _MAX_CARVE_BYTES)
    return size, f"Windows Registry Hive (bins={bins_sz}B)"


def _validate_evtx(f, off: int, file_size: int) -> tuple[int, str] | None:
    if off + 4096 > file_size:
        return None
    f.seek(off)
    hdr = f.read(128)
    if hdr[:8] != b"ElfFile\x00":
        return None
    chunks = struct.unpack_from("<H", hdr, 42)[0]
    if chunks == 0 or chunks > 256:
        chunks = 1
    size = min(4096 + chunks * 65536, file_size - off, _MAX_CARVE_BYTES)
    return size, f"Windows Event Log ({chunks} chunk(s))"


def _validate_png(f, off: int, file_size: int) -> tuple[int, str] | None:
    f.seek(off)
    win = f.read(min(2 * 1024 * 1024, file_size - off))
    if len(win) < 33 or win[:8] != b"\x89PNG\r\n\x1a\n" or win[12:16] != b"IHDR":
        return None
    w, h = struct.unpack_from(">II", win, 16)
    if w == 0 or h == 0 or w > 20000 or h > 20000:
        return None
    pos = 8
    while pos + 12 <= len(win):
        clen = struct.unpack_from(">I", win, pos)[0]
        ctype = win[pos + 4:pos + 8]
        nxt = pos + 12 + clen
        if nxt > len(win):
            return None
        if ctype == b"IEND":
            return nxt, f"PNG Image ({w}×{h})"
        pos = nxt
    return None


def _validate_jpeg(f, off: int, file_size: int) -> tuple[int, str] | None:
    f.seek(off)
    win = f.read(min(2 * 1024 * 1024, file_size - off))
    if len(win) < 16 or win[:3] != b"\xff\xd8\xff" or win[3] not in (0xE0, 0xE1, 0xE2, 0xDB, 0xFE):
        return None
    eoi = win.find(b"\xff\xd9", 16)
    if eoi < 0:
        return None
    return eoi + 2, "JPEG Image"


# Cheap in-memory rejection: when the whole span that a validator would inspect lies inside the
# current chunk and the structure's footer is absent, the validator (which re-reads megabytes from
# disk) is skipped. This keeps files full of false magic bytes linear instead of quadratic.
_PRECHECK = {
    b"%PDF-": (b"%%EOF", 4 * 1024 * 1024),
    b"PK\x03\x04": (b"PK\x05\x06", 4 * 1024 * 1024),
    b"\xff\xd8\xff": (b"\xff\xd9", 2 * 1024 * 1024),
    b"\x89PNG\r\n\x1a\n": (b"IEND\xaeB`\x82", 8 * 1024 * 1024),
    b"MZ": (b"PE\x00\x00", 0x400),
}
_MAX_CANDIDATES_PER_CHUNK = 2000

_CARVE_SIGNATURES = [
    (b"MZ", "PE Executable", "exe", _validate_pe),
    (b"\x7fELF", "ELF Binary", "elf", _validate_elf),
    (b"%PDF-", "PDF Document", "pdf", _validate_pdf),
    (b"PK\x03\x04", "ZIP / OOXML", "zip", _validate_zip),
    (b"SQLite format 3\x00", "SQLite Database", "sqlite", _validate_sqlite),
    (b"regf", "Windows Registry Hive", "hive", _validate_regf),
    (b"ElfFile\x00", "Windows Event Log", "evtx", _validate_evtx),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", "png", _validate_png),
    (b"\xff\xd8\xff", "JPEG Image", "jpg", _validate_jpeg),
]


def carve_raw_files(path: str, max_scan_mb: int = 128, max_hits: int = 120) -> dict[str, Any]:
    """Scan a raw/container disk image (E01/QCOW2/VHDX/VMDK), RAM dump, or binary blob for embedded files."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    from sandanalyze.disk_image import open_disk_image

    chunk_size = 8 * 1024 * 1024
    hits: list[dict[str, Any]] = []
    seen_offsets: set[int] = set()
    by_kind: dict[str, int] = {}

    with open_disk_image(path) as f:
        file_size = f.size
        scan_limit = min(file_size, max_scan_mb * 1024 * 1024)
        base_off = 0
        while base_off < scan_limit and len(hits) < max_hits:
            f.seek(base_off)
            chunk = f.read(min(chunk_size, scan_limit - base_off))
            if not chunk:
                break
            for magic, kind, ext, validator in _CARVE_SIGNATURES:
                if len(hits) >= max_hits:
                    break
                pos = 0
                per_chunk_kind = 0
                attempts = 0
                precheck = _PRECHECK.get(magic)
                while len(hits) < max_hits and per_chunk_kind < 25 and attempts < _MAX_CANDIDATES_PER_CHUNK:
                    idx = chunk.find(magic, pos)
                    if idx < 0:
                        break
                    pos = idx + len(magic)
                    attempts += 1
                    abs_off = base_off + idx
                    if precheck and idx + precheck[1] <= len(chunk) and chunk.find(precheck[0], idx, idx + precheck[1]) < 0:
                        continue  # no footer anywhere in the span: cannot be a complete object
                    # Skip offset 0 if it's just the outer file itself
                    if abs_off == 0 and file_size <= _MAX_CARVE_BYTES:
                        continue
                    if abs_off in seen_offsets:
                        continue
                    res = validator(f, abs_off, file_size)
                    if not res:
                        continue
                    sz, detail = res
                    seen_offsets.add(abs_off)
                    per_chunk_kind += 1
                    f.seek(abs_off)
                    sample_hash = hashlib.sha256(f.read(min(sz, 1024 * 1024))).hexdigest()
                    by_kind[kind] = by_kind.get(kind, 0) + 1
                    hits.append({
                        "index": len(hits),
                        "kind": kind,
                        "ext": ext,
                        "offset": f"0x{abs_off:x}",
                        "offset_int": abs_off,
                        "size": sz,
                        "detail": detail,
                        "sha256": sample_hash,
                        "suggested_name": f"carved_{abs_off:x}.{ext}",
                    })
                    # Advance past this carved object for the same magic
                    pos = max(pos, idx + min(sz, len(chunk) - idx))
            base_off += chunk_size

    hits.sort(key=lambda h: h["offset_int"])
    for idx, h in enumerate(hits):
        h["index"] = idx

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "scanned_bytes": scan_limit,
        "hits": hits,
        "by_kind": by_kind,
        "summary": {
            "total_carved": len(hits),
            "distinct_types": len(by_kind),
            "scanned_mb": round(scan_limit / (1024 * 1024), 2),
        },
    }


def extract_carved_file(path: str, offset: int, size: int, suggested_name: str = "") -> tuple[str, bytes]:
    """Slice exact carved file bytes from `path` (raw or virtual disk container) at `(offset, size)`."""
    from sandanalyze.disk_image import open_disk_image

    with open_disk_image(path) as f:
        file_size = f.size
        if offset < 0 or offset >= file_size:
            raise ValueError(f"Offset out of range: {hex(offset)}")
        take = max(1, min(size, file_size - offset, _MAX_CARVE_BYTES))
        f.seek(offset)
        raw = f.read(take)
    name = os.path.basename(suggested_name) if suggested_name else f"carved_{offset:x}.bin"
    return name, raw
