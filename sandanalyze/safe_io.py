"""Parser Security Hardening — Zip-Bomb & Decompression-Bomb Protection."""

from __future__ import annotations

import gzip
import io
import os
import sqlite3
import struct
import time
import urllib.parse
import zipfile
import zlib

MAX_ZIP_MEMBERS = 50000


def safe_zlib_decompress(data: bytes, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    """Decompress zlib/raw-deflate stream with strict output size cap (prevents zip-bomb OOM)."""
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, max_bytes + 1)
            if len(out) > max_bytes or d.unconsumed_tail:
                raise ValueError(f"Decompression aborted: output exceeds safety cap ({max_bytes} bytes — possible decompression bomb).")
            return out
        except zlib.error:
            continue
    raise ValueError("Invalid zlib/deflate stream.")


def safe_gzip_decompress(data: bytes, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    """Decompress gzip stream with strict output size cap."""
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
        out = gz.read(max_bytes + 1)
    if len(out) > max_bytes:
        raise ValueError(f"Gzip decompression aborted: output exceeds safety cap ({max_bytes} bytes).")
    return out


def safe_zip_read(zf: zipfile.ZipFile, member: str, max_bytes: int = 32 * 1024 * 1024, max_ratio: float = 100.0) -> bytes:
    """Safely read a ZIP member while checking uncompressed size and compression ratio."""
    info = zf.getinfo(member)
    if info.file_size > max_bytes:
        raise ValueError(f"ZIP member '{member}' exceeds size limit ({info.file_size} > {max_bytes}).")
    if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio and info.file_size > 1024 * 1024:
        raise ValueError(f"ZIP member '{member}' rejected: suspicious compression ratio ({info.file_size / info.compress_size:.1f}x).")
    with zf.open(info, "r") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"ZIP member '{member}' exceeded runtime read cap.")
    return data


def zip_member_count(path: str) -> int:
    """Entries declared in a ZIP end-of-central-directory record (-1 when no record is found)."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        start = max(0, size - (65535 + 22 + 56 + 20))
        f.seek(start)
        tail = f.read()
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or pos + 22 > len(tail):
        return -1
    total = struct.unpack_from("<H", tail, pos + 10)[0]
    if total == 0xFFFF:  # ZIP64 keeps the real count in its own record
        z64 = tail.rfind(b"PK\x06\x06")
        if z64 != -1 and z64 + 40 <= len(tail):
            total = struct.unpack_from("<Q", tail, z64 + 32)[0]
    return total


def assert_bounded_zip(path: str, max_members: int = MAX_ZIP_MEMBERS) -> None:
    """Reject archives whose central directory alone would exhaust memory when parsed."""
    count = zip_member_count(path)
    if count > max_members:
        raise ValueError(f"ZIP archive declares {count} members (limit {max_members})")


def open_readonly_sqlite(path: str, deadline_s: float = 15.0, immutable: bool = True) -> sqlite3.Connection:
    """Open an untrusted SQLite database read-only with a wall-clock budget per statement.

    Evidence files are attacker-controlled: without a budget a crafted schema (deep recursive CTE,
    cross joins) can pin a request thread indefinitely.
    """
    uri = "file:" + urllib.parse.quote(os.path.abspath(path)) + "?mode=ro" + ("&immutable=1" if immutable else "")
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    end = time.monotonic() + deadline_s
    conn.set_progress_handler(lambda: 1 if time.monotonic() > end else 0, 10000)
    return conn
