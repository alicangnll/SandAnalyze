"""Parser Security Hardening — Zip-Bomb & Decompression-Bomb Protection."""

from __future__ import annotations

import gzip
import io
import zipfile
import zlib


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
