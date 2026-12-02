"""Pure-Python CyberChef-Style Chained Data Decoder & Crypto Transformation Pipeline.

Zero external dependencies. Executes multi-step decoding recipes on raw/hex/text bytes:
- Encodings: from_hex, to_hex, from_base64, to_base64, from_base32, url_decode, rot13
- Crypto/Obfuscation: xor (single/rolling key), rc4, reverse_bytes, swap_endian16, swap_endian32
- Compression: zlib_decompress, gzip_decompress
- Analysis at every step: output size, Shannon entropy, magic-byte file-type detection
"""

from __future__ import annotations

import base64
import codecs
import gzip
import hashlib
import math
import re
import urllib.parse
import zlib
from typing import Any


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


def _detect_magic_label(data: bytes) -> str:
    if not data:
        return "Empty"
    if data[:2] == b"MZ" and len(data) >= 64:
        return "PE/MZ Executable"
    if data[:4] == b"\x7fELF":
        return "ELF Binary"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O Binary"
    if data[:5] == b"%PDF-":
        return "PDF Document"
    if data[:4] == b"PK\x03\x04":
        return "ZIP / OOXML / APK"
    if data[:16] == b"SQLite format 3\x00":
        return "SQLite 3 Database"
    if data[:4] == b"regf":
        return "Windows Registry Hive (regf)"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG Image"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG Image"
    if data[:2] == b"\x1f\x8b":
        return "Gzip Stream"
    if data[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
        return "Zlib Stream"
    printable = sum(1 for b in data[:256] if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable / max(1, min(len(data), 256)) >= 0.85:
        return "Printable ASCII / Text"
    return "Binary Data"


def _parse_key_bytes(key_str: str, key_mode: str = "auto") -> bytes:
    k = (key_str or "").strip()
    if not k:
        return b"\x00"
    if key_mode == "hex" or (key_mode == "auto" and re.fullmatch(r"(?:0x)?[0-9a-fA-F]{2}(?:[\s,:]*[0-9a-fA-F]{2})*", k)):
        clean = re.sub(r"0x|[\s,:]", "", k)
        if len(clean) % 2 == 0 and clean:
            return bytes.fromhex(clean)
    return k.encode("utf-8", errors="ignore") or b"\x00"


def _rc4_crypt(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _apply_step(data: bytes, op: str, arg: str = "", mode: str = "auto") -> bytes:
    op = (op or "").strip().lower()
    if op == "from_hex":
        clean = re.sub(r"[^0-9a-fA-F]", "", data.decode("ascii", errors="ignore"))
        if len(clean) % 2:
            clean = clean[:-1]
        return bytes.fromhex(clean)
    if op == "to_hex":
        return data.hex().encode("ascii")
    if op == "from_base64":
        clean = re.sub(rb"\s+", b"", data)
        pad = (-len(clean)) % 4
        return base64.b64decode(clean + b"=" * pad, validate=False)
    if op == "to_base64":
        return base64.b64encode(data)
    if op == "from_base32":
        clean = re.sub(rb"\s+", b"", data).upper()
        pad = (-len(clean)) % 8
        return base64.b32decode(clean + b"=" * pad, casefold=True)
    if op == "url_decode":
        return urllib.parse.unquote_to_bytes(data.decode("utf-8", errors="replace"))
    if op == "rot13":
        return codecs.encode(data.decode("latin1"), "rot_13").encode("latin1")
    if op == "xor":
        key = _parse_key_bytes(arg, mode)
        klen = len(key)
        return bytes(b ^ key[i % klen] for i, b in enumerate(data))
    if op == "rc4":
        key = _parse_key_bytes(arg, mode)
        return _rc4_crypt(data, key)
    if op == "zlib_decompress":
        from sandanalyze.safe_io import safe_zlib_decompress
        return safe_zlib_decompress(data, max_bytes=8 * 1024 * 1024)
    if op == "gzip_decompress":
        from sandanalyze.safe_io import safe_gzip_decompress
        return safe_gzip_decompress(data, max_bytes=8 * 1024 * 1024)
    if op == "reverse_bytes":
        return data[::-1]
    if op == "swap_endian16":
        out = bytearray(data)
        for i in range(0, len(out) - 1, 2):
            out[i], out[i + 1] = out[i + 1], out[i]
        return bytes(out)
    if op == "swap_endian32":
        out = bytearray(data)
        for i in range(0, len(out) - 3, 4):
            out[i:i + 4] = out[i:i + 4][::-1]
        return bytes(out)
    raise ValueError(f"Unsupported decoder operation: {op}")


def run_decoder_pipeline(raw_input: bytes, steps: list[dict[str, Any]]) -> dict[str, Any]:
    """Execute a chained list of decoding steps and return per-step telemetry + final output."""
    cur = raw_input[:4 * 1024 * 1024]  # 4 MB safety cap
    trace: list[dict[str, Any]] = [
        {
            "step": 0,
            "op": "input",
            "size": len(cur),
            "entropy": _shannon_entropy(cur),
            "magic": _detect_magic_label(cur),
        }
    ]
    for idx, st in enumerate(steps or [], 1):
        op = str(st.get("op") or "").strip()
        if not op:
            continue
        arg = str(st.get("arg") or "")
        mode = str(st.get("mode") or "auto")
        cur = _apply_step(cur, op, arg=arg, mode=mode)
        if len(cur) > 8 * 1024 * 1024:
            cur = cur[:8 * 1024 * 1024]
        trace.append({
            "step": idx,
            "op": op,
            "arg": arg,
            "size": len(cur),
            "entropy": _shannon_entropy(cur),
            "magic": _detect_magic_label(cur),
        })

    preview_ascii = "".join(chr(b) if 0x20 <= b <= 0x7E or b in (9, 10, 13) else "." for b in cur[:4096])
    return {
        "output_bytes": cur,
        "size": len(cur),
        "entropy": _shannon_entropy(cur),
        "magic": _detect_magic_label(cur),
        "sha256": hashlib.sha256(cur).hexdigest(),
        "hex_preview": cur[:1024].hex(),
        "ascii_preview": preview_ascii,
        "output_b64": base64.b64encode(cur[:2 * 1024 * 1024]).decode("ascii"),
        "trace": trace,
    }
