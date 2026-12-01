"""Pure-Python PE Rich Header (`DanS`), ASN.1 DER Authenticode / X.509 & CTPH Fuzzy Hashing.

Zero external tools (no OpenSSL CLI, no ssdeep C extension), zero keyword heuristics:
1. PE Rich Header: XOR key recovery, `DanS` decryption, compiler/linker product table,
   exact ROL32 checksum validation (tampering detection), and MD5/SHA-256 Rich Hash.
2. ASN.1 DER / PKCS#7 Authenticode: Recursive DER parser extracting X.509 Subject/Issuer
   (CN/O/C), serial, validity dates, self-signed & expired flags, and cert SHA-256 thumbprint.
3. CTPH Fuzzy Hash: Context-Triggered Piecewise Hashing (rolling 7-byte window + FNV-1a
   Base64 pieces) + Levenshtein similarity scoring (0-100%) across workspace samples.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import struct
from typing import Any


# Official Microsoft Rich Header Product IDs (from PE toolchain metadata)
_RICH_PROD_NAMES = {
    0x0000: "Unknown / Export",
    0x0001: "Import0",
    0x0004: "Linker (VS6)",
    0x000A: "C Compiler (VS6)",
    0x000B: "C++ Compiler (VS6)",
    0x0013: "MASM (VS6)",
    0x005D: "Import (VS2003)",
    0x005E: "Linker (VS2003)",
    0x005F: "CVTRES (VS2003)",
    0x0060: "C Compiler (VS2003)",
    0x0061: "C++ Compiler (VS2003)",
    0x006D: "C Compiler (VS2005)",
    0x006E: "C++ Compiler (VS2005)",
    0x0078: "Linker (VS2005)",
    0x0083: "C Compiler (VS2008)",
    0x0084: "C++ Compiler (VS2008)",
    0x0091: "Linker (VS2008)",
    0x0093: "Import (VS2008)",
    0x00AA: "C Compiler (VS2010)",
    0x00AB: "C++ Compiler (VS2010)",
    0x00C9: "MASM (VS2012)",
    0x00D9: "C Compiler (VS2012)",
    0x00DA: "C++ Compiler (VS2012)",
    0x00E0: "Linker (VS2013)",
    0x00EC: "C Compiler (VS2013)",
    0x00ED: "C++ Compiler (VS2013)",
    0x00FF: "CVTRES (VS2015+)",
    0x0101: "Import (VS2015+)",
    0x0102: "Linker (VS2015+)",
    0x0103: "MASM (VS2015+)",
    0x0104: "C Compiler (VS2015+)",
    0x0105: "C++ Compiler (VS2015+)",
}


def _rol32(val: int, shift: int) -> int:
    s = shift & 31
    return ((val << s) | (val >> (32 - s))) & 0xFFFFFFFF


def parse_pe_rich_header(data: bytes) -> dict[str, Any] | None:
    """Parse and mathematically validate a PE Rich Header (`DanS` .. `Rich`)."""
    if len(data) < 0x100 or data[:2] != b"MZ":
        return None
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew < 0x80 or lfanew > min(len(data), 0x4000):
        return None

    stub = data[:lfanew]
    rich_off = stub.find(b"Rich", 0x40)
    if rich_off < 0 or rich_off + 8 > len(stub):
        return None

    xor_key = struct.unpack_from("<I", stub, rich_off + 4)[0]
    dans_enc = struct.pack("<I", 0x536E6144 ^ xor_key)
    dans_off = stub.find(dans_enc, 0x40, rich_off)
    if dans_off < 0 or (rich_off - dans_off) < 16 or (rich_off - dans_off) % 8 != 0:
        return None

    # Decrypt DanS..Rich block
    clear = bytearray()
    for off in range(dans_off, rich_off, 4):
        dw = struct.unpack_from("<I", stub, off)[0] ^ xor_key
        clear.extend(struct.pack("<I", dw))
    clear_bytes = bytes(clear)
    if clear_bytes[:4] != b"DanS":
        return None

    entries: list[dict[str, Any]] = []
    for off in range(16, len(clear_bytes), 8):
        comp_id, count = struct.unpack_from("<II", clear_bytes, off)
        build_id = comp_id & 0xFFFF
        prod_id = (comp_id >> 16) & 0xFFFF
        if comp_id == 0 and count == 0:
            continue
        entries.append({
            "prod_id": f"0x{prod_id:04x}",
            "build_id": build_id,
            "count": count,
            "comp_id": f"0x{comp_id:08x}",
            "tool": _RICH_PROD_NAMES.get(prod_id, f"Toolchain 0x{prod_id:04x}"),
        })

    # Exact Microsoft Rich Header ROL32 checksum validation
    csum = dans_off
    for i in range(dans_off):
        if 0x3C <= i < 0x40:
            continue
        csum = (csum + _rol32(data[i], i)) & 0xFFFFFFFF
    for off in range(16, len(clear_bytes), 8):
        comp_id, count = struct.unpack_from("<II", clear_bytes, off)
        csum = (csum + _rol32(comp_id, count)) & 0xFFFFFFFF

    checksum_valid = csum == xor_key
    anomalies: list[dict[str, str]] = []
    if not checksum_valid:
        anomalies.append({
            "severity": "high",
            "title": "Rich Header Checksum Mismatch (Tampered / Spoofed)",
            "detail": f"Stored XOR key 0x{xor_key:08x} != computed ROL32 checksum 0x{csum:08x} (DOS stub or Rich entries modified post-link).",
        })

    return {
        "present": True,
        "offset": f"0x{dans_off:x}",
        "xor_key": f"0x{xor_key:08x}",
        "computed_checksum": f"0x{csum:08x}",
        "checksum_valid": checksum_valid,
        "rich_md5": hashlib.md5(clear_bytes).hexdigest(),
        "rich_sha256": hashlib.sha256(clear_bytes).hexdigest(),
        "entry_count": len(entries),
        "entries": entries[:40],
        "anomalies": anomalies,
    }


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER / PKCS#7 Authenticode X.509 Certificate Parser
# ---------------------------------------------------------------------------
_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _der_read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int, int] | None:
    """Return (tag, value_bytes, next_pos, total_start) or None."""
    if pos + 2 > len(buf):
        return None
    start = pos
    tag = buf[pos]
    pos += 1
    lb = buf[pos]
    pos += 1
    if lb < 0x80:
        length = lb
    elif lb == 0x80:
        return None  # Indefinite length not supported in strict DER
    else:
        nbytes = lb & 0x7F
        if nbytes > 4 or pos + nbytes > len(buf):
            return None
        length = int.from_bytes(buf[pos:pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(buf):
        return None
    return tag, buf[pos:pos + length], pos + length, start


def _der_children(val: bytes) -> list[tuple[int, bytes, int]]:
    out: list[tuple[int, bytes, int]] = []
    pos = 0
    while pos < len(val):
        item = _der_read_tlv(val, pos)
        if not item:
            break
        tag, v, nxt, st = item
        out.append((tag, v, st))
        pos = nxt
    return out


def _parse_x509_name(seq_val: bytes) -> dict[str, str]:
    dn: dict[str, str] = {}
    for tag, rdn_val, _ in _der_children(seq_val):
        if tag != 0x31:  # SET
            continue
        for atag, atv, _ in _der_children(rdn_val):
            if atag != 0x30:
                continue
            ch = _der_children(atv)
            if len(ch) >= 2 and ch[0][0] == 0x06:
                oid = _decode_oid(ch[0][1])
                key = _OID_NAMES.get(oid)
                if key:
                    dn[key] = ch[1][1].decode("utf-8", errors="replace")
    return dn


def _parse_asn1_time(tag: int, raw: bytes) -> str:
    s = raw.decode("ascii", errors="ignore").rstrip("Z")
    try:
        if tag == 0x17 and len(s) >= 12:  # UTCTime YYMMDDHHMMSS
            yy = int(s[:2])
            yr = 2000 + yy if yy < 50 else 1900 + yy
            return f"{yr:04d}-{s[2:4]}-{s[4:6]} {s[6:8]}:{s[8:10]}:{s[10:12]} UTC"
        if tag == 0x18 and len(s) >= 14:  # GeneralizedTime YYYYMMDDHHMMSS
            return f"{s[:4]}-{s[4:6]}-{s[6:8]} {s[8:10]}:{s[10:12]}:{s[12:14]} UTC"
    except Exception:
        pass
    return s


def _parse_x509_cert(cert_der: bytes) -> dict[str, Any] | None:
    top = _der_read_tlv(cert_der, 0)
    if not top or top[0] != 0x30:
        return None
    kids = _der_children(top[1])
    if len(kids) < 3 or kids[0][0] != 0x30:
        return None
    tbs = _der_children(kids[0][1])
    idx = 0
    if tbs and tbs[0][0] == 0xA0:  # explicit [0] version
        idx = 1
    if len(tbs) < idx + 6:
        return None
    serial = tbs[idx][1].hex()
    issuer_dn = _parse_x509_name(tbs[idx + 2][1])
    validity = _der_children(tbs[idx + 3][1])
    not_before = _parse_asn1_time(validity[0][0], validity[0][1]) if len(validity) >= 1 else ""
    not_after = _parse_asn1_time(validity[1][0], validity[1][1]) if len(validity) >= 2 else ""
    subject_dn = _parse_x509_name(tbs[idx + 4][1])

    def _fmt_dn(d: dict[str, str]) -> str:
        return ", ".join(f"{k}={v}" for k, v in d.items()) if d else "Unknown"

    self_signed = bool(issuer_dn and issuer_dn == subject_dn)
    expired = False
    if not_after:
        try:
            dt = datetime.datetime.strptime(not_after.replace(" UTC", ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
            expired = dt < datetime.datetime.now(tz=datetime.timezone.utc)
        except Exception:
            pass

    return {
        "subject": _fmt_dn(subject_dn),
        "issuer": _fmt_dn(issuer_dn),
        "cn": subject_dn.get("CN", ""),
        "org": subject_dn.get("O", ""),
        "serial": serial[:40],
        "not_before": not_before,
        "not_after": not_after,
        "self_signed": self_signed,
        "expired": expired,
        "sha256": hashlib.sha256(cert_der).hexdigest(),
    }


def parse_pe_authenticode(data: bytes) -> dict[str, Any] | None:
    """Parse PE Authenticode PKCS#7 SignedData certificate chain via pure-Python ASN.1 DER."""
    if len(data) < 0x100 or data[:2] != b"MZ":
        return None
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew + 24 > len(data) or data[lfanew:lfanew + 4] != b"PE\x00\x00":
        return None
    opt_off = lfanew + 24
    if opt_off + 2 > len(data):
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    dd_off = opt_off + (112 if magic == 0x20B else 96)  # DataDirectory[0]
    sec_dd_off = dd_off + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY (index 4)
    if sec_dd_off + 8 > len(data):
        return None
    sec_off, sec_sz = struct.unpack_from("<II", data, sec_dd_off)
    if not sec_off or sec_sz < 16 or sec_off + 8 > len(data):
        return {"signed": False, "certificates": [], "anomalies": []}

    dw_len, w_rev, w_type = struct.unpack_from("<IHH", data, sec_off)
    pkcs7 = data[sec_off + 8:min(len(data), sec_off + dw_len)]

    certs: list[dict[str, Any]] = []
    # Walk PKCS#7 ContentInfo -> [0] SignedData -> [0] certificates
    top = _der_read_tlv(pkcs7, 0)
    if top and top[0] == 0x30:
        for t1, v1, _ in _der_children(top[1]):
            if t1 == 0xA0:  # [0] EXPLICIT SignedData
                sd_top = _der_read_tlv(v1, 0)
                if sd_top and sd_top[0] == 0x30:
                    for t2, v2, _ in _der_children(sd_top[1]):
                        if t2 == 0xA0:  # [0] IMPLICIT certificates
                            pos = 0
                            while pos < len(v2) and len(certs) < 12:
                                c_tlv = _der_read_tlv(v2, pos)
                                if not c_tlv:
                                    break
                                raw_cert = v2[c_tlv[3]:c_tlv[2]]
                                parsed = _parse_x509_cert(raw_cert)
                                if parsed:
                                    certs.append(parsed)
                                pos = c_tlv[2]

    anomalies: list[dict[str, str]] = []
    if sec_off + sec_sz < len(data) - 64:
        anomalies.append({
            "severity": "medium",
            "title": "Trailing Overlay After Authenticode Signature",
            "detail": f"{len(data) - (sec_off + sec_sz)} bytes exist past the end of WIN_CERTIFICATE.",
        })
    if certs and len(certs) == 1 and certs[0]["self_signed"]:
        anomalies.append({
            "severity": "high",
            "title": "Self-Signed Authenticode Certificate",
            "detail": f"Single self-signed certificate: {certs[0]['subject']}",
        })
    elif certs and all(c["expired"] for c in certs):
        anomalies.append({
            "severity": "medium",
            "title": "Expired Authenticode Certificate Chain",
            "detail": f"Signer '{certs[0]['cn'] or certs[0]['subject']}' expired on {certs[0]['not_after']}.",
        })

    return {
        "signed": True,
        "offset": f"0x{sec_off:x}",
        "size": sec_sz,
        "cert_type": w_type,
        "revision": f"0x{w_rev:04x}",
        "certificate_count": len(certs),
        "certificates": certs,
        "anomalies": anomalies,
    }


# ---------------------------------------------------------------------------
# Mathematical Context-Triggered Piecewise Hashing (CTPH / SSDEEP-style)
# ---------------------------------------------------------------------------
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def compute_fuzzy_hash(data: bytes) -> str:
    """Pure-Python Context-Triggered Piecewise Hash (CTPH) -> `blocksize:chunk1:chunk2`."""
    n = len(data)
    if n == 0:
        return "3::"
    # Choose power-of-2 * 3 block size targeting ~32-64 pieces
    bsize = 3
    while bsize * 64 < n and bsize < (1 << 22):
        bsize *= 2

    def _hash_pass(bs: int) -> str:
        # 7-byte rolling window (Adler-like) + FNV-1a piece digest
        win = [0] * 7
        wpos = 0
        x = y = z = 0
        fnv = 0x811C9DC5
        out: list[str] = []
        limit = min(n, 8 * 1024 * 1024)
        for i in range(limit):
            b = data[i]
            y = (y - x + 7 * b) & 0xFFFFFFFF
            x = (x + b - win[wpos]) & 0xFFFFFFFF
            z = ((z << 5) ^ b) & 0xFFFFFFFF
            win[wpos] = b
            wpos = (wpos + 1) % 7
            fnv = ((fnv ^ b) * 0x01000193) & 0xFFFFFFFF
            if ((x + y + z) % bs) == (bs - 1):
                out.append(_B64[fnv & 63])
                fnv = 0x811C9DC5
                if len(out) >= 63:
                    break
        out.append(_B64[fnv & 63])
        return "".join(out)

    h1 = _hash_pass(bsize)
    h2 = _hash_pass(bsize * 2)
    return f"{bsize}:{h1}:{h2}"


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = cur
    return prev[-1]


def compare_fuzzy_hashes(h1: str, h2: str) -> int:
    """Return similarity score 0..100 between two CTPH fuzzy hashes."""
    try:
        bs1_s, p1a, p1b = h1.split(":", 2)
        bs2_s, p2a, p2b = h2.split(":", 2)
        bs1, bs2 = int(bs1_s), int(bs2_s)
    except Exception:
        return 0

    pairs: list[tuple[str, str]] = []
    if bs1 == bs2:
        pairs.append((p1a, p2a))
        pairs.append((p1b, p2b))
    elif bs1 * 2 == bs2:
        pairs.append((p1b, p2a))
    elif bs2 * 2 == bs1:
        pairs.append((p1a, p2b))
    else:
        return 0

    best = 0
    for sa, sb in pairs:
        if not sa or not sb:
            continue
        dist = _levenshtein(sa, sb)
        mx = max(len(sa), len(sb))
        score = max(0, int(round((1.0 - dist / mx) * 100)))
        if score > best:
            best = score
    return best


def analyze_pe_fingerprint(path: str, data: bytes | None = None, sample_dirs: list[str] | None = None) -> dict[str, Any]:
    """Compute Rich Header, ASN.1 Authenticode, CTPH Fuzzy Hash, and workspace similarity matches."""
    if data is None:
        with open(path, "rb") as f:
            data = f.read(16 * 1024 * 1024)

    fuzzy = compute_fuzzy_hash(data)
    rich = parse_pe_rich_header(data) if data[:2] == b"MZ" else None
    auth = parse_pe_authenticode(data) if data[:2] == b"MZ" else None

    similar: list[dict[str, Any]] = []
    abs_self = os.path.abspath(path)
    if sample_dirs:
        seen_paths: set[str] = {abs_self}
        for sdir in sample_dirs:
            if not sdir or not os.path.isdir(sdir):
                continue
            for root, _dirs, files in os.walk(sdir):
                for fn in files:
                    p = os.path.abspath(os.path.join(root, fn))
                    if p in seen_paths or len(seen_paths) > 80:
                        continue
                    seen_paths.add(p)
                    try:
                        sz = os.path.getsize(p)
                        if sz == 0 or sz > 16 * 1024 * 1024:
                            continue
                        with open(p, "rb") as f:
                            other = f.read()
                        o_fuzzy = compute_fuzzy_hash(other)
                        sim = compare_fuzzy_hashes(fuzzy, o_fuzzy)
                        o_rich = parse_pe_rich_header(other) if (rich and other[:2] == b"MZ") else None
                        rich_match = bool(rich and o_rich and rich["rich_md5"] == o_rich["rich_md5"])
                        if sim >= 25 or rich_match:
                            similar.append({
                                "filename": os.path.relpath(p, sdir),
                                "similarity": sim,
                                "rich_match": rich_match,
                                "fuzzy_hash": o_fuzzy,
                                "size": sz,
                            })
                    except OSError:
                        continue
        similar.sort(key=lambda x: (x["rich_match"], x["similarity"]), reverse=True)

    return {
        "fuzzy_hash": fuzzy,
        "rich_header": rich,
        "authenticode": auth,
        "similar_samples": similar[:15],
    }
