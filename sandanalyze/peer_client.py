"""TLS 1.2/1.3 + AES-256-GCM Peer Client & Registry for SandAnalyze <-> SandAcquire.

Allows SandAnalyze WebUI to securely pair with remote SandAcquire endpoints
(Windows, Android, macOS), browse remote filesystems, triage/inspect remote
files locally on the endpoint, trigger remote disk/memory acquisition, and
stream encrypted images directly into the active SandAnalyze case.

Uses C-accelerated PyCryptodome/cryptography AES-256-GCM when installed, with
a complete pure-Python NIST FIPS-197 + SP 800-38D AES-256-GCM fallback so it
has zero mandatory external dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import struct
import threading
import time
import urllib.parse
from typing import Any

PEER_AAD = b"sandacquire-peer-v1"

# ---------------------------------------------------------------------------
# Pure-Python NIST AES-256-GCM fallback (used only if PyCryptodome/cryptography absent)
# ---------------------------------------------------------------------------
_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 8], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[r * 4:(r + 1) * 4], []) for r in range(15)]


def _aes256_encrypt_block(block: bytes, rks: list[list[int]]) -> bytes:
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 14:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = rks[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h_int: int, aad: bytes, ct: bytes) -> bytes:
    y = 0
    for data in (aad, ct):
        for off in range(0, len(data), 16):
            blk = data[off:off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h_int)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    y = _gf128_mul(y ^ int.from_bytes(lengths, "big"), h_int)
    return y.to_bytes(16, "big")


def _pure_aes256_gcm_crypt(key: bytes, nonce: bytes, data: bytes, aad: bytes, encrypt: bool, tag: bytes = b"") -> tuple[bytes, bytes]:
    rks = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rks), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ctr = 2
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        ks = _aes256_encrypt_block(nonce + struct.pack(">I", ctr), rks)
        ctr = (ctr + 1) & 0xFFFFFFFF
        chunk = data[off:off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
    ct = bytes(out) if encrypt else data
    s_tag = _ghash(h_int, aad, ct)
    e_j0 = _aes256_encrypt_block(j0, rks)
    calc_tag = bytes(a ^ b for a, b in zip(s_tag, e_j0))
    if not encrypt and not hmac.compare_digest(calc_tag, tag):
        raise ValueError("AES-256-GCM authentication tag mismatch")
    return bytes(out), calc_tag


_OSSL_LIB = None
_OSSL_CHECKED = False


def _get_libcrypto():
    """Lazily load system OpenSSL libcrypto via ctypes for C-speed AES-256-GCM with zero pip deps."""
    global _OSSL_LIB, _OSSL_CHECKED
    if _OSSL_CHECKED:
        return _OSSL_LIB
    _OSSL_CHECKED = True
    try:
        import ctypes
        import ctypes.util

        cands: list[str] = []
        found = ctypes.util.find_library("crypto")
        if found:
            cands.append(found)
        cands.extend([
            "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
            "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
            "libcrypto.so.3",
            "libcrypto.so.1.1",
            "libcrypto.dylib",
        ])
        for cand in cands:
            try:
                lib = ctypes.CDLL(cand)
                lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
                lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
                lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
                lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
                lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
                lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
                lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
                lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
                lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
                lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
                _OSSL_LIB = lib
                return lib
            except Exception:
                continue
    except Exception:
        pass
    return None


def _ossl_aes256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes | None:
    lib = _get_libcrypto()
    if lib is None:
        return None
    import ctypes

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        return None
    try:
        if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            return None
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(nonce), None) != 1:  # EVP_CTRL_GCM_SET_IVLEN
            return None
        if lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) != 1:
            return None
        outlen = ctypes.c_int(0)
        if aad and lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            return None
        out = ctypes.create_string_buffer(len(plaintext) + 16)
        total = 0
        if plaintext:
            if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outlen), plaintext, len(plaintext)) != 1:
                return None
            total = outlen.value
        finlen = ctypes.c_int(0)
        if lib.EVP_EncryptFinal_ex(ctx, None, ctypes.byref(finlen)) != 1:
            return None
        tag_buf = ctypes.create_string_buffer(16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag_buf) != 1:  # EVP_CTRL_GCM_GET_TAG
            return None
        return nonce + out.raw[:total + finlen.value] + tag_buf.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _ossl_aes256_gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes) -> bytes | None:
    lib = _get_libcrypto()
    if lib is None:
        return None
    import ctypes

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        return None
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            return None
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(nonce), None) != 1:  # EVP_CTRL_GCM_SET_IVLEN
            return None
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            return None
        outlen = ctypes.c_int(0)
        if aad and lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            return None
        out = ctypes.create_string_buffer(len(ct) + 16)
        total = 0
        if ct:
            if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outlen), ct, len(ct)) != 1:
                return None
            total = outlen.value
        tag_buf = ctypes.create_string_buffer(tag, 16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag_buf) != 1:  # EVP_CTRL_GCM_SET_TAG
            return None
        finlen = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, None, ctypes.byref(finlen)) != 1:
            raise ValueError("AES-256-GCM authentication tag mismatch")
        return out.raw[:total + finlen.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def aes256_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = PEER_AAD) -> bytes:
    """Encrypt plaintext with AES-256-GCM. Wire format: nonce(12) || ciphertext || tag(16)."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    nonce = os.urandom(12)
    try:
        from Crypto.Cipher import AES  # type: ignore
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return nonce + ct + tag
    except ImportError:
        pass
    try:
        from Cryptodome.Cipher import AES  # type: ignore
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return nonce + ct + tag
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
        return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)
    except ImportError:
        pass
    ossl_res = _ossl_aes256_gcm_encrypt(key, nonce, plaintext, aad)
    if ossl_res is not None:
        return ossl_res
    ct, tag = _pure_aes256_gcm_crypt(key, nonce, plaintext, aad, encrypt=True)
    return nonce + ct + tag


def aes256_gcm_decrypt(key: bytes, blob: bytes, aad: bytes = PEER_AAD) -> bytes:
    """Decrypt AES-256-GCM wire format: nonce(12) || ciphertext || tag(16)."""
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    if len(blob) < 28:
        raise ValueError("Encrypted blob too short")
    nonce, ct, tag = blob[:12], blob[12:-16], blob[-16:]
    try:
        from Crypto.Cipher import AES  # type: ignore
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct, tag)
    except ImportError:
        pass
    try:
        from Cryptodome.Cipher import AES  # type: ignore
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct, tag)
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
        return AESGCM(key).decrypt(nonce, ct + tag, aad)
    except ImportError:
        pass
    ossl_res = _ossl_aes256_gcm_decrypt(key, nonce, ct, tag, aad)
    if ossl_res is not None:
        return ossl_res
    pt, _ = _pure_aes256_gcm_crypt(key, nonce, ct, aad, encrypt=False, tag=tag)
    return pt


# ---------------------------------------------------------------------------
# TLS + Certificate Fingerprint Pinned HTTPS Client & Peer Registry
# ---------------------------------------------------------------------------
def _open_pinned_https(url: str, expected_fp: str = "", timeout: int = 15) -> tuple[http.client.HTTPSConnection, str, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Peer URL must use https://")
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout, context=ctx)
    conn.connect()
    der = conn.sock.getpeercert(binary_form=True)
    if not der:
        conn.close()
        raise ValueError("Peer did not present a TLS certificate")
    actual_fp = hashlib.sha256(der).hexdigest().lower()
    exp = (expected_fp or "").strip().lower().replace(":", "")
    if exp and actual_fp != exp:
        conn.close()
        raise ValueError(f"TLS certificate fingerprint mismatch! Expected {exp[:16]}..., got {actual_fp[:16]}...")
    base_path = parsed.path.rstrip("/")
    return conn, actual_fp, base_path


def peer_rpc(url: str, key_hex: str, endpoint: str, payload: dict[str, Any] | None = None, tls_fp: str = "", timeout: int = 20) -> tuple[dict[str, Any], str]:
    """Send an AES-256-GCM encrypted JSON RPC over TLS to a SandAcquire peer."""
    key = bytes.fromhex(key_hex.strip())
    plain = json.dumps(payload or {}).encode("utf-8")
    enc_b64 = base64.b64encode(aes256_gcm_encrypt(key, plain)).decode("ascii")
    body = json.dumps({"enc": enc_b64}).encode("utf-8")

    conn, actual_fp, base_path = _open_pinned_https(url, tls_fp, timeout=timeout)
    try:
        conn.request("POST", base_path + endpoint, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read(16 * 1024 * 1024)
        if resp.status == 401:
            raise ValueError("Peer rejected AES-256-GCM key (401 Unauthorized)")
        data = json.loads(raw.decode("utf-8"))
        dec = aes256_gcm_decrypt(key, base64.b64decode(data["enc"]))
        obj = json.loads(dec.decode("utf-8"))
        if resp.status >= 400:
            raise ValueError(obj.get("error") or f"Peer HTTP {resp.status}")
        return obj, actual_fp
    finally:
        conn.close()


def peer_pull_stream(url: str, key_hex: str, remote_path: str, dest_dir: str, tls_fp: str = "", max_mb: int = 0) -> dict[str, Any]:
    """Stream a remote file/image in AES-256-GCM framed chunks over TLS straight into dest_dir."""
    key = bytes.fromhex(key_hex.strip())
    plain = json.dumps({"path": remote_path, "max_mb": max_mb}).encode("utf-8")
    enc_b64 = base64.b64encode(aes256_gcm_encrypt(key, plain)).decode("ascii")
    body = json.dumps({"enc": enc_b64}).encode("utf-8")

    conn, _fp, base_path = _open_pinned_https(url, tls_fp, timeout=300)
    try:
        conn.request("POST", base_path + "/peer/v1/fs/pull", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        if resp.status == 401:
            raise ValueError("Peer rejected AES-256-GCM key (401 Unauthorized)")
        if resp.status >= 400:
            raw = resp.read(65536)
            try:
                data = json.loads(raw.decode("utf-8"))
                dec = json.loads(aes256_gcm_decrypt(key, base64.b64decode(data["enc"])).decode("utf-8"))
                raise ValueError(dec.get("error") or f"Pull failed (HTTP {resp.status})")
            except Exception as exc:
                raise ValueError(str(exc))

        raw_name = resp.getheader("X-SandAcquire-Filename") or os.path.basename(remote_path) or "pulled.raw"
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw_name).strip("._") or "pulled.raw"
        os.makedirs(dest_dir, exist_ok=True)
        dest_path = os.path.join(dest_dir, safe_name)
        if os.path.exists(dest_path):
            stem, ext = os.path.splitext(safe_name)
            safe_name = f"{stem}_{int(time.time())}{ext}"
            dest_path = os.path.join(dest_dir, safe_name)

        h_sha = hashlib.sha256()
        total = 0
        # A remote endpoint never decides how much lands on our disk: the smaller of the requested
        # cap and the server's evidence upload limit applies to the whole transfer.
        cap = max(64, int(os.environ.get("SANDANALYZE_MAX_UPLOAD_MB", "4096"))) * 1024 * 1024
        if max_mb and max_mb > 0:
            cap = min(cap, max_mb * 1024 * 1024)

        def _read_exact(n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = resp.read(n - len(buf))
                if not chunk:
                    raise EOFError("Unexpected EOF in encrypted peer stream")
                buf.extend(chunk)
            return bytes(buf)

        try:
            with open(dest_path, "wb") as out_f:
                while True:
                    hdr = _read_exact(4)
                    frame_len = struct.unpack(">I", hdr)[0]
                    if frame_len == 0:
                        break
                    if frame_len > 8 * 1024 * 1024:
                        raise ValueError("Encrypted frame exceeds maximum allowed size")
                    if total + frame_len > cap + 16:
                        raise ValueError(f"Remote file exceeds the transfer limit of {cap // (1024 * 1024)} MB")
                    enc_frame = _read_exact(frame_len)
                    pt = aes256_gcm_decrypt(key, enc_frame)
                    out_f.write(pt)
                    h_sha.update(pt)
                    total += len(pt)
        except BaseException:
            # A truncated or oversized transfer is not evidence: never leave a partial file behind.
            try:
                os.remove(dest_path)
            except OSError:
                pass
            raise

        return {
            "ok": True,
            "filename": safe_name,
            "path": dest_path,
            "size": total,
            "sha256": h_sha.hexdigest(),
            "remote_path": remote_path,
        }
    finally:
        conn.close()


class PeerRegistry:
    """Thread-safe persistent registry of paired SandAcquire endpoints."""

    def __init__(self, store_path: str) -> None:
        self.store_path = store_path
        self._lock = threading.Lock()
        self._peers: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not os.path.isfile(self.store_path):
            return
        try:
            with open(self.store_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self._peers = data
        except Exception:
            self._peers = {}

    def _save(self) -> None:
        """Persist paired peers; the file holds AES keys and is readable by the service account only."""
        os.makedirs(os.path.dirname(self.store_path), exist_ok=True)
        fd = os.open(self.store_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self._peers, f, indent=2)
        os.chmod(self.store_path, 0o600)

    def list_peers(self) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for pid, p in self._peers.items():
                out.append({
                    "id": pid,
                    "name": p.get("name", pid),
                    "url": p.get("url", ""),
                    "tls_fingerprint": p.get("tls_fingerprint", ""),
                    "hostname": p.get("hostname", ""),
                    "os": p.get("os", ""),
                    "arch": p.get("arch", ""),
                    "version": p.get("version", ""),
                    "cwd": p.get("cwd", ""),
                    "added_utc": p.get("added_utc", ""),
                })
            return out

    def get_peer(self, peer_id: str) -> dict[str, Any] | None:
        with self._lock:
            p = self._peers.get(peer_id)
            return dict(p) if p else None

    def pair_peer(self, name: str, url: str, key_hex: str, tls_fp: str = "") -> dict[str, Any]:
        info, actual_fp = peer_rpc(url, key_hex, "/peer/v1/ping", {}, tls_fp=tls_fp, timeout=10)
        clean_name = (name or info.get("hostname") or "endpoint").strip()
        pid = re.sub(r"[^a-z0-9-]+", "-", clean_name.lower()).strip("-") or f"peer-{int(time.time())}"
        rec = {
            "id": pid,
            "name": clean_name,
            "url": url.strip().rstrip("/"),
            "key_hex": key_hex.strip(),
            "tls_fingerprint": actual_fp,
            "hostname": info.get("hostname", ""),
            "os": info.get("os", ""),
            "arch": info.get("arch", ""),
            "version": info.get("version", ""),
            "cwd": info.get("cwd", ""),
            "added_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with self._lock:
            # Re-pairing the same endpoint refresh it; a different endpoint with the same name gets its own id
            # instead of silently replacing a trusted peer's URL and key.
            existing = self._peers.get(pid)
            if existing and (existing.get("url") != rec["url"] or existing.get("key_hex") != rec["key_hex"]):
                suffix = 2
                while f"{pid}-{suffix}" in self._peers:
                    suffix += 1
                pid = f"{pid}-{suffix}"
                rec["id"] = pid
            self._peers[pid] = rec
            self._save()
        return {k: v for k, v in rec.items() if k != "key_hex"}

    def remove_peer(self, peer_id: str) -> bool:
        with self._lock:
            if peer_id not in self._peers:
                return False
            del self._peers[peer_id]
            self._save()
            return True
