"""Pure-Python, Zero-Keyword PCAP & PCAPNG Network Forensics Engine.

Supports:
- Classic PCAP (LE/BE, microsecond & nanosecond timestamps)
- PCAPNG (Section Header, Interface Description, Enhanced/Simple Packet Blocks)
- Link layers: Ethernet (DLT 1), Raw IP (DLT 101/12), Linux SLL (DLT 113), Loopback (DLT 0)
- Protocol parsers: IPv4, IPv6, TCP, UDP, ICMP, DNS (RFC 1035), HTTP/1.x, TLS ClientHello (SNI + JA3)
- TCP Stream Reassembly & Binary Object Carving (PE / ELF / Mach-O / ZIP / PDF / HTTP body)
- Pattern-Free Behavioral & Statistical Anomalies (ZERO keyword/signature lists):
  * Periodic C2 Beaconing (inter-arrival time coefficient of variation CV < 0.20)
  * Horizontal / Vertical Port Scanning (unique dst ports/hosts + SYN/RST ratio)
  * Data Exfiltration Asymmetry (outbound >> inbound byte ratio)
  * Mathematical DGA & DNS Tunneling (Shannon entropy, label length, vowel ratio)
  * High-Entropy Non-TLS Streams (custom encrypted C2 payloads)
"""

from __future__ import annotations

import collections
import ctypes
import ctypes.util
import datetime
import hashlib
import hmac
import math
import os
import re
import socket
import struct
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE
from sandanalyze.heuristic_engine import shannon_entropy

PCAP_EXTS = {".pcap", ".pcapng", ".cap"}
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000.0, "PCAP (LE)"),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000.0, "PCAP (BE)"),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000.0, "PCAP-ns (LE)"),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000.0, "PCAP-ns (BE)"),
}


def is_pcap_magic(head: bytes) -> bool:
    """Return True if leading bytes match classic libpcap or PCAPNG magic."""
    if len(head) < 4:
        return False
    return head[:4] in _PCAP_MAGICS or head[:4] == b"\x0a\x0d\x0d\x0a"


def detect_pcap_file(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect whether a file is a PCAP or PCAPNG capture by binary magic bytes."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(16)
        except OSError:
            head = b""
    if len(head) >= 4:
        m = head[:4]
        if m in _PCAP_MAGICS:
            return {"is_pcap": True, "format": _PCAP_MAGICS[m][2], "kind": "pcap"}
        if m == b"\x0a\x0d\x0d\x0a":
            return {"is_pcap": True, "format": "PCAPNG Capture", "kind": "pcapng"}
    return {"is_pcap": False, "format": "", "kind": ""}


def _iter_pcap_packets(path: str, max_packets: int = 50000):
    """Yield (pkt_index, timestamp_float, linktype, raw_frame) from PCAP or PCAPNG."""
    with open(path, "rb") as f:
        head = f.read(4)
        if head in _PCAP_MAGICS:
            endian, ts_div, _ = _PCAP_MAGICS[head]
            ghdr = f.read(20)
            if len(ghdr) < 20:
                return
            _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(f"{endian}HHiiii", ghdr)
            linktype &= 0xFFFF
            idx = 0
            while idx < max_packets:
                ph = f.read(16)
                if len(ph) < 16:
                    break
                ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(f"{endian}IIII", ph)
                if incl_len > 10 * 1024 * 1024:
                    break
                raw = f.read(incl_len)
                if len(raw) < incl_len:
                    break
                idx += 1
                yield idx, ts_sec + (ts_sub / ts_div), linktype, raw
        elif head == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            linktypes: list[int] = [1]
            idx = 0
            while idx < max_packets:
                bh = f.read(8)
                if len(bh) < 8:
                    break
                btype, blen = struct.unpack("<II", bh)
                if blen < 12 or blen > 32 * 1024 * 1024:
                    break
                body = f.read(blen - 8)
                if len(body) < blen - 8:
                    break
                if btype == 0x00000001 and len(body) >= 8:  # IDB
                    lt = struct.unpack_from("<H", body, 0)[0]
                    linktypes.append(lt)
                elif btype == 0x00000006 and len(body) >= 20:  # EPB
                    if_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack_from("<IIIII", body, 0)
                    ts = ((ts_hi << 32) | ts_lo) / 1_000_000.0
                    lt = linktypes[if_id + 1] if (if_id + 1) < len(linktypes) else linktypes[-1]
                    raw = body[20 : 20 + cap_len]
                    idx += 1
                    yield idx, ts, lt, raw
                elif btype == 0x00000003 and len(body) >= 8:  # SPB
                    raw = body[4:-4]
                    idx += 1
                    yield idx, 0.0, linktypes[-1], raw


def _parse_ip_frame(raw: bytes, linktype: int) -> dict[str, Any] | None:
    """Parse L2 -> IPv4/IPv6 -> TCP/UDP/ICMP header & payload."""
    off = 0
    ethertype = 0x0800
    if linktype == 1:  # Ethernet
        if len(raw) < 14:
            return None
        ethertype = struct.unpack_from("!H", raw, 12)[0]
        off = 14
        if ethertype == 0x8100 and len(raw) >= 18:  # 802.1Q VLAN
            ethertype = struct.unpack_from("!H", raw, 16)[0]
            off = 18
    elif linktype == 113:  # Linux SLL
        if len(raw) < 16:
            return None
        ethertype = struct.unpack_from("!H", raw, 14)[0]
        off = 16
    elif linktype == 0:  # BSD Loopback
        if len(raw) < 4:
            return None
        fam = struct.unpack_from("<I", raw, 0)[0]
        ethertype = 0x0800 if fam == 2 else (0x86DD if fam in (24, 28, 30) else 0)
        off = 4
    elif linktype in (12, 101):  # Raw IP
        if not raw:
            return None
        ver = raw[0] >> 4
        ethertype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
        off = 0
    else:
        return None

    if ethertype == 0x0800 and off + 20 <= len(raw):
        v_ihl = raw[off]
        ihl = (v_ihl & 0x0F) * 4
        if ihl < 20 or off + ihl > len(raw):
            return None
        proto_num = raw[off + 9]
        src_ip = socket.inet_ntoa(raw[off + 12 : off + 16])
        dst_ip = socket.inet_ntoa(raw[off + 16 : off + 20])
        l4_off = off + ihl
    elif ethertype == 0x86DD and off + 40 <= len(raw):
        proto_num = raw[off + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, raw[off + 8 : off + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, raw[off + 24 : off + 40])
        l4_off = off + 40
    else:
        return None

    proto = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto_num, f"IP({proto_num})")
    src_port = 0
    dst_port = 0
    tcp_flags = 0
    payload = b""

    if proto_num == 6 and l4_off + 20 <= len(raw):
        src_port, dst_port, _seq, _ack, data_off_flags = struct.unpack_from("!HHIIH", raw, l4_off)
        tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
        tcp_flags = data_off_flags & 0x3F
        if tcp_hdr_len >= 20 and l4_off + tcp_hdr_len <= len(raw):
            payload = raw[l4_off + tcp_hdr_len :]
    elif proto_num == 17 and l4_off + 8 <= len(raw):
        src_port, dst_port, _ulen, _csum = struct.unpack_from("!HHHH", raw, l4_off)
        payload = raw[l4_off + 8 :]
    else:
        payload = raw[l4_off:]

    return {
        "proto": proto,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": tcp_flags,
        "payload": payload,
    }


def _decode_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode RFC 1035 DNS name with pointer compression."""
    labels: list[str] = []
    jumped = False
    orig_next = offset
    pos = offset
    for _ in range(64):
        if pos >= len(buf):
            break
        ln = buf[pos]
        if ln == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (ln & 0xC0) == 0xC0 and pos + 1 < len(buf):
            ptr = ((ln & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                orig_next = pos + 2
                jumped = True
            pos = ptr
            continue
        pos += 1
        if pos + ln > len(buf):
            break
        labels.append(buf[pos : pos + ln].decode("ascii", errors="ignore"))
        pos += ln
    return ".".join(labels), orig_next


def _parse_dns_packet(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, _nsc, _arc = struct.unpack_from("!HHHHHH", payload, 0)
    if qdcount == 0 or qdcount > 16:
        return None
    is_resp = bool(flags & 0x8000)
    rcode = flags & 0x000F
    qname, pos = _decode_dns_name(payload, 12)
    if not qname or pos + 4 > len(payload):
        return None
    qtype, _qclass = struct.unpack_from("!HH", payload, pos)
    pos += 4
    qtype_map = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}

    answers: list[str] = []
    if is_resp and ancount > 0:
        for _ in range(min(ancount, 12)):
            if pos >= len(payload):
                break
            _aname, pos = _decode_dns_name(payload, pos)
            if pos + 10 > len(payload):
                break
            atype, _acls, _ttl, rdlen = struct.unpack_from("!HHIH", payload, pos)
            pos += 10
            rdata = payload[pos : pos + rdlen]
            pos += rdlen
            if atype == 1 and len(rdata) == 4:
                answers.append(socket.inet_ntoa(rdata))
            elif atype == 28 and len(rdata) == 16:
                answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif atype == 5:
                cname, _ = _decode_dns_name(payload, pos - rdlen)
                if cname:
                    answers.append(cname)

    # Mathematical DGA & DNS Tunneling check (zero blocklists/allowlists!)
    parts = [p for p in qname.lower().split(".") if p]
    sld = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
    longest_label = max((len(p) for p in parts), default=0)
    ent = shannon_entropy(sld.encode("ascii", errors="ignore")) if sld else 0.0
    vowels = sum(1 for c in sld if c in "aeiou")
    v_ratio = vowels / max(1, len(sld))
    anomaly = ""
    if longest_label >= 42 or len(qname) >= 75:
        anomaly = f"DNS tunneling candidate (max_label={longest_label}, qlen={len(qname)})"
    elif (ent >= 3.6 and len(sld) >= 16) or (ent >= 3.3 and len(sld) >= 12 and v_ratio < 0.18):
        anomaly = f"Algorithmic/DGA domain (len={len(sld)}, H={ent:.2f}, vowels={v_ratio:.0%})"

    return {
        "txid": f"0x{txid:04x}",
        "is_response": is_resp,
        "rcode": rcode,
        "qname": qname,
        "qtype": qtype_map.get(qtype, str(qtype)),
        "answers": answers,
        "entropy": round(ent, 2),
        "anomaly": anomaly,
    }


def _alpn_ja4_chars(alpn: str) -> str:
    if not alpn:
        return "00"
    if len(alpn) == 1:
        return alpn + alpn
    return alpn[0] + alpn[-1]


def _tls_ver_ja4(v: int) -> str:
    return {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(v, "00")


def _parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Parse RFC 5246/8446 TLS ClientHello -> SNI, TLS version, ClientRandom, JA3 MD5 & JA4."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        client_ver = struct.unpack_from("!H", payload, 9)[0]
        client_random = payload[11:43].hex()
        pos = 43  # after Record(5) + Handshake(4) + Ver(2) + Random(32)
        if pos >= len(payload):
            return None
        sess_len = payload[pos]
        pos += 1 + sess_len
        if pos + 2 > len(payload):
            return None
        cs_len = struct.unpack_from("!H", payload, pos)[0]
        pos += 2
        if pos + cs_len > len(payload):
            return None
        ciphers = [struct.unpack_from("!H", payload, pos + i)[0] for i in range(0, cs_len, 2)]
        # Filter GREASE values (0x?a?a)
        ciphers = [c for c in ciphers if (c & 0x0F0F) != 0x0A0A]
        pos += cs_len
        if pos >= len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        sni = ""
        exts: list[int] = []
        curves: list[int] = []
        ec_fmts: list[int] = []
        sig_algs: list[int] = []
        alpn_first = ""
        max_supp_ver = client_ver
        if pos + 2 <= len(payload):
            ext_total = struct.unpack_from("!H", payload, pos)[0]
            pos += 2
            ext_end = min(len(payload), pos + ext_total)
            while pos + 4 <= ext_end:
                etype, elen = struct.unpack_from("!HH", payload, pos)
                pos += 4
                edata = payload[pos : pos + elen]
                pos += elen
                if (etype & 0x0F0F) != 0x0A0A:
                    exts.append(etype)
                if etype == 0 and len(edata) >= 5:  # SNI
                    name_len = struct.unpack_from("!H", edata, 3)[0]
                    sni = edata[5 : 5 + name_len].decode("ascii", errors="ignore")
                elif etype == 10 and len(edata) >= 2:  # supported_groups
                    glen = struct.unpack_from("!H", edata, 0)[0]
                    for i in range(2, min(len(edata), 2 + glen), 2):
                        g = struct.unpack_from("!H", edata, i)[0]
                        if (g & 0x0F0F) != 0x0A0A:
                            curves.append(g)
                elif etype == 11 and len(edata) >= 1:  # ec_point_formats
                    flen = edata[0]
                    ec_fmts = list(edata[1 : 1 + flen])
                elif etype == 13 and len(edata) >= 2:  # signature_algorithms
                    slen = struct.unpack_from("!H", edata, 0)[0]
                    for i in range(2, min(len(edata), 2 + slen), 2):
                        sig_algs.append(struct.unpack_from("!H", edata, i)[0])
                elif etype == 16 and len(edata) >= 3:  # ALPN
                    alen = edata[2]
                    if 3 + alen <= len(edata):
                        alpn_first = edata[3 : 3 + alen].decode("ascii", errors="ignore")
                elif etype == 43 and len(edata) >= 3:  # supported_versions
                    vlen = edata[0]
                    for i in range(1, min(len(edata), 1 + vlen) - 1, 2):
                        sv = struct.unpack_from("!H", edata, i)[0]
                        if (sv & 0x0F0F) != 0x0A0A and sv > max_supp_ver:
                            max_supp_ver = sv

        ja3_str = ",".join([
            str(client_ver),
            "-".join(str(c) for c in ciphers),
            "-".join(str(e) for e in exts),
            "-".join(str(g) for g in curves),
            "-".join(str(f) for f in ec_fmts),
        ])
        ja3_md5 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()

        # JA4 (FoxIO spec): {t|q}{ver}{d|i}{c_cnt:02d}{e_cnt:02d}{alpn}_{ciphers_sha256[:12]}_{exts_sigs_sha256[:12]}
        is_domain_sni = bool(sni) and not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", sni)
        ja4_a = f"t{_tls_ver_ja4(max_supp_ver)}{'d' if is_domain_sni else 'i'}{min(99, len(ciphers)):02d}{min(99, len(exts)):02d}{_alpn_ja4_chars(alpn_first)}"
        c_sorted = ",".join(sorted(f"{c:04x}" for c in ciphers))
        ja4_b = hashlib.sha256(c_sorted.encode("ascii")).hexdigest()[:12] if c_sorted else "000000000000"
        e_filtered = sorted(f"{e:04x}" for e in exts if e not in (0, 16))
        e_part = ",".join(e_filtered)
        if sig_algs:
            e_part = f"{e_part}_{','.join(f'{s:04x}' for s in sig_algs)}"
        ja4_c = hashlib.sha256(e_part.encode("ascii")).hexdigest()[:12] if e_part else "000000000000"
        ja4 = f"{ja4_a}_{ja4_b}_{ja4_c}"

        ver_map = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
        return {
            "sni": sni or "(no SNI)",
            "tls_version": ver_map.get(max_supp_ver, f"0x{max_supp_ver:04x}"),
            "cipher_count": len(ciphers),
            "alpn": alpn_first,
            "client_random": client_random,
            "ja3": ja3_md5,
            "ja4": ja4,
        }
    except Exception:
        return None


def _parse_tls_server_hello(payload: bytes) -> dict[str, Any] | None:
    """Parse RFC 5246/8446 TLS ServerHello -> selected cipher, TLS version, ServerRandom & JA4S."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x02:
        return None
    try:
        srv_ver = struct.unpack_from("!H", payload, 9)[0]
        server_random = payload[11:43].hex()
        pos = 43
        if pos >= len(payload):
            return None
        sess_len = payload[pos]
        pos += 1 + sess_len
        if pos + 3 > len(payload):
            return None
        cipher = struct.unpack_from("!H", payload, pos)[0]
        pos += 3  # cipher(2) + compression(1)
        exts: list[int] = []
        alpn = ""
        neg_ver = srv_ver
        if pos + 2 <= len(payload):
            ext_total = struct.unpack_from("!H", payload, pos)[0]
            pos += 2
            ext_end = min(len(payload), pos + ext_total)
            while pos + 4 <= ext_end:
                etype, elen = struct.unpack_from("!HH", payload, pos)
                pos += 4
                edata = payload[pos : pos + elen]
                pos += elen
                exts.append(etype)
                if etype == 43 and len(edata) >= 2:
                    neg_ver = struct.unpack_from("!H", edata, 0)[0]
                elif etype == 16 and len(edata) >= 3:
                    alen = edata[2]
                    if 3 + alen <= len(edata):
                        alpn = edata[3 : 3 + alen].decode("ascii", errors="ignore")

        ja4s_a = f"t{_tls_ver_ja4(neg_ver)}{min(99, len(exts)):02d}{_alpn_ja4_chars(alpn)}"
        ja4s_b = f"{cipher:04x}"
        e_str = ",".join(f"{e:04x}" for e in exts)
        ja4s_c = hashlib.sha256(e_str.encode("ascii")).hexdigest()[:12] if e_str else "000000000000"
        ver_map = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
        return {
            "tls_version": ver_map.get(neg_ver, f"0x{neg_ver:04x}"),
            "cipher_hex": f"0x{cipher:04x}",
            "cipher_id": cipher,
            "server_random": server_random,
            "alpn": alpn,
            "ja4s": f"{ja4s_a}_{ja4s_b}_{ja4s_c}",
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SMB2 / SMB3 Protocol Parser & File Carving
# ---------------------------------------------------------------------------
_SMB2_CMDS = {
    0x0000: "NEGOTIATE",
    0x0001: "SESSION_SETUP",
    0x0002: "LOGOFF",
    0x0003: "TREE_CONNECT",
    0x0004: "TREE_DISCONNECT",
    0x0005: "CREATE",
    0x0006: "CLOSE",
    0x0008: "READ",
    0x0009: "WRITE",
    0x000E: "QUERY_DIRECTORY",
    0x0010: "QUERY_INFO",
    0x0011: "SET_INFO",
}


def _parse_smb2_packet(payload: bytes) -> dict[str, Any] | None:
    """Parse an SMB2 (`\\xfeSMB`) or encrypted SMB3 Transform (`\\xfdSMB`) packet."""
    off = 0
    if len(payload) >= 8 and payload[0] == 0x00 and payload[4:8] in (b"\xfeSMB", b"\xfdSMB"):
        off = 4
    elif len(payload) < 4 or payload[:4] not in (b"\xfeSMB", b"\xfdSMB"):
        return None

    buf = payload[off:]
    if buf[:4] == b"\xfdSMB" and len(buf) >= 52:
        sess_id = struct.unpack_from("<Q", buf, 44)[0]
        return {
            "encrypted_smb3": True,
            "command": "SMB3_TRANSFORM_ENCRYPTED",
            "is_response": False,
            "session_id": f"0x{sess_id:x}",
            "tree_id": 0,
            "status": "0x00000000",
        }

    if len(buf) < 64:
        return None
    status = struct.unpack_from("<I", buf, 8)[0]
    cmd_id = struct.unpack_from("<H", buf, 12)[0]
    flags = struct.unpack_from("<I", buf, 16)[0]
    msg_id = struct.unpack_from("<Q", buf, 24)[0]
    tree_id = struct.unpack_from("<I", buf, 36)[0]
    sess_id = struct.unpack_from("<Q", buf, 40)[0]
    is_resp = bool(flags & 0x00000001)
    cmd_name = _SMB2_CMDS.get(cmd_id, f"CMD_0x{cmd_id:04x}")

    out: dict[str, Any] = {
        "encrypted_smb3": False,
        "command": cmd_name,
        "cmd_id": cmd_id,
        "is_response": is_resp,
        "msg_id": msg_id,
        "session_id": f"0x{sess_id:x}",
        "tree_id": tree_id,
        "status": f"0x{status:08x}",
    }
    body = buf[64:]
    if cmd_id == 0x0003 and not is_resp and len(body) >= 8:  # TREE_CONNECT req
        poff, plen = struct.unpack_from("<HH", body, 4)
        if 64 <= poff < len(buf) and plen > 0:
            out["share_path"] = buf[poff : min(len(buf), poff + plen)].decode("utf-16le", errors="ignore").rstrip("\x00")
    elif cmd_id == 0x0005 and not is_resp and len(body) >= 56:  # CREATE req
        noff, nlen = struct.unpack_from("<HH", body, 44)
        if 64 <= noff < len(buf) and nlen > 0:
            out["filename"] = buf[noff : min(len(buf), noff + nlen)].decode("utf-16le", errors="ignore").rstrip("\x00")
    elif cmd_id == 0x0005 and is_resp and len(body) >= 80:  # CREATE resp
        out["file_id"] = body[64:80].hex()
        out["end_of_file"] = struct.unpack_from("<Q", body, 48)[0]
    elif cmd_id == 0x0009 and not is_resp and len(body) >= 48:  # WRITE req
        doff = struct.unpack_from("<H", body, 2)[0]
        dlen = struct.unpack_from("<I", body, 4)[0]
        file_off = struct.unpack_from("<Q", body, 8)[0]
        file_id = body[16:32].hex()
        if 64 <= doff < len(buf) and dlen > 0:
            out["file_id"] = file_id
            out["file_offset"] = file_off
            out["write_data"] = buf[doff : min(len(buf), doff + dlen)]
    elif cmd_id == 0x0008 and is_resp and len(body) >= 16:  # READ resp
        doff = body[2]
        dlen = struct.unpack_from("<I", body, 4)[0]
        if 64 <= doff < len(buf) and dlen > 0:
            out["read_data"] = buf[doff : min(len(buf), doff + dlen)]
    return out


# ---------------------------------------------------------------------------
# NTLMSSP & Kerberos v5 Authentication Parsers
# ---------------------------------------------------------------------------
def _parse_ntlmssp(payload: bytes) -> dict[str, Any] | None:
    idx = payload.find(b"NTLMSSP\x00")
    if idx == -1 or idx + 12 > len(payload):
        return None
    buf = payload[idx:]
    mtype = struct.unpack_from("<I", buf, 8)[0]
    if mtype == 1:
        return {"protocol": "NTLM", "stage": "Negotiate (Type 1)", "username": "", "domain": "", "workstation": "", "detail": ""}
    if mtype == 2 and len(buf) >= 32:
        chal = buf[24:32].hex()
        tlen, _tmax, toff = struct.unpack_from("<HHI", buf, 12)
        target = buf[toff : toff + tlen].decode("utf-16le", errors="ignore").rstrip("\x00") if toff + tlen <= len(buf) else ""
        return {"protocol": "NTLM", "stage": "Challenge (Type 2)", "username": "", "domain": target, "workstation": "", "detail": f"challenge={chal}"}
    if mtype == 3 and len(buf) >= 64:
        def _sec(off_hdr: int) -> bytes:
            ln, _mx, of = struct.unpack_from("<HHI", buf, off_hdr)
            if ln and of + ln <= len(buf):
                return buf[of : of + ln]
            return b""
        nt_resp = _sec(20)
        dom = _sec(28).decode("utf-16le", errors="ignore").rstrip("\x00")
        usr = _sec(36).decode("utf-16le", errors="ignore").rstrip("\x00")
        wks = _sec(44).decode("utf-16le", errors="ignore").rstrip("\x00")
        ver = "NTLMv1" if len(nt_resp) == 24 else ("NTLMv2" if len(nt_resp) > 24 else "NTLM")
        return {
            "protocol": "NTLM",
            "stage": f"Authenticate (Type 3 / {ver})",
            "username": usr,
            "domain": dom,
            "workstation": wks,
            "ntlm_version": ver,
            "detail": f"{dom}\\{usr} from {wks} ({ver})",
        }
    return None


def _asn1_read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int] | None:
    if pos + 2 > len(buf):
        return None
    tag = buf[pos]
    ln = buf[pos + 1]
    cur = pos + 2
    if ln & 0x80:
        nbytes = ln & 0x7F
        if nbytes == 0 or nbytes > 4 or cur + nbytes > len(buf):
            return None
        ln = int.from_bytes(buf[cur : cur + nbytes], "big")
        cur += nbytes
    if cur + ln > len(buf):
        return None
    return tag, buf[cur : cur + ln], cur + ln


def _parse_kerberos_v5(payload: bytes) -> dict[str, Any] | None:
    """Pure-Python ASN.1 DER Kerberos v5 message extractor (AS/TGS/AP/ERROR)."""
    buf = payload
    # TCP Kerberos messages carry a 4-byte big-endian record mark
    if len(buf) >= 6 and buf[0] == 0x00 and buf[4] in (0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x7E):
        buf = buf[4:]
    if len(buf) < 16 or buf[0] not in (0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x7E):
        return None
    msg_map = {0x6A: "AS-REQ", 0x6B: "AS-REP", 0x6C: "TGS-REQ", 0x6D: "TGS-REP", 0x6E: "AP-REQ", 0x7E: "KRB-ERROR"}
    msg_type = msg_map[buf[0]]

    # Walk ASN.1 DER tree collecting GeneralStrings (0x1B) and etype integers near context tags
    strings: list[str] = []
    etypes: list[int] = []
    error_code: int | None = None

    def _walk(b: bytes, depth: int = 0) -> None:
        nonlocal error_code
        if depth > 10:
            return
        p = 0
        while p < len(b):
            tlv = _asn1_read_tlv(b, p)
            if not tlv:
                break
            tag, val, p = tlv
            if tag == 0x1B:  # GeneralString (realm / cname / sname parts)
                s = val.decode("ascii", errors="ignore").strip()
                if s and len(strings) < 16:
                    strings.append(s)
            elif tag in (0xA0, 0xA8) and len(val) >= 3:
                # etype [0] Int32 or etype sequence [8] inside KDC-REQ-BODY
                sub = _asn1_read_tlv(val, 0)
                if sub and sub[0] == 0x02 and 1 <= len(sub[1]) <= 4:
                    ev = int.from_bytes(sub[1], "big", signed=True)
                    if ev in (17, 18, 23, 3, 1):
                        etypes.append(ev)
                elif sub and sub[0] == 0x30:
                    sp = 0
                    while sp < len(sub[1]):
                        it = _asn1_read_tlv(sub[1], sp)
                        if not it:
                            break
                        if it[0] == 0x02 and 1 <= len(it[1]) <= 4:
                            ev = int.from_bytes(it[1], "big", signed=True)
                            if ev in (17, 18, 23, 3, 1):
                                etypes.append(ev)
                        sp = it[2]
            elif tag == 0xA6 and msg_type == "KRB-ERROR" and len(val) >= 3:
                sub = _asn1_read_tlv(val, 0)
                if sub and sub[0] == 0x02 and 1 <= len(sub[1]) <= 4:
                    error_code = int.from_bytes(sub[1], "big", signed=True)
            elif (tag & 0x20):  # Constructed tag
                _walk(val, depth + 1)

    _walk(buf)
    if not strings and not etypes:
        return None
    realm = next((s for s in strings if "." in s and s.upper() == s), "")
    non_realm = [s for s in strings if s != realm]
    etype_names = {17: "AES128", 18: "AES256", 23: "RC4-HMAC", 3: "DES-CBC-MD5"}
    uniq_et = sorted(set(etypes))
    et_label = ",".join(etype_names.get(e, str(e)) for e in uniq_et)
    detail_parts = []
    if non_realm:
        detail_parts.append("/".join(non_realm[:3]))
    if et_label:
        detail_parts.append(f"etype={et_label}")
    if error_code is not None:
        detail_parts.append(f"err={error_code}")
    return {
        "protocol": "Kerberos",
        "stage": msg_type,
        "username": non_realm[0] if non_realm else "",
        "domain": realm,
        "workstation": "/".join(non_realm[1:3]) if len(non_realm) > 1 else "",
        "etypes": uniq_et,
        "error_code": error_code,
        "detail": " | ".join(detail_parts),
    }


# ---------------------------------------------------------------------------
# SSLKEYLOGFILE Parser & TLS 1.3 AEAD Decryption (OpenSSL libcrypto ctypes)
# ---------------------------------------------------------------------------
def _parse_sslkeylog(text: str) -> dict[str, dict[str, bytes]]:
    """Parse NSS SSLKEYLOGFILE lines into {client_random_hex: {label: secret_bytes}}."""
    out: dict[str, dict[str, bytes]] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        label, crand, secret_hex = parts[0], parts[1].lower(), parts[2]
        if len(crand) != 64:
            continue
        try:
            sec = bytes.fromhex(secret_hex)
        except ValueError:
            continue
        out.setdefault(crand, {})[label] = sec
    return out


def _hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int, hash_alg: str = "sha256") -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = struct.pack("!HB", length, len(full_label)) + full_label + struct.pack("!B", len(context)) + context
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(secret, t + hkdf_label + bytes([counter]), hash_alg).digest()
        out += t
        counter += 1
    return out[:length]


_LIBCRYPTO_CACHE: Any = None


def _get_libcrypto() -> Any:
    global _LIBCRYPTO_CACHE
    if _LIBCRYPTO_CACHE is not None:
        return _LIBCRYPTO_CACHE if _LIBCRYPTO_CACHE is not False else None
    candidates = [
        ctypes.util.find_library("crypto"),
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
        "libcrypto.so.3",
        "libcrypto.so.1.1",
        "libcrypto.dylib",
    ]
    for cand in candidates:
        if not cand:
            continue
        try:
            lib = ctypes.CDLL(cand)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_128_gcm.restype = ctypes.c_void_p
            lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
            lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
            lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
            lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            _LIBCRYPTO_CACHE = lib
            return lib
        except Exception:
            continue
    _LIBCRYPTO_CACHE = False
    return None


def _aes_gcm_decrypt_tls(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes | None:
    """Decrypt TLS 1.3 AES-128-GCM / AES-256-GCM record via libcrypto EVP."""
    lib = _get_libcrypto()
    if lib is None or len(key) not in (16, 32) or len(nonce) != 12 or len(tag) != 16:
        return None
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        return None
    try:
        cipher = lib.EVP_aes_128_gcm() if len(key) == 16 else lib.EVP_aes_256_gcm()
        if lib.EVP_DecryptInit_ex(ctx, cipher, None, None, None) != 1:
            return None
        # EVP_CTRL_GCM_SET_IVLEN = 0x9, EVP_CTRL_GCM_SET_TAG = 0x11
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(nonce), None) != 1:
            return None
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            return None
        out_len = ctypes.c_int(0)
        if aad and lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
            return None
        out_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
        pt_len = ctypes.c_int(0)
        if ciphertext and lib.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(pt_len), ciphertext, len(ciphertext)) != 1:
            return None
        tag_buf = ctypes.create_string_buffer(tag, len(tag))
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, len(tag), tag_buf) != 1:
            return None
        fin_len = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out_buf, pt_len.value), ctypes.byref(fin_len)) != 1:
            return None
        return out_buf.raw[: pt_len.value + fin_len.value]
    except Exception:
        return None
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _tls13_decrypt_records(records: list[tuple[bytes, bytes]], secret: bytes, cipher_id: int) -> list[str]:
    """Decrypt a sequence of TLS 1.3 Application Data (0x17) records using a traffic secret."""
    hash_alg = "sha384" if len(secret) == 48 or cipher_id == 0x1302 else "sha256"
    key_len = 32 if (cipher_id == 0x1302 or len(secret) == 48) else 16
    key = _hkdf_expand_label(secret, b"key", b"", key_len, hash_alg)
    iv = _hkdf_expand_label(secret, b"iv", b"", 12, hash_alg)
    decrypted: list[str] = []
    for seq, (hdr, body) in enumerate(records):
        if len(body) < 17:
            continue
        ct, tag = body[:-16], body[-16:]
        seq_bytes = seq.to_bytes(12, "big")
        nonce = bytes(a ^ b for a, b in zip(iv, seq_bytes))
        pt = _aes_gcm_decrypt_tls(key, nonce, ct, tag, hdr)
        if pt is None:
            continue
        # Strip trailing zero padding + inner content type byte
        stripped = pt.rstrip(b"\x00")
        if not stripped:
            continue
        inner_type = stripped[-1]
        inner_payload = stripped[:-1]
        if inner_type == 0x17 and inner_payload:
            preview = "".join(chr(b) if (0x20 <= b <= 0x7E or b in (9, 10, 13)) else "." for b in inner_payload[:512])
            decrypted.append(preview)
    return decrypted


def _fmt_ts(ts: float) -> str:
    if ts <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    except Exception:
        return ""


def _fmt_tcp_flags(f: int) -> str:
    names = []
    for bit, lbl in ((0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"), (0x20, "URG")):
        if f & bit:
            names.append(lbl)
    return ",".join(names)


def analyze_pcap_file(path: str, keylog_text: str = "") -> dict[str, Any]:
    """Run full pure-Python PCAP/PCAPNG forensic & behavioral analysis (cached)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"PCAP file not found: {path}")
    # Auto-discover sibling SSLKEYLOGFILE if none passed explicitly
    if not keylog_text:
        for cand in (path + ".keylog", path + ".sslkeylog", os.path.splitext(path)[0] + ".keylog"):
            if os.path.isfile(cand):
                try:
                    with open(cand, "r", encoding="utf-8", errors="ignore") as kf:
                        keylog_text = kf.read(2 * 1024 * 1024)
                    break
                except OSError:
                    pass
    st = os.stat(path)
    kl_hash = hashlib.sha256(keylog_text.encode("utf-8", errors="ignore")).hexdigest()[:12] if keylog_text else "none"
    cache_key = f"pcap:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}:{kl_hash}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_pcap_uncached(path, keylog_text))


def _analyze_pcap_uncached(path: str, keylog_text: str = "") -> dict[str, Any]:
    file_size = os.path.getsize(path)
    det = detect_pcap_file(path)
    keylog_map = _parse_sslkeylog(keylog_text) if keylog_text else {}

    proto_counts: collections.Counter[str] = collections.Counter()
    flows: dict[str, dict[str, Any]] = {}
    flow_payloads: dict[str, bytearray] = {}
    dns_records: list[dict[str, Any]] = []
    http_records: list[dict[str, Any]] = []
    tls_records: list[dict[str, Any]] = []
    tls_by_flow: dict[str, dict[str, Any]] = {}
    tls_app_records: dict[str, dict[str, list[tuple[bytes, bytes]]]] = {}
    smb_records: list[dict[str, Any]] = []
    smb_pending_create: dict[str, str] = {}
    smb_file_names: dict[str, str] = {}
    smb_file_chunks: dict[str, dict[int, bytes]] = {}
    smb_bytes_held = 0  # total SMB payload held in memory across all files
    smb_file_meta: dict[str, dict[str, Any]] = {}
    auth_events: list[dict[str, Any]] = []
    packets_preview: list[dict[str, Any]] = []
    src_dst_ports: dict[str, set[int]] = collections.defaultdict(set)
    src_dst_hosts: dict[str, set[str]] = collections.defaultdict(set)
    src_syn_cnt: collections.Counter[str] = collections.Counter()
    total_packets = 0
    total_bytes = 0
    first_ts = 0.0
    last_ts = 0.0

    for idx, ts, lt, raw in _iter_pcap_packets(path):
        total_packets += 1
        total_bytes += len(raw)
        if first_ts == 0.0 and ts > 0:
            first_ts = ts
        if ts > last_ts:
            last_ts = ts

        parsed = _parse_ip_frame(raw, lt)
        if not parsed:
            proto_counts["OTHER"] += 1
            continue

        proto = parsed["proto"]
        proto_counts[proto] += 1
        sip, dip = parsed["src_ip"], parsed["dst_ip"]
        sp, dp = parsed["src_port"], parsed["dst_port"]
        pl = parsed["payload"]
        fl = parsed["tcp_flags"]

        # Track port-scan / sweep graph
        if proto in ("TCP", "UDP"):
            src_dst_ports[sip].add(dp)
            src_dst_hosts[sip].add(dip)
            if proto == "TCP" and (fl & 0x02) and not (fl & 0x10):
                src_syn_cnt[sip] += 1

        # Bidirectional flow key
        ep_a = (sip, sp)
        ep_b = (dip, dp)
        if ep_a <= ep_b:
            fid = f"{proto}:{sip}:{sp}-{dip}:{dp}"
            is_fwd = True
        else:
            fid = f"{proto}:{dip}:{dp}-{sip}:{sp}"
            is_fwd = False

        flw = flows.get(fid)
        if flw is None:
            flw = {
                "id": fid,
                "proto": proto,
                "src_ip": sip,
                "src_port": sp,
                "dst_ip": dip,
                "dst_port": dp,
                "packets": 0,
                "bytes_fwd": 0,
                "bytes_rev": 0,
                "first_ts": ts,
                "last_ts": ts,
                "timestamps": [],
                "flags": 0,
                "has_tls": False,
                "app_proto": proto,
            }
            flows[fid] = flw
            flow_payloads[fid] = bytearray()

        flw["packets"] += 1
        if is_fwd:
            flw["bytes_fwd"] += len(pl)
        else:
            flw["bytes_rev"] += len(pl)
        if ts > 0 and len(flw["timestamps"]) < 200:
            flw["timestamps"].append(ts)
        flw["last_ts"] = max(flw["last_ts"], ts)
        flw["flags"] |= fl
        if pl and len(flow_payloads[fid]) < 262144:
            flow_payloads[fid].extend(pl[: 262144 - len(flow_payloads[fid])])

        info_summary = _fmt_tcp_flags(fl) if proto == "TCP" else f"len={len(pl)}"

        # Protocol-level decoders (DNS, TLS ClientHello/ServerHello, HTTP/1.x, SMB2/3, NTLMSSP, Kerberos)
        if proto in ("UDP", "TCP") and (sp == 53 or dp == 53) and pl:
            dns_pl = pl[2:] if proto == "TCP" and len(pl) > 2 else pl
            dns = _parse_dns_packet(dns_pl)
            if dns:
                flw["app_proto"] = "DNS"
                info_summary = f"DNS {'Resp' if dns['is_response'] else 'Query'} {dns['qtype']} {dns['qname']}"
                if len(dns_records) < 200:
                    dns_records.append({"pkt": idx, "timestamp": _fmt_ts(ts), "src_ip": sip, "dst_ip": dip, **dns})

        if proto in ("UDP", "TCP") and (sp == 88 or dp == 88) and pl:
            krb = _parse_kerberos_v5(pl)
            if krb:
                flw["app_proto"] = "Kerberos"
                info_summary = f"Kerberos {krb['stage']} {krb['detail']}"
                if len(auth_events) < 150:
                    auth_events.append({"pkt": idx, "timestamp": _fmt_ts(ts), "src_ip": sip, "dst_ip": dip, "flow_id": fid, **krb})

        if proto == "TCP" and pl:
            tls = _parse_tls_client_hello(pl)
            if tls:
                flw["has_tls"] = True
                flw["app_proto"] = "TLS"
                info_summary = f"TLS ClientHello SNI={tls['sni']} JA4={tls['ja4'][:18]}"
                rec = {
                    "pkt": idx,
                    "timestamp": _fmt_ts(ts),
                    "src_ip": sip,
                    "dst_ip": dip,
                    "dst_port": dp,
                    "flow_id": fid,
                    "client_ep": (sip, sp),
                    "ja4s": "",
                    "selected_cipher": "",
                    "keylog_matched": tls["client_random"] in keylog_map,
                    **tls,
                }
                tls_by_flow[fid] = rec
                if len(tls_records) < 120:
                    tls_records.append(rec)
            else:
                tls_sh = _parse_tls_server_hello(pl)
                if tls_sh:
                    flw["has_tls"] = True
                    flw["app_proto"] = "TLS"
                    info_summary = f"TLS ServerHello {tls_sh['tls_version']} JA4S={tls_sh['ja4s']}"
                    existing_tls = tls_by_flow.get(fid)
                    if existing_tls:
                        existing_tls["ja4s"] = tls_sh["ja4s"]
                        existing_tls["selected_cipher"] = tls_sh["cipher_hex"]
                        existing_tls["cipher_id"] = tls_sh["cipher_id"]
                        existing_tls["server_random"] = tls_sh["server_random"]
                        existing_tls["tls_version"] = tls_sh["tls_version"]
                elif keylog_map and fid in tls_by_flow and pl[0] == 0x17 and len(pl) >= 5:
                    # Collect TLS Application Data records for SSLKEYLOGFILE decryption
                    rpos = 0
                    while rpos + 5 <= len(pl):
                        rtype = pl[rpos]
                        rlen = struct.unpack_from("!H", pl, rpos + 3)[0]
                        if rpos + 5 + rlen > len(pl):
                            break
                        if rtype == 0x17 and rlen <= 16384:  # only short records are needed for the plaintext preview
                            dir_key = "client" if (sip, sp) == tls_by_flow[fid].get("client_ep") else "server"
                            bucket = tls_app_records.setdefault(fid, {"client": [], "server": []})[dir_key]
                            if len(bucket) < 16:
                                bucket.append((pl[rpos : rpos + 5], pl[rpos + 5 : rpos + 5 + rlen]))
                        rpos += 5 + rlen
                elif pl.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"HTTP/1.")):
                    flw["app_proto"] = "HTTP"
                    head_txt = pl.split(b"\r\n\r\n", 1)[0].decode("ascii", errors="ignore")
                    first_line = head_txt.splitlines()[0] if head_txt else ""
                    host_v = ""
                    ua_v = ""
                    ct_v = ""
                    for ln in head_txt.splitlines()[1:]:
                        ll = ln.lower()
                        if ll.startswith("host:"):
                            host_v = ln.split(":", 1)[1].strip()
                        elif ll.startswith("user-agent:"):
                            ua_v = ln.split(":", 1)[1].strip()
                        elif ll.startswith("content-type:"):
                            ct_v = ln.split(":", 1)[1].strip()
                    info_summary = first_line[:90]
                    if len(http_records) < 150:
                        http_records.append({
                            "pkt": idx,
                            "timestamp": _fmt_ts(ts),
                            "src_ip": sip,
                            "dst_ip": dip,
                            "dst_port": dp,
                            "first_line": first_line[:160],
                            "host": host_v,
                            "user_agent": ua_v,
                            "content_type": ct_v,
                            "flow_id": fid,
                        })

            # SMB2 / SMB3 parser (port 445 or signature present)
            if sp == 445 or dp == 445 or b"\xfeSMB" in pl[:8] or b"\xfdSMB" in pl[:8]:
                smb = _parse_smb2_packet(pl)
                if smb:
                    flw["app_proto"] = "SMB3" if smb.get("encrypted_smb3") else "SMB2"
                    detail_s = smb.get("share_path") or smb.get("filename") or smb.get("file_id", "")[:12]
                    info_summary = f"{flw['app_proto']} {smb['command']}{' Resp' if smb['is_response'] else ''} {detail_s}".strip()
                    if smb.get("filename") and not smb["is_response"]:
                        smb_pending_create[fid] = smb["filename"]
                    if smb.get("cmd_id") == 0x0005 and smb["is_response"] and smb.get("file_id"):
                        smb_file_names[smb["file_id"]] = smb_pending_create.get(fid, f"smb_{smb['file_id'][:8]}.bin")
                    if smb.get("write_data") and smb.get("file_id"):
                        f_id = smb["file_id"]
                        f_off = int(smb.get("file_offset") or 0)
                        chunks = smb_file_chunks.setdefault(f_id, {})
                        if (sum(len(v) for v in chunks.values()) < 4 * 1024 * 1024 and smb_bytes_held < 32 * 1024 * 1024
                                and len(smb_file_meta) < 64):
                            chunks[f_off] = smb["write_data"]
                            smb_bytes_held += len(smb["write_data"])
                            smb_file_meta.setdefault(f_id, {
                                "file_id": f_id,
                                "filename": smb_file_names.get(f_id, f"smb_{f_id[:8]}.bin"),
                                "flow_id": fid,
                                "src_ip": sip,
                                "dst_ip": dip,
                                "timestamp": _fmt_ts(ts),
                            })
                    if len(smb_records) < 150:
                        smb_clean = {k: v for k, v in smb.items() if k not in ("write_data", "read_data")}
                        smb_records.append({"pkt": idx, "timestamp": _fmt_ts(ts), "src_ip": sip, "dst_ip": dip, "flow_id": fid, **smb_clean})

            # NTLMSSP scanner (works inside SMB2 SESSION_SETUP, HTTP NTLM, LDAP, WinRM)
            if b"NTLMSSP\x00" in pl and len(auth_events) < 150:
                ntlm = _parse_ntlmssp(pl)
                if ntlm:
                    auth_events.append({"pkt": idx, "timestamp": _fmt_ts(ts), "src_ip": sip, "dst_ip": dip, "flow_id": fid, **ntlm})

        if len(packets_preview) < 300:
            packets_preview.append({
                "no": idx,
                "timestamp": _fmt_ts(ts),
                "src": f"{sip}:{sp}" if sp else sip,
                "dst": f"{dip}:{dp}" if dp else dip,
                "proto": flw["app_proto"],
                "length": len(raw),
                "info": info_summary,
                "flow_id": fid,
            })

    # Post-process flows: entropy, beaconing jitter CV, exfil ratio, carved binary objects
    flow_list: list[dict[str, Any]] = []
    carved_objects: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    smb_files: list[dict[str, Any]] = []
    tls_decrypted: list[dict[str, Any]] = []

    # Reconstruct SMB2 transferred files & expose as carved objects
    for f_id, chunks in smb_file_chunks.items():
        if not chunks:
            continue
        meta = smb_file_meta[f_id]
        total_sz = max(off + len(b) for off, b in chunks.items())
        fname = os.path.basename(meta["filename"].replace("\\", "/")) or f"smb_{f_id[:8]}.bin"
        ext = os.path.splitext(fname)[1].lstrip(".").lower() or "bin"
        smb_files.append({
            "file_id": f_id,
            "filename": fname,
            "size": total_sz,
            "chunks": len(chunks),
            "flow_id": meta["flow_id"],
            "src_ip": meta["src_ip"],
            "dst_ip": meta["dst_ip"],
            "timestamp": meta["timestamp"],
        })
        if len(carved_objects) < 30:
            carved_objects.append({
                "index": len(carved_objects),
                "flow_id": meta["flow_id"],
                "kind": f"SMB2 File ({fname})",
                "ext": ext,
                "smb_file_id": f_id,
                "filename": fname,
                "stream_offset": 0,
                "size": total_sz,
                "src_ip": meta["src_ip"],
                "dst_ip": meta["dst_ip"],
            })

    # SSLKEYLOGFILE TLS 1.3 decryption pass
    if keylog_map:
        for fid, rec in tls_by_flow.items():
            secrets = keylog_map.get(rec.get("client_random", ""))
            if not secrets:
                continue
            cid = int(rec.get("cipher_id") or 0x1301)
            app_dirs = tls_app_records.get(fid) or {}
            dec_items: list[dict[str, str]] = []
            for direction, label in (("client", "CLIENT_TRAFFIC_SECRET_0"), ("server", "SERVER_TRAFFIC_SECRET_0")):
                sec = secrets.get(label)
                if sec and app_dirs.get(direction):
                    for prev in _tls13_decrypt_records(app_dirs[direction], sec, cid):
                        dec_items.append({"direction": direction, "preview": prev})
            tls_decrypted.append({
                "flow_id": fid,
                "sni": rec.get("sni", ""),
                "tls_version": rec.get("tls_version", ""),
                "client_random": rec.get("client_random", ""),
                "matched_labels": sorted(secrets.keys()),
                "decrypted_records": dec_items,
            })

    # Strip internal client_ep tuple before JSON serialization
    for rec in tls_records:
        rec.pop("client_ep", None)

    for fid, flw in flows.items():
        buf = bytes(flow_payloads.get(fid, b""))
        ent = round(shannon_entropy(buf[:32768]), 3) if len(buf) >= 64 else 0.0
        # Beaconing inter-arrival coefficient of variation (CV = std / mean)
        ts_list = flw["timestamps"]
        jitter_cv = None
        mean_iat = 0.0
        if len(ts_list) >= 5:
            iats = [ts_list[i] - ts_list[i - 1] for i in range(1, len(ts_list)) if ts_list[i] >= ts_list[i - 1]]
            if len(iats) >= 4:
                mean_iat = sum(iats) / len(iats)
                if mean_iat >= 0.5:
                    var = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
                    jitter_cv = round(math.sqrt(var) / mean_iat, 3)

        dur = round(max(0.0, flw["last_ts"] - flw["first_ts"]), 3)
        b_total = flw["bytes_fwd"] + flw["bytes_rev"]
        flow_obj = {
            "id": fid,
            "proto": flw["proto"],
            "app_proto": flw["app_proto"],
            "src_ip": flw["src_ip"],
            "src_port": flw["src_port"],
            "dst_ip": flw["dst_ip"],
            "dst_port": flw["dst_port"],
            "packets": flw["packets"],
            "bytes_fwd": flw["bytes_fwd"],
            "bytes_rev": flw["bytes_rev"],
            "bytes_total": b_total,
            "duration_s": dur,
            "first_seen": _fmt_ts(flw["first_ts"]),
            "entropy": ent,
            "jitter_cv": jitter_cv,
            "flags": _fmt_tcp_flags(flw["flags"]),
        }
        flow_list.append(flow_obj)

        # Anomaly 1: Periodic C2 Beaconing (low inter-arrival jitter CV < 0.20)
        if jitter_cv is not None and jitter_cv < 0.20 and mean_iat >= 0.5:
            anomalies.append({
                "severity": "high",
                "category": "beaconing",
                "title": f"Periodic Beaconing Flow ({flw['src_ip']} -> {flw['dst_ip']}:{flw['dst_port']})",
                "detail": f"{flw['packets']} packets with mean interval {mean_iat:.2f}s and low jitter CV={jitter_cv} (automated periodic callback).",
            })

        # Anomaly 2: High-entropy non-TLS stream (custom encrypted C2)
        if len(buf) >= 256 and ent >= 7.5 and not flw["has_tls"] and flw["dst_port"] != 443:
            anomalies.append({
                "severity": "medium",
                "category": "encrypted_non_tls",
                "title": f"High-Entropy Non-TLS Stream ({flw['dst_ip']}:{flw['dst_port']})",
                "detail": f"Payload entropy H={ent} across {len(buf)} bytes without TLS handshake — possible custom encrypted protocol.",
            })

        # Anomaly 3: Data exfiltration asymmetry
        if flw["bytes_fwd"] >= 100_000 and flw["bytes_fwd"] >= max(flw["bytes_rev"], 1) * 5:
            anomalies.append({
                "severity": "high",
                "category": "exfiltration_asymmetry",
                "title": f"Outbound Transfer Asymmetry ({flw['src_ip']} -> {flw['dst_ip']}:{flw['dst_port']})",
                "detail": f"Outbound={flw['bytes_fwd']} B vs Inbound={flw['bytes_rev']} B (ratio >= 5:1).",
            })

        # Carve transferred binary objects (PE / ELF / ZIP / PDF) from reassembled stream
        if len(carved_objects) < 20 and len(buf) >= 64:
            for sig, kind, ext in (
                (b"MZ", "PE Executable", "exe"),
                (b"\x7fELF", "ELF Binary", "elf"),
                (b"PK\x03\x04", "ZIP / APK Archive", "zip"),
                (b"%PDF-", "PDF Document", "pdf"),
            ):
                pos = buf.find(sig)
                if pos != -1:
                    if sig == b"MZ":
                        if pos + 0x44 > len(buf):
                            continue
                        lfanew = struct.unpack_from("<I", buf, pos + 0x3C)[0]
                        if not (0x40 <= lfanew <= 0x400 and pos + lfanew + 4 <= len(buf) and buf[pos + lfanew : pos + lfanew + 4] == b"PE\x00\x00"):
                            continue
                    carved_objects.append({
                        "index": len(carved_objects),
                        "flow_id": fid,
                        "kind": kind,
                        "ext": ext,
                        "stream_offset": pos,
                        "size": len(buf) - pos,
                        "src_ip": flw["src_ip"],
                        "dst_ip": flw["dst_ip"],
                    })
                    break

    # Anomaly 4: Port scanning / horizontal sweep
    for sip, ports in src_dst_ports.items():
        if len(ports) >= 15 or len(src_dst_hosts[sip]) >= 10:
            anomalies.append({
                "severity": "high",
                "category": "port_scan_sweep",
                "title": f"Scanning / Sweep Activity from {sip}",
                "detail": f"Contacted {len(ports)} distinct port(s) across {len(src_dst_hosts[sip])} host(s) (SYN count={src_syn_cnt[sip]}).",
            })

    # Anomaly 5: DNS DGA / tunneling
    dns_anoms = [d for d in dns_records if d.get("anomaly")]
    for da in dns_anoms[:6]:
        anomalies.append({
            "severity": "high",
            "category": "dns_statistical",
            "title": f"Anomalous DNS Query ({da['qname']})",
            "detail": da["anomaly"],
        })

    # Anomaly 6: SMB2 administrative lateral movement shares & executable transfers
    admin_shares = sorted({s["share_path"] for s in smb_records if s.get("share_path", "").upper().endswith(("\\ADMIN$", "\\C$", "\\IPC$"))})
    if admin_shares:
        anomalies.append({
            "severity": "high",
            "category": "smb_admin_share",
            "title": f"SMB Administrative Share Access ({len(admin_shares)})",
            "detail": ", ".join(admin_shares[:6]),
        })
    exec_smb = [sf["filename"] for sf in smb_files if sf["filename"].lower().endswith((".exe", ".dll", ".ps1", ".bat", ".vbs", ".msi"))]
    if exec_smb:
        anomalies.append({
            "severity": "high",
            "category": "smb_executable_write",
            "title": f"Executable / Script Written Over SMB2 ({len(exec_smb)})",
            "detail": ", ".join(exec_smb[:8]),
        })

    # Anomaly 7: Kerberos RC4-HMAC (etype 23) Kerberoasting/AS-REP Roast & NTLMv1 downgrade
    for ae in auth_events:
        if ae.get("protocol") == "Kerberos" and ae.get("stage") in ("TGS-REP", "AS-REP") and 23 in (ae.get("etypes") or []):
            anomalies.append({
                "severity": "high",
                "category": "kerberos_rc4_ticket",
                "title": f"Kerberos RC4-HMAC (etype=23) {ae['stage']} ({ae.get('username') or ae.get('domain')})",
                "detail": f"Weak RC4 ticket encryption observed ({ae.get('detail', '')}) — potential Kerberoasting / AS-REP Roasting.",
            })
        elif ae.get("ntlm_version") == "NTLMv1":
            anomalies.append({
                "severity": "high",
                "category": "ntlmv1_downgrade",
                "title": f"Legacy NTLMv1 Authentication Observed ({ae.get('domain')}\\{ae.get('username')})",
                "detail": "24-byte NTLMv1 response is trivially crackable / indicates downgrade attack.",
            })

    flow_list.sort(key=lambda x: (-x["bytes_total"], -x["packets"]))

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "format": det["format"] or "PCAP Capture",
        "capture_start": _fmt_ts(first_ts),
        "capture_end": _fmt_ts(last_ts),
        "duration_s": round(max(0.0, last_ts - first_ts), 3),
        "protocols": dict(proto_counts),
        "flows": flow_list[:200],
        "dns": dns_records,
        "http": http_records,
        "tls": tls_records,
        "tls_decrypted": tls_decrypted,
        "smb": smb_records,
        "smb_files": smb_files,
        "auth": auth_events,
        "carved_objects": carved_objects,
        "packets": packets_preview,
        "anomalies": anomalies,
        "summary": {
            "packet_count": total_packets,
            "total_bytes": total_bytes,
            "flow_count": len(flow_list),
            "dns_count": len(dns_records),
            "http_count": len(http_records),
            "tls_count": len(tls_records),
            "tls_decrypted_count": sum(len(d.get("decrypted_records") or []) for d in tls_decrypted),
            "smb_count": len(smb_records),
            "smb_file_count": len(smb_files),
            "auth_count": len(auth_events),
            "carved_count": len(carved_objects),
            "anomaly_count": len(anomalies),
        },
    }


def inspect_pcap_flow(path: str, flow_id: str) -> dict[str, Any]:
    """Reassemble a single TCP/UDP flow's payload (ASCII + Hex) and packet timeline."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"PCAP file not found: {path}")
    stream = bytearray()
    pkts: list[dict[str, Any]] = []
    for idx, ts, lt, raw in _iter_pcap_packets(path):
        parsed = _parse_ip_frame(raw, lt)
        if not parsed:
            continue
        proto = parsed["proto"]
        sip, dip = parsed["src_ip"], parsed["dst_ip"]
        sp, dp = parsed["src_port"], parsed["dst_port"]
        fid = f"{proto}:{sip}:{sp}-{dip}:{dp}" if (sip, sp) <= (dip, dp) else f"{proto}:{dip}:{dp}-{sip}:{sp}"
        if fid != flow_id:
            continue
        pl = parsed["payload"]
        if pl and len(stream) < 65536:
            stream.extend(pl[: 65536 - len(stream)])
        if len(pkts) < 120:
            pkts.append({
                "no": idx,
                "timestamp": _fmt_ts(ts),
                "src": f"{sip}:{sp}",
                "dst": f"{dip}:{dp}",
                "len": len(pl),
                "flags": _fmt_tcp_flags(parsed["tcp_flags"]),
            })
    raw_bytes = bytes(stream)
    ascii_preview = "".join(chr(b) if (0x20 <= b <= 0x7E or b in (9, 10, 13)) else "." for b in raw_bytes[:8192])
    return {
        "flow_id": flow_id,
        "packet_count": len(pkts),
        "payload_bytes": len(raw_bytes),
        "entropy": round(shannon_entropy(raw_bytes[:16384]), 3) if raw_bytes else 0.0,
        "ascii_preview": ascii_preview,
        "hex_head": raw_bytes[:512].hex(),
        "packets": pkts,
    }


def extract_pcap_object(path: str, index: int = 0) -> tuple[str, bytes]:
    """Carve a transferred binary/archive or SMB2 file object from a PCAP stream by index."""
    res = analyze_pcap_file(path)
    objs = res.get("carved_objects", [])
    if index < 0 or index >= len(objs):
        raise ValueError(f"Carved object index {index} out of range (found {len(objs)})")
    obj = objs[index]
    target_fid = obj["flow_id"]
    if obj.get("smb_file_id"):
        target_file_id = obj["smb_file_id"]
        chunks: dict[int, bytes] = {}
        for _idx, _ts, lt, raw in _iter_pcap_packets(path):
            parsed = _parse_ip_frame(raw, lt)
            if not parsed or parsed["proto"] != "TCP" or not parsed["payload"]:
                continue
            smb = _parse_smb2_packet(parsed["payload"])
            if smb and smb.get("write_data") and smb.get("file_id") == target_file_id:
                chunks[int(smb.get("file_offset") or 0)] = smb["write_data"]
        if not chunks:
            raise ValueError(f"No SMB2 write data found for file_id {target_file_id}")
        total_sz = min(max(off + len(b) for off, b in chunks.items()), 8 * 1024 * 1024)
        out = bytearray(total_sz)
        for off, b in sorted(chunks.items()):
            if off < total_sz:
                end = min(total_sz, off + len(b))
                out[off:end] = b[: end - off]
        return obj.get("filename") or f"smb_carved_{index}.{obj['ext']}", bytes(out)

    stream = bytearray()
    for _idx, _ts, lt, raw in _iter_pcap_packets(path):
        parsed = _parse_ip_frame(raw, lt)
        if not parsed:
            continue
        proto = parsed["proto"]
        sip, dip = parsed["src_ip"], parsed["dst_ip"]
        sp, dp = parsed["src_port"], parsed["dst_port"]
        fid = f"{proto}:{sip}:{sp}-{dip}:{dp}" if (sip, sp) <= (dip, dp) else f"{proto}:{dip}:{dp}-{sip}:{sp}"
        if fid == target_fid and parsed["payload"] and len(stream) < 8 * 1024 * 1024:
            stream.extend(parsed["payload"])
    data = bytes(stream[obj["stream_offset"] :])
    out_name = f"pcap_carved_{index}.{obj['ext']}"
    return out_name, data
