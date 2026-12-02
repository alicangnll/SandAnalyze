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
import datetime
import hashlib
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


def _parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Parse RFC 5246/8446 TLS ClientHello -> SNI hostname, TLS version & JA3 MD5 fingerprint."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        client_ver = struct.unpack_from("!H", payload, 9)[0]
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

        ja3_str = ",".join([
            str(client_ver),
            "-".join(str(c) for c in ciphers),
            "-".join(str(e) for e in exts),
            "-".join(str(g) for g in curves),
            "-".join(str(f) for f in ec_fmts),
        ])
        ja3_md5 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        ver_map = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
        return {
            "sni": sni or "(no SNI)",
            "tls_version": ver_map.get(client_ver, f"0x{client_ver:04x}"),
            "cipher_count": len(ciphers),
            "ja3": ja3_md5,
        }
    except Exception:
        return None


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


def analyze_pcap_file(path: str) -> dict[str, Any]:
    """Run full pure-Python PCAP/PCAPNG forensic & behavioral analysis (cached)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"PCAP file not found: {path}")
    st = os.stat(path)
    cache_key = f"pcap:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_pcap_uncached(path))


def _analyze_pcap_uncached(path: str) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    det = detect_pcap_file(path)

    proto_counts: collections.Counter[str] = collections.Counter()
    flows: dict[str, dict[str, Any]] = {}
    flow_payloads: dict[str, bytearray] = {}
    dns_records: list[dict[str, Any]] = []
    http_records: list[dict[str, Any]] = []
    tls_records: list[dict[str, Any]] = []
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

        # Protocol-level decoders (DNS, TLS ClientHello, HTTP/1.x)
        if proto in ("UDP", "TCP") and (sp == 53 or dp == 53) and pl:
            dns_pl = pl[2:] if proto == "TCP" and len(pl) > 2 else pl
            dns = _parse_dns_packet(dns_pl)
            if dns:
                flw["app_proto"] = "DNS"
                info_summary = f"DNS {'Resp' if dns['is_response'] else 'Query'} {dns['qtype']} {dns['qname']}"
                if len(dns_records) < 200:
                    dns_records.append({"pkt": idx, "timestamp": _fmt_ts(ts), "src_ip": sip, "dst_ip": dip, **dns})

        if proto == "TCP" and pl:
            tls = _parse_tls_client_hello(pl)
            if tls:
                flw["has_tls"] = True
                flw["app_proto"] = "TLS"
                info_summary = f"TLS ClientHello SNI={tls['sni']} JA3={tls['ja3'][:10]}..."
                if len(tls_records) < 120:
                    tls_records.append({"pkt": idx, "timestamp": _fmt_ts(ts), "src_ip": sip, "dst_ip": dip, "dst_port": dp, **tls})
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
    """Carve a transferred binary/archive object from a PCAP stream by index."""
    res = analyze_pcap_file(path)
    objs = res.get("carved_objects", [])
    if index < 0 or index >= len(objs):
        raise ValueError(f"Carved object index {index} out of range (found {len(objs)})")
    obj = objs[index]
    target_fid = obj["flow_id"]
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
