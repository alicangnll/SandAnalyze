"""Pure-Python PCAP & PCAPNG Network Forensics Analyzer (Zero External Dependencies).

Strictly structural / protocol-spec / mathematical analysis (zero keyword lists):
- Classic libpcap (LE/BE, microsecond & nanosecond) + PCAPNG (SHB, IDB, EPB, SPB)
- L2 (Ethernet, Raw IP, Linux SLL, BSD Loopback) -> L3 (IPv4 / IPv6) -> L4 (TCP / UDP / ICMP)
- TLS ClientHello parser -> SNI + exact JA3 MD5 fingerprint (with RFC 8701 GREASE filtering)
- DNS RFC 1035 parser (label pointer decompression, QNAME, QTYPE, high-entropy tunneling math)
- Cleartext HTTP request/response parser + binary payload transfer detection (MZ / ELF)
- Flow aggregation & mathematical C2 beaconing periodicity detector (inter-arrival CV)
"""

from __future__ import annotations

import datetime
import hashlib
import math
import os
import socket
import struct
from collections import Counter, defaultdict
from typing import Any

# RFC 8701 GREASE values excluded from JA3 calculation
_GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

_DNS_QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def is_pcap_magic(head: bytes) -> bool:
    if len(head) < 4:
        return False
    m = head[:4]
    return m in (
        b"\xd4\xc3\xb2\xa1",  # pcap LE us
        b"\xa1\xb2\xc3\xd4",  # pcap BE us
        b"\x4d\x3c\xb2\xa1",  # pcap LE ns
        b"\xa1\xb2\x3c\x4d",  # pcap BE ns
        b"\x0a\x0d\x0d\x0a",  # pcapng SHB
    )


def detect_pcap_file(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect classic libpcap or PCAPNG capture files by magic bytes."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(16)
        except OSError:
            head = b""
    ok = is_pcap_magic(head)
    fmt = "PCAPNG" if head[:4] == b"\x0a\x0d\x0d\x0a" else ("PCAP" if ok else "")
    return {"is_pcap": ok, "format": fmt}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _iter_pcap_packets(data: bytes, max_packets: int = 50000):
    """Yield (timestamp_sec: float, link_type: int, pkt_bytes: bytes) from PCAP or PCAPNG."""
    if len(data) < 24:
        return
    m = data[:4]

    # Classic libpcap
    if m in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        is_ns = m in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        _mag, _vmaj, _vmin, _tz, _sig, _snap, link_type = struct.unpack_from(endian + "IHHiIII", data, 0)
        off = 24
        cnt = 0
        while off + 16 <= len(data) and cnt < max_packets:
            ts_sec, ts_sub, incl_len, _orig_len = struct.unpack_from(endian + "IIII", data, off)
            off += 16
            if incl_len > 262144 or off + incl_len > len(data):
                break
            ts = ts_sec + (ts_sub / (1e9 if is_ns else 1e6))
            yield ts, link_type, data[off:off + incl_len]
            off += incl_len
            cnt += 1
        return

    # PCAPNG
    if m == b"\x0a\x0d\x0d\x0a":
        endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        off = 0
        ifaces: list[tuple[int, float]] = []
        cnt = 0
        while off + 12 <= len(data) and cnt < max_packets:
            btype, blen = struct.unpack_from(endian + "II", data, off)
            if blen < 12 or off + blen > len(data):
                break
            body = data[off + 8:off + blen - 4]
            if btype == 0x00000001 and len(body) >= 8:  # IDB
                link_type = struct.unpack_from(endian + "H", body, 0)[0]
                ifaces.append((link_type, 1e-6))
            elif btype == 0x00000006 and len(body) >= 20:  # EPB
                iface_id, ts_hi, ts_lo, cap_len, _orig = struct.unpack_from(endian + "IIIII", body, 0)
                link_type, ts_unit = ifaces[iface_id] if iface_id < len(ifaces) else (1, 1e-6)
                ts = ((ts_hi << 32) | ts_lo) * ts_unit
                pkt = body[20:20 + cap_len]
                yield ts, link_type, pkt
                cnt += 1
            elif btype == 0x00000003 and len(body) >= 4:  # Simple Packet Block
                link_type = ifaces[0][0] if ifaces else 1
                yield 0.0, link_type, body[4:]
                cnt += 1
            off += blen


def _parse_l3(link_type: int, pkt: bytes) -> tuple[int, bytes] | None:
    """Return (ethertype, l3_payload) from L2 frame."""
    if link_type == 1:  # Ethernet
        if len(pkt) < 14:
            return None
        etype = struct.unpack_from(">H", pkt, 12)[0]
        off = 14
        if etype == 0x8100 and len(pkt) >= 18:  # 802.1Q VLAN
            etype = struct.unpack_from(">H", pkt, 16)[0]
            off = 18
        return etype, pkt[off:]
    if link_type in (101, 12):  # Raw IP
        if not pkt:
            return None
        ver = pkt[0] >> 4
        return (0x0800 if ver == 4 else 0x86DD), pkt
    if link_type == 113:  # Linux SLL
        if len(pkt) < 16:
            return None
        return struct.unpack_from(">H", pkt, 14)[0], pkt[16:]
    if link_type == 0:  # BSD Loopback
        if len(pkt) < 4:
            return None
        fam = struct.unpack_from("<I", pkt, 0)[0]
        return (0x0800 if fam == 2 else 0x86DD), pkt[4:]
    return None


def _parse_dns_name(buf: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    if depth > 8 or off >= len(buf):
        return "", off
    labels = []
    jumped = False
    orig_off = off
    while off < len(buf):
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if (ln & 0xC0) == 0xC0:
            if off + 1 >= len(buf):
                break
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            sub, _ = _parse_dns_name(buf, ptr, depth + 1)
            if sub:
                labels.append(sub)
            off += 2
            jumped = True
            break
        off += 1
        if off + ln > len(buf):
            break
        labels.append(buf[off:off + ln].decode("ascii", errors="replace"))
        off += ln
    return ".".join(labels), (orig_off + 2 if jumped else off)


def _parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Parse TLS ClientHello -> SNI + exact JA3 MD5 fingerprint."""
    if len(payload) < 45 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        client_ver = struct.unpack_from(">H", payload, 9)[0]
        pos = 43  # skip record(5) + hs(4) + ver(2) + random(32)
        if pos >= len(payload):
            return None
        sid_len = payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(payload):
            return None
        cs_len = struct.unpack_from(">H", payload, pos)[0]
        pos += 2
        if pos + cs_len > len(payload):
            return None
        ciphers = [
            str(c) for (c,) in struct.iter_unpack(">H", payload[pos:pos + cs_len])
            if c not in _GREASE_VALUES
        ]
        pos += cs_len
        if pos >= len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        exts: list[str] = []
        curves: list[str] = []
        ec_fmts: list[str] = []
        sni = ""
        if pos + 2 <= len(payload):
            ext_total = struct.unpack_from(">H", payload, pos)[0]
            pos += 2
            end_ext = min(len(payload), pos + ext_total)
            while pos + 4 <= end_ext:
                etype, elen = struct.unpack_from(">HH", payload, pos)
                pos += 4
                edata = payload[pos:pos + elen]
                pos += elen
                if etype in _GREASE_VALUES:
                    continue
                exts.append(str(etype))
                if etype == 0x0000 and len(edata) >= 5:  # SNI
                    nlen = struct.unpack_from(">H", edata, 3)[0]
                    sni = edata[5:5 + nlen].decode("ascii", errors="replace")
                elif etype == 0x000A and len(edata) >= 2:  # supported_groups
                    glen = struct.unpack_from(">H", edata, 0)[0]
                    for (g,) in struct.iter_unpack(">H", edata[2:2 + glen]):
                        if g not in _GREASE_VALUES:
                            curves.append(str(g))
                elif etype == 0x000B and len(edata) >= 1:  # ec_point_formats
                    flen = edata[0]
                    ec_fmts = [str(b) for b in edata[1:1 + flen]]

        ja3_str = f"{client_ver},{'-'.join(ciphers)},{'-'.join(exts)},{'-'.join(curves)},{'-'.join(ec_fmts)}"
        ja3_md5 = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        return {
            "tls_version": f"0x{client_ver:04x}",
            "sni": sni,
            "ja3": ja3_md5,
            "ja3_raw": ja3_str[:220],
        }
    except Exception:
        return None


def analyze_pcap_file(path: str, max_packets: int = 50000) -> dict[str, Any]:
    """Analyze a PCAP/PCAPNG file and return flows, DNS, HTTP, TLS/JA3, and structural anomalies."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(min(size, 64 * 1024 * 1024))

    fmt = "PCAPNG" if data[:4] == b"\x0a\x0d\x0d\x0a" else "PCAP"
    proto_counts: Counter[str] = Counter()
    flows: dict[tuple[str, int, str, int, str], dict[str, Any]] = {}
    dns_records: list[dict[str, Any]] = []
    http_records: list[dict[str, Any]] = []
    tls_records: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    seen_anom: set[str] = set()

    def _add_anom(sev: str, title: str, detail: str) -> None:
        key = f"{title}|{detail[:60]}"
        if key not in seen_anom and len(anomalies) < 80:
            seen_anom.add(key)
            anomalies.append({"severity": sev, "title": title, "detail": detail})

    pkt_count = 0
    total_bytes = 0
    first_ts = 0.0
    last_ts = 0.0

    for ts, link_type, pkt in _iter_pcap_packets(data, max_packets=max_packets):
        pkt_count += 1
        total_bytes += len(pkt)
        if ts > 0:
            if first_ts == 0.0 or ts < first_ts:
                first_ts = ts
            if ts > last_ts:
                last_ts = ts

        l3 = _parse_l3(link_type, pkt)
        if not l3:
            proto_counts["OTHER"] += 1
            continue
        etype, l3b = l3
        src_ip = dst_ip = ""
        l4_proto = 0
        l4b = b""

        if etype == 0x0800 and len(l3b) >= 20:  # IPv4
            ihl = (l3b[0] & 0x0F) * 4
            tot_len = struct.unpack_from(">H", l3b, 2)[0]
            l4_proto = l3b[9]
            src_ip = socket.inet_ntop(socket.AF_INET, l3b[12:16])
            dst_ip = socket.inet_ntop(socket.AF_INET, l3b[16:20])
            l4b = l3b[ihl:tot_len] if tot_len >= ihl else l3b[ihl:]
        elif etype == 0x86DD and len(l3b) >= 40:  # IPv6
            l4_proto = l3b[6]
            src_ip = socket.inet_ntop(socket.AF_INET6, l3b[8:24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, l3b[24:40])
            l4b = l3b[40:]
        elif etype == 0x0806:
            proto_counts["ARP"] += 1
            continue
        else:
            proto_counts["OTHER"] += 1
            continue

        sport = dport = 0
        app_payload = b""
        p_name = "OTHER"
        tcp_flags = 0

        if l4_proto == 6 and len(l4b) >= 20:  # TCP
            p_name = "TCP"
            sport, dport = struct.unpack_from(">HH", l4b, 0)
            doff = (l4b[12] >> 4) * 4
            tcp_flags = l4b[13]
            app_payload = l4b[doff:] if doff <= len(l4b) else b""
        elif l4_proto == 17 and len(l4b) >= 8:  # UDP
            p_name = "UDP"
            sport, dport = struct.unpack_from(">HH", l4b, 0)
            app_payload = l4b[8:]
        elif l4_proto in (1, 58):
            p_name = "ICMP"
        proto_counts[p_name] += 1

        if p_name in ("TCP", "UDP"):
            fkey = (src_ip, sport, dst_ip, dport, p_name)
            fl = flows.get(fkey)
            if fl is None:
                fl = {
                    "src_ip": src_ip, "src_port": sport, "dst_ip": dst_ip, "dst_port": dport,
                    "proto": p_name, "packets": 0, "bytes": 0, "first_ts": ts, "last_ts": ts,
                    "timestamps": [], "syn": 0, "rst": 0,
                }
                flows[fkey] = fl
            fl["packets"] += 1
            fl["bytes"] += len(pkt)
            if ts > 0:
                fl["last_ts"] = max(fl["last_ts"], ts)
                if len(fl["timestamps"]) < 200:
                    fl["timestamps"].append(ts)
            if tcp_flags & 0x02:
                fl["syn"] += 1
            if tcp_flags & 0x04:
                fl["rst"] += 1

        # L7: DNS
        if p_name == "UDP" and (dport == 53 or sport == 53) and len(app_payload) >= 12 and len(dns_records) < 300:
            flags = struct.unpack_from(">H", app_payload, 2)[0]
            qdcount = struct.unpack_from(">H", app_payload, 4)[0]
            is_resp = bool(flags & 0x8000)
            rcode = flags & 0x000F
            if qdcount >= 1:
                qname, qoff = _parse_dns_name(app_payload, 12)
                qtype = struct.unpack_from(">H", app_payload, qoff)[0] if qoff + 2 <= len(app_payload) else 0
                if qname:
                    ent = round(_shannon_entropy(qname.split(".")[0]), 2)
                    dns_records.append({
                        "ts": _fmt_ts(ts), "src": src_ip, "dst": dst_ip,
                        "kind": "RESP" if is_resp else "QUERY",
                        "qname": qname, "qtype": _DNS_QTYPES.get(qtype, str(qtype)),
                        "rcode": rcode, "label_entropy": ent,
                    })
                    first_lbl = qname.split(".")[0]
                    if len(first_lbl) >= 24 and ent >= 3.85:
                        _add_anom("high", "High-Entropy DNS Subdomain (Possible Tunneling)", f"{qname} (label len={len(first_lbl)}, entropy={ent})")

        # L7: TLS ClientHello -> SNI + JA3
        if p_name == "TCP" and app_payload and app_payload[0] == 0x16 and len(tls_records) < 250:
            th = _parse_tls_client_hello(app_payload)
            if th:
                th.update({"ts": _fmt_ts(ts), "src": src_ip, "dst": dst_ip, "dst_port": dport})
                tls_records.append(th)
                if dport not in (443, 8443, 993, 995, 465, 636, 990):
                    _add_anom("medium", "TLS Handshake on Non-Standard Port", f"{src_ip} -> {dst_ip}:{dport} SNI={th['sni'] or '—'} JA3={th['ja3']}")

        # L7: Cleartext HTTP
        if p_name == "TCP" and app_payload and len(http_records) < 250:
            if any(app_payload.startswith(m) for m in _HTTP_METHODS):
                head_txt = app_payload[:1024].decode("latin-1", errors="replace")
                lines = head_txt.split("\r\n")
                req_line = lines[0].split(" ")
                method = req_line[0]
                uri = req_line[1] if len(req_line) > 1 else "/"
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                http_records.append({
                    "ts": _fmt_ts(ts), "src": src_ip, "dst": dst_ip, "dst_port": dport,
                    "method": method, "host": hdrs.get("host", dst_ip),
                    "uri": uri[:180], "user_agent": hdrs.get("user-agent", "")[:140],
                })
            elif app_payload.startswith(b"HTTP/1."):
                sep = app_payload.find(b"\r\n\r\n")
                if sep > 0:
                    body = app_payload[sep + 4:]
                    if body.startswith(b"MZ") or body.startswith(b"\x7fELF"):
                        _add_anom("high", "Cleartext Executable Transfer over HTTP", f"{src_ip}:{sport} -> {dst_ip}:{dport} ({'PE/MZ' if body.startswith(b'MZ') else 'ELF'} magic in HTTP body)")

    # Mathematical C2 beaconing check (low inter-arrival CV on repeated flows)
    flow_list = []
    for fl in flows.values():
        ts_arr = sorted(fl.pop("timestamps"))
        beacon_cv = None
        if len(ts_arr) >= 5:
            deltas = [ts_arr[i + 1] - ts_arr[i] for i in range(len(ts_arr) - 1) if ts_arr[i + 1] > ts_arr[i]]
            if len(deltas) >= 4:
                mean_d = sum(deltas) / len(deltas)
                if mean_d >= 1.0:
                    var = sum((d - mean_d) ** 2 for d in deltas) / len(deltas)
                    cv = math.sqrt(var) / mean_d
                    beacon_cv = round(cv, 3)
                    if cv <= 0.15:
                        _add_anom("high", "Periodic Beaconing Interval Detected", f"{fl['src_ip']} -> {fl['dst_ip']}:{fl['dst_port']} ({len(ts_arr)} pkts, mean={mean_d:.2f}s, CV={cv:.3f})")
        fl["beacon_cv"] = beacon_cv
        fl["duration_sec"] = round(max(0.0, fl["last_ts"] - fl["first_ts"]), 3)
        fl["first_utc"] = _fmt_ts(fl["first_ts"])
        flow_list.append(fl)

    flow_list.sort(key=lambda x: x["bytes"], reverse=True)

    return {
        "format": fmt,
        "summary": {
            "packet_count": pkt_count,
            "total_bytes": total_bytes,
            "flow_count": len(flow_list),
            "dns_count": len(dns_records),
            "http_count": len(http_records),
            "tls_count": len(tls_records),
            "anomaly_count": len(anomalies),
            "duration_sec": round(max(0.0, last_ts - first_ts), 3) if first_ts else 0.0,
            "protocols": dict(proto_counts),
        },
        "flows": flow_list[:200],
        "tls": tls_records,
        "dns": dns_records,
        "http": http_records,
        "anomalies": anomalies,
    }


def _fmt_ts(ts: float) -> str:
    if not ts or ts <= 0:
        return "—"
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except Exception:
        return "—"
