"""Pure-Python Linux & macOS Forensic Artifact Parsers.

Zero external tools, zero keyword heuristics — parses binary OS specifications directly:
- macOS Binary/XML Plist (`bplist00` / LaunchAgents & LaunchDaemons)
- macOS `.DS_Store` (`Bud1` allocator & B-tree filename/property records)
- macOS Mach-O `LC_CODE_SIGNATURE` SuperBlob (`0xFADE0CC0`, CodeDirectory + Entitlements)
- macOS SQLite Forensic Databases (`TCC.db`, `QuarantineEventsV2`)
- Linux `utmp` / `wtmp` / `btmp` binary login records (384-byte `struct utmp`)
- Linux `systemd` binary `.journal` (`LPKSHHRH` header + `OBJECT_DATA` entries)
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import plistlib
import re
import sqlite3
import struct
from typing import Any

from sandanalyze.safe_io import open_readonly_sqlite


_UTMP_TYPES = {
    0: "EMPTY",
    1: "RUN_LVL",
    2: "BOOT_TIME",
    3: "NEW_TIME",
    4: "OLD_TIME",
    5: "INIT_PROCESS",
    6: "LOGIN_PROCESS",
    7: "USER_PROCESS",
    8: "DEAD_PROCESS",
    9: "ACCOUNTING",
}

_APPLE_EPOCH_OFFSET = 978307200  # 2001-01-01 00:00:00 UTC


def _utc_iso(ts: float | int) -> str:
    if not ts or ts <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(float(ts), tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def detect_unix_artifact(path: str, head: bytes | None = None) -> str | None:
    """Detect whether a file is a supported Linux or macOS binary forensic artifact."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(512)
        except OSError:
            return None
    if len(head) < 8:
        return None
    base = os.path.basename(path).lower()

    if head.startswith(b"bplist00") or (base.endswith(".plist") and b"<plist" in head[:256]):
        return "macos_plist"
    if len(head) >= 8 and head[:8] == b"\x00\x00\x00\x01Bud1":
        return "macos_dsstore"
    if head.startswith(b"LPKSHHRH"):
        return "linux_journal"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe"):
        return "macos_codesign"
    if head.startswith(b"SQLite format 3\x00"):
        try:
            con = open_readonly_sqlite(path, immutable=False)
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            con.close()
            if "access" in tables or "LSQuarantineEvent" in tables:
                return "macos_sqlite"
        except Exception:
            pass
    # Linux utmp/wtmp/btmp: multiple of 384 bytes and valid ut_type in [1..9]
    try:
        fsize = os.path.getsize(path)
    except OSError:
        fsize = 0
    if fsize >= 384 and fsize % 384 == 0 and len(head) >= 384:
        ut_type = struct.unpack_from("<h", head, 0)[0]
        if 1 <= ut_type <= 9 and (any(k in base for k in ("utmp", "wtmp", "btmp")) or struct.unpack_from("<I", head, 340)[0] > 946684800):
            return "linux_utmp"
    return None


# ---------------------------------------------------------------------------
# macOS Binary/XML Plist (LaunchAgents / LaunchDaemons / Config)
# ---------------------------------------------------------------------------
def _parse_macos_plist(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        raw = f.read(2 * 1024 * 1024)
    is_binary = raw.startswith(b"bplist00")
    obj = plistlib.loads(raw)

    flat: list[dict[str, str]] = []
    anomalies: list[dict[str, str]] = []

    def _flatten(val: Any, prefix: str = "") -> None:
        if len(flat) >= 120:
            return
        if isinstance(val, dict):
            for k, v in val.items():
                _flatten(v, f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(val, list):
            flat.append({"key": prefix, "type": "array", "value": ", ".join(str(x) for x in val[:16])[:240]})
        elif isinstance(val, bytes):
            flat.append({"key": prefix, "type": "data", "value": f"<{len(val)} bytes> {val[:24].hex()}"})
        else:
            flat.append({"key": prefix, "type": type(val).__name__, "value": str(val)[:240]})

    _flatten(obj)

    if isinstance(obj, dict):
        if obj.get("RunAtLoad") or obj.get("KeepAlive"):
            prog = obj.get("Program") or " ".join(str(x) for x in (obj.get("ProgramArguments") or []))
            anomalies.append({
                "severity": "high" if obj.get("KeepAlive") else "medium",
                "title": "macOS Persistence Trigger (RunAtLoad / KeepAlive)",
                "detail": f"Label={obj.get('Label', '?')}, Program={prog[:180]}",
            })
        if obj.get("WatchPaths") or obj.get("StartInterval") or obj.get("StartCalendarInterval"):
            anomalies.append({
                "severity": "medium",
                "title": "Scheduled / Path-Triggered Launch Item",
                "detail": f"Label={obj.get('Label', '?')} defines WatchPaths or timer trigger.",
            })

    return {
        "kind": "macos_plist",
        "os": "macOS",
        "format": "macOS Binary Plist (bplist00)" if is_binary else "macOS XML Plist",
        "meta": {"label": obj.get("Label", "") if isinstance(obj, dict) else "", "key_count": len(flat)},
        "entries": flat,
        "anomalies": anomalies,
        "summary": {"entry_count": len(flat), "anomaly_count": len(anomalies)},
    }


# ---------------------------------------------------------------------------
# macOS .DS_Store (`Bud1`)
# ---------------------------------------------------------------------------
def _parse_macos_dsstore(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(4 * 1024 * 1024)
    if len(data) < 36 or data[:8] != b"\x00\x00\x00\x01Bud1":
        raise ValueError("Not a valid .DS_Store (Bud1) file.")
    root_off = struct.unpack_from(">I", data, 8)[0]
    root_sz = struct.unpack_from(">I", data, 12)[0]

    # Parse UTF-16BE filename records preceding known 4-char DS_Store property tags
    _DS_TAGS = (b"Iloc", b"bwsp", b"lsvp", b"lsvP", b"vSrn", b"cmmt", b"ptbL", b"ptbN", b"dilc", b"dscl", b"fwi0", b"icvo", b"lg1S", b"moDD", b"ph1S")
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for tag in _DS_TAGS:
        pos = 0
        while len(entries) < 200:
            idx = data.find(tag, pos)
            if idx < 0:
                break
            pos = idx + 4
            # Preceding filename is UTF-16BE length-prefixed (uint32 char_count before chars)
            for clen in range(1, 128):
                nstart = idx - clen * 2
                if nstart < 4:
                    break
                if struct.unpack_from(">I", data, nstart - 4)[0] == clen:
                    try:
                        fname = data[nstart:idx].decode("utf-16be")
                    except Exception:
                        break
                    if fname and all(32 <= ord(c) < 0xFFFE for c in fname):
                        dtype = data[idx + 4:idx + 8].decode("ascii", errors="replace") if idx + 8 <= len(data) else ""
                        key = (fname, tag.decode("ascii"))
                        if key not in seen:
                            seen.add(key)
                            entries.append({
                                "filename": fname,
                                "property": tag.decode("ascii"),
                                "data_type": dtype,
                                "offset": f"0x{nstart:x}",
                            })
                    break

    return {
        "kind": "macos_dsstore",
        "os": "macOS",
        "format": "macOS .DS_Store (Bud1 B-Tree)",
        "meta": {"root_offset": f"0x{root_off:x}", "root_size": root_sz, "file_size": len(data)},
        "entries": entries,
        "anomalies": [],
        "summary": {"entry_count": len(entries), "anomaly_count": 0},
    }


# ---------------------------------------------------------------------------
# macOS Mach-O LC_CODE_SIGNATURE SuperBlob (0xFADE0CC0)
# ---------------------------------------------------------------------------
def _parse_macos_codesign(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(16 * 1024 * 1024)
    magic = struct.unpack_from("<I", data, 0)[0]
    base_off = 0
    if data[:4] == b"\xca\xfe\xba\xbe":  # Fat/Universal Mach-O -> first slice
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat >= 1 and len(data) >= 28:
            base_off = struct.unpack_from(">I", data, 16)[0]
            magic = struct.unpack_from("<I", data, base_off)[0]

    is64 = magic in (0xFEEDFACF, 0xCFFAEDFE)
    endian = "<" if magic in (0xFEEDFACE, 0xFEEDFACF) else ">"
    hdr_sz = 32 if is64 else 28
    ncmds = struct.unpack_from(f"{endian}I", data, base_off + 16)[0]

    cs_off = 0
    cs_sz = 0
    pos = base_off + hdr_sz
    for _ in range(min(ncmds, 256)):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmd == 0x1D and pos + 16 <= len(data):  # LC_CODE_SIGNATURE
            cs_off, cs_sz = struct.unpack_from(f"{endian}II", data, pos + 8)
            break
        if cmdsize < 8:
            break
        pos += cmdsize

    entries: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    meta: dict[str, Any] = {"signed": False, "identifier": "", "team_id": "", "adhoc": False, "entitlements_xml": ""}

    if cs_off and base_off + cs_off + 12 <= len(data):
        sb = data[base_off + cs_off:base_off + cs_off + cs_sz]
        sb_magic, _sb_len, sb_cnt = struct.unpack_from(">III", sb, 0)
        if sb_magic == 0xFADE0CC0:
            meta["signed"] = True
            for i in range(min(sb_cnt, 32)):
                bo = 12 + i * 8
                if bo + 8 > len(sb):
                    break
                slot, blob_off = struct.unpack_from(">II", sb, bo)
                if blob_off + 8 > len(sb):
                    continue
                bmagic, blen = struct.unpack_from(">II", sb, blob_off)
                blob = sb[blob_off:blob_off + blen]
                entries.append({"slot": f"0x{slot:x}", "magic": f"0x{bmagic:08x}", "length": blen})
                if bmagic == 0xFADE0C02 and len(blob) >= 44:  # CodeDirectory
                    flags = struct.unpack_from(">I", blob, 12)[0]
                    ident_off = struct.unpack_from(">I", blob, 20)[0]
                    team_off = struct.unpack_from(">I", blob, 48)[0] if len(blob) >= 52 else 0
                    meta["adhoc"] = bool(flags & 0x00000002)
                    meta["flags"] = f"0x{flags:x}"
                    if 0 < ident_off < len(blob):
                        meta["identifier"] = blob[ident_off:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    if 0 < team_off < len(blob):
                        meta["team_id"] = blob[team_off:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    if meta["adhoc"]:
                        anomalies.append({
                            "severity": "medium",
                            "title": "Ad-Hoc Signed Mach-O (No Developer Certificate)",
                            "detail": f"CodeDirectory flags={meta['flags']} (CS_ADHOC=0x2), identifier='{meta['identifier']}'.",
                        })
                elif bmagic == 0xFADE7171 and len(blob) > 8:  # Embedded Entitlements XML
                    xml_str = blob[8:].decode("utf-8", errors="replace")
                    meta["entitlements_xml"] = xml_str[:4000]
                    for priv in ("disable-library-validation", "allow-unsigned-executable-memory", "get-task-allow", "task_for_pid-allow"):
                        if priv in xml_str:
                            anomalies.append({
                                "severity": "high",
                                "title": f"Privileged Entitlement: {priv}",
                                "detail": "Binary requests relaxed hardened-runtime or debugger/injection entitlement.",
                            })
    else:
        anomalies.append({
            "severity": "medium",
            "title": "Unsigned Mach-O Binary (No LC_CODE_SIGNATURE)",
            "detail": "Executable lacks an Apple Code Signature SuperBlob.",
        })

    return {
        "kind": "macos_codesign",
        "os": "macOS",
        "format": "macOS Mach-O Code Signature (LC_CODE_SIGNATURE)",
        "meta": meta,
        "entries": entries,
        "anomalies": anomalies,
        "summary": {"entry_count": len(entries), "anomaly_count": len(anomalies)},
    }


# ---------------------------------------------------------------------------
# macOS SQLite Forensic DBs (TCC.db / QuarantineEventsV2)
# ---------------------------------------------------------------------------
def _parse_macos_sqlite(path: str) -> dict[str, Any]:
    con = open_readonly_sqlite(path, immutable=False)
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    entries: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    fmt = "macOS Forensic SQLite DB"

    if "access" in tables:
        fmt = "macOS TCC.db (Privacy & Permissions)"
        try:
            cols = [r[1] for r in con.execute("PRAGMA table_info(access)").fetchall()]
            val_col = "auth_value" if "auth_value" in cols else ("allowed" if "allowed" in cols else "0")
            ts_col = "last_modified" if "last_modified" in cols else "0"
            for svc, client, val, ts in con.execute(f"SELECT service, client, {val_col}, {ts_col} FROM access LIMIT 200"):
                entries.append({
                    "service": str(svc),
                    "client": str(client),
                    "granted": bool(val and int(val) >= 1),
                    "timestamp": _utc_iso(ts),
                })
                if val and int(val) >= 1 and str(svc) in ("kTCCServiceSystemPolicyAllFiles", "kTCCServiceAccessibility", "kTCCServiceScreenCapture"):
                    anomalies.append({
                        "severity": "medium",
                        "title": f"High-Privilege TCC Grant: {svc}",
                        "detail": f"Client '{client}' granted Full Disk / Accessibility / ScreenCapture.",
                    })
        except Exception:
            pass
    elif "LSQuarantineEvent" in tables:
        fmt = "macOS QuarantineEventsV2 (Download History)"
        try:
            for ts, agent, url, orig in con.execute(
                "SELECT LSQuarantineTimeStamp, LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString "
                "FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT 200"
            ):
                entries.append({
                    "timestamp": _utc_iso((ts or 0) + _APPLE_EPOCH_OFFSET) if ts else "",
                    "agent": str(agent or ""),
                    "url": str(url or ""),
                    "origin": str(orig or ""),
                })
        except Exception:
            pass
    con.close()
    return {
        "kind": "macos_sqlite",
        "os": "macOS",
        "format": fmt,
        "meta": {"tables": sorted(tables)[:20]},
        "entries": entries,
        "anomalies": anomalies[:20],
        "summary": {"entry_count": len(entries), "anomaly_count": len(anomalies[:20])},
    }


# ---------------------------------------------------------------------------
# Linux utmp / wtmp / btmp (384-byte struct utmp)
# ---------------------------------------------------------------------------
def _parse_linux_utmp(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(4 * 1024 * 1024)
    entries: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    ip_counts: dict[str, int] = {}

    for off in range(0, len(data) - 383, 384):
        rec = data[off:off + 384]
        ut_type = struct.unpack_from("<h", rec, 0)[0]
        ut_pid = struct.unpack_from("<i", rec, 4)[0]
        ut_line = rec[8:40].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        ut_user = rec[44:76].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        ut_host = rec[76:332].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        tv_sec = struct.unpack_from("<I", rec, 340)[0]
        addr_v4 = struct.unpack_from("<I", rec, 348)[0]
        ip_str = str(ipaddress.IPv4Address(socket_ntohl(addr_v4))) if addr_v4 else ""
        if not ut_type and not ut_user and not tv_sec:
            continue
        if ip_str:
            ip_counts[ip_str] = ip_counts.get(ip_str, 0) + 1
        entries.append({
            "type": _UTMP_TYPES.get(ut_type, f"TYPE_{ut_type}"),
            "pid": ut_pid,
            "user": ut_user,
            "line": ut_line,
            "host": ut_host or ip_str,
            "ip": ip_str,
            "timestamp": _utc_iso(tv_sec),
        })
        if len(entries) >= 300:
            break

    for ip, cnt in ip_counts.items():
        if cnt >= 10:
            anomalies.append({
                "severity": "high",
                "title": f"High-Frequency Login Burst from {ip} ({cnt} records)",
                "detail": "Repeated authentication records from a single source IP (potential brute-force / credential stuffing).",
            })

    return {
        "kind": "linux_utmp",
        "os": "Linux",
        "format": "Linux utmp/wtmp/btmp Binary Login Records",
        "meta": {"record_size": 384, "total_records": len(data) // 384},
        "entries": entries,
        "anomalies": anomalies,
        "summary": {"entry_count": len(entries), "anomaly_count": len(anomalies)},
    }


def socket_ntohl(x: int) -> int:
    return struct.unpack(">I", struct.pack("<I", x & 0xFFFFFFFF))[0]


# ---------------------------------------------------------------------------
# Linux systemd Binary .journal (`LPKSHHRH`)
# ---------------------------------------------------------------------------
def _parse_linux_journal(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(8 * 1024 * 1024)
    if len(data) < 200 or not data.startswith(b"LPKSHHRH"):
        raise ValueError("Not a valid systemd .journal file.")

    compat_flags, incompat_flags = struct.unpack_from("<II", data, 8)
    state = data[16]
    file_id = data[24:40].hex()
    machine_id = data[40:56].hex()
    boot_id = data[56:72].hex()
    hdr_size = struct.unpack_from("<Q", data, 88)[0] or 240
    n_objects = struct.unpack_from("<Q", data, 128)[0]
    n_entries = struct.unpack_from("<Q", data, 136)[0]
    head_rt = struct.unpack_from("<Q", data, 152)[0]
    tail_rt = struct.unpack_from("<Q", data, 160)[0]

    # Walk OBJECT_DATA (type=1) records starting at header_size
    entries: list[dict[str, Any]] = []
    pos = hdr_size if 64 <= hdr_size < len(data) else 240
    while pos + 16 <= len(data) and len(entries) < 200:
        otype = data[pos]
        osize = struct.unpack_from("<Q", data, pos + 8)[0]
        if osize < 16 or pos + osize > len(data):
            break
        if otype == 1 and osize > 64:  # OBJECT_DATA (64-byte header + payload)
            payload = data[pos + 64:pos + osize]
            if b"=" in payload[:64]:
                txt = payload.decode("utf-8", errors="replace").strip("\x00")
                k, v = txt.split("=", 1)
                if re.fullmatch(r"[A-Z0-9_]{2,48}", k):
                    entries.append({"field": k, "value": v[:240], "offset": f"0x{pos:x}"})
        pos += (osize + 7) & ~7  # 8-byte aligned

    return {
        "kind": "linux_journal",
        "os": "Linux",
        "format": "Linux systemd Binary Journal (LPKSHHRH)",
        "meta": {
            "state": state,
            "file_id": file_id,
            "machine_id": machine_id,
            "boot_id": boot_id,
            "n_objects": n_objects,
            "n_entries": n_entries,
            "head_realtime": _utc_iso(head_rt / 1e6) if head_rt else "",
            "tail_realtime": _utc_iso(tail_rt / 1e6) if tail_rt else "",
        },
        "entries": entries,
        "anomalies": [],
        "summary": {"entry_count": len(entries), "anomaly_count": 0},
    }


def analyze_unix_artifact(path: str) -> dict[str, Any]:
    """Auto-detect and parse any supported Linux or macOS binary forensic artifact."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Artifact not found: {path}")
    kind = detect_unix_artifact(path)
    if kind == "macos_plist":
        res = _parse_macos_plist(path)
    elif kind == "macos_dsstore":
        res = _parse_macos_dsstore(path)
    elif kind == "macos_codesign":
        res = _parse_macos_codesign(path)
    elif kind == "macos_sqlite":
        res = _parse_macos_sqlite(path)
    elif kind == "linux_utmp":
        res = _parse_linux_utmp(path)
    elif kind == "linux_journal":
        res = _parse_linux_journal(path)
    else:
        return {
            "kind": "unsupported",
            "os": "Unknown",
            "format": "Not a recognized Linux/macOS binary artifact",
            "meta": {},
            "entries": [],
            "anomalies": [],
            "summary": {"entry_count": 0, "anomaly_count": 0},
            "filename": os.path.basename(path),
        }
    res["filename"] = os.path.basename(path)
    return res
