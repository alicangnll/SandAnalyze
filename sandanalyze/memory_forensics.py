"""Pure-Python Volatility-Inspired RAM / Memory Image Forensics Engine.

Supports:
- Windows Crash Dumps (PAGEDUMP / PAGEDU64)
- Linux LiME Memory Images (EMiL / 0x4C694D45)
- ELF Core Dumps (ET_CORE)
- VMware .vmem & Raw RAM Images (.raw, .mem, .dmp, .vmem, .lime, .dd, .img)

Plugins (Zero external dependencies, chunk-bounded for fast analysis):
- OS & Kernel Banner / Header Identification (CR3/DTB, Build, Arch, LiME ranges)
- psscan: Process discovery (Windows EPROCESS pool tags + executable paths + Linux cmdlines)
- malfind / dlldump: Page-aligned in-memory PE (MZ/PE) & ELF module carving with 1-click extraction
- netscan: TCP/UDP pool tags (TcpE/TcpL/UdpA), IPv4:port endpoints, URLs, domains
- cmdline & hivescan: Suspicious command lines + Windows Registry Hive (`regf`) discovery
- secrets / alerts: In-memory private keys, Bearer tokens, PowerShell/encoded commands, injected binaries
"""

from __future__ import annotations

import os
import re
import struct
from typing import Any
from urllib.parse import urlparse

MEM_IMAGE_EXTS = {".raw", ".mem", ".vmem", ".dmp", ".lime", ".dd", ".ram"}

_WELL_KNOWN_WIN_PROCS = (
    "System", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "taskhostw.exe", "conhost.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "msiexec.exe", "schtasks.exe", "certutil.exe",
    "bitsadmin.exe", "wmic.exe", "chrome.exe", "msedge.exe", "firefox.exe", "python.exe",
    "notepad.exe", "calc.exe", "spoolsv.exe", "SearchIndexer.exe", "MsMpEng.exe",
)

_URL_RE = re.compile(r"(?:https?|ftp|wss?|tcp|smb)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}", re.I)
_ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)
_IP_PORT_RE = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{1,5}))?(?![0-9.])")
_CMDLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_/.\\-])(?:(?:cmd\.exe|powershell(?:\.exe)?|pwsh(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|schtasks(?:\.exe)?|netsh(?:\.exe)?|icacls(?:\.exe)?|vssadmin(?:\.exe)?|wbadmin(?:\.exe)?|bcdedit(?:\.exe)?|attrib(?:\.exe)?|taskkill(?:\.exe)?|reg(?:\.exe)?\s+add|net(?:\.exe)?\s+user|curl(?:\.exe)?|wget(?:\.exe)?|bash|python3?)\s+[-/\\\"'A-Za-z0-9_.][^\x00\r\n]{2,180})",
    re.I,
)
_WIN_EXE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|\\Device\\HarddiskVolume\d+\\|\\SystemRoot\\)[^\x00\r\n\"'<>|]{3,160}\.(?:exe|dll|sys|ps1|bat|vbs)",
    re.I,
)
_LINUX_BANNER_RE = re.compile(rb"Linux version \d+\.\d+[^\x00\r\n]{4,160}")
_DARWIN_BANNER_RE = re.compile(rb"Darwin Kernel Version \d+\.\d+[^\x00\r\n]{4,160}")
_SECRET_PATTERNS = [
    ("private_key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("bearer_token", re.compile(rb"Authorization:\s*Bearer\s+[A-Za-z0-9._\-]{16,120}")),
    ("powershell_encoded", re.compile(rb"(?i)powershell(?:\.exe)?[^\x00\r\n]{0,40}-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}")),
]


def detect_memory_image(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Quickly detect whether a file is a RAM / crash / LiME / core memory image."""
    ext = os.path.splitext(path)[1].lower()
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
        except OSError:
            head = b""

    if head.startswith(b"PAGEDU64"):
        return {"is_memory_image": True, "format": "Windows Crash Dump (64-bit)", "os_hint": "Windows", "bits": 64}
    if head.startswith(b"PAGEDUMP"):
        return {"is_memory_image": True, "format": "Windows Crash Dump (32-bit)", "os_hint": "Windows", "bits": 32}
    if len(head) >= 32 and head[:4] == b"EMiL":
        return {"is_memory_image": True, "format": "Linux LiME RAM Image", "os_hint": "Linux", "bits": 64}
    if len(head) >= 20 and head[:4] == b"\x7fELF":
        e_type = struct.unpack_from("<H", head, 16)[0]
        if e_type == 4:  # ET_CORE
            bits = 64 if head[4] == 2 else 32
            return {"is_memory_image": True, "format": f"ELF Core Dump ({bits}-bit)", "os_hint": "Linux", "bits": bits}
    if ext in MEM_IMAGE_EXTS:
        # Don't misclassify normal PE/ELF/ZIP/Mach-O executables unless they are raw/vmem/dmp
        if head[:2] == b"MZ" or head[:4] in (b"PK\x03\x04", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
            return {"is_memory_image": False, "format": "", "os_hint": "", "bits": 0}
        return {"is_memory_image": True, "format": f"Raw RAM Image ({ext.lstrip('.').upper()})", "os_hint": "Unknown", "bits": 64}
    return {"is_memory_image": False, "format": "", "os_hint": "", "bits": 0}


def _parse_windows_crash_header(head: bytes, is_64: bool) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        if is_64 and len(head) >= 0x80:
            major, minor, dtb, pfn_db = struct.unpack_from("<IIQQ", head, 8)
            bugcheck = struct.unpack_from("<I", head, 0x38)[0]
            num_procs = struct.unpack_from("<I", head, 0x34)[0]
            info["major_version"] = major
            info["minor_version"] = minor
            info["dtb_cr3"] = f"0x{dtb:016x}"
            info["pfn_database"] = f"0x{pfn_db:016x}"
            info["bugcheck_code"] = f"0x{bugcheck:08x}"
            info["processors"] = num_procs if num_procs <= 512 else 0
        elif not is_64 and len(head) >= 0x60:
            major, minor, dtb = struct.unpack_from("<III", head, 8)
            bugcheck = struct.unpack_from("<I", head, 0x20)[0]
            info["major_version"] = major
            info["minor_version"] = minor
            info["dtb_cr3"] = f"0x{dtb:08x}"
            info["bugcheck_code"] = f"0x{bugcheck:08x}"
    except Exception:
        pass
    return info


def _parse_lime_ranges(data: bytes) -> list[dict[str, Any]]:
    ranges: list[dict[str, Any]] = []
    pos = 0
    while pos + 32 <= len(data) and len(ranges) < 64:
        magic, version, s_addr, e_addr, _res = struct.unpack_from("<IIQQQ", data, pos)
        if magic != 0x4C694D45:  # 'EMiL' little-endian
            break
        size = (e_addr - s_addr) + 1 if e_addr >= s_addr else 0
        ranges.append(
            {
                "version": version,
                "start": f"0x{s_addr:016x}",
                "end": f"0x{e_addr:016x}",
                "size": size,
                "file_offset": f"0x{pos + 32:x}",
            }
        )
        pos += 32 + size
        if size <= 0:
            break
    return ranges


def _carve_in_memory_modules(data: bytes, max_modules: int = 40) -> list[dict[str, Any]]:
    """Volatility malfind/dlldump-style scan for page-aligned in-memory PE and ELF modules."""
    modules: list[dict[str, Any]] = []
    n = len(data)

    # Scan on 0x1000 page boundaries first (fast & accurate for mapped images), plus MZ/ELF hits
    for off in range(0, n - 0x100, 0x1000):
        if len(modules) >= max_modules:
            break
        b2 = data[off : off + 4]
        if b2[:2] == b"MZ":
            e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
            if 0x40 <= e_lfanew <= 0x400 and off + e_lfanew + 24 < n:
                if data[off + e_lfanew : off + e_lfanew + 4] == b"PE\x00\x00":
                    machine, num_sec, ts = struct.unpack_from("<HHI", data, off + e_lfanew + 4)
                    opt_magic = struct.unpack_from("<H", data, off + e_lfanew + 24)[0]
                    size_of_image = 0
                    if opt_magic in (0x10B, 0x20B) and off + e_lfanew + 84 < n:
                        size_of_image = struct.unpack_from("<I", data, off + e_lfanew + 80)[0]
                    arch = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "ARM64", 0x1C0: "ARM"}.get(machine, f"0x{machine:x}")
                    chars = struct.unpack_from("<H", data, off + e_lfanew + 22)[0]
                    kind = "PE DLL" if (chars & 0x2000) else "PE EXE"
                    modules.append(
                        {
                            "index": len(modules),
                            "kind": kind,
                            "arch": arch,
                            "offset": f"0x{off:x}",
                            "offset_int": off,
                            "sections": num_sec,
                            "size_of_image": size_of_image,
                            "timestamp": ts,
                            "suspicious": off > 0 and not (chars & 0x2000),
                        }
                    )
        elif b2 == b"\x7fELF" and off > 0:
            bits = 64 if data[off + 4] == 2 else 32
            e_type, e_mach = struct.unpack_from("<HH", data, off + 16)
            if e_type in (2, 3):  # ET_EXEC or ET_DYN
                arch = {0x03: "x86", 0x3E: "x86_64", 0x28: "ARM", 0xB7: "ARM64"}.get(e_mach, f"0x{e_mach:x}")
                modules.append(
                    {
                        "index": len(modules),
                        "kind": "ELF Shared Object" if e_type == 3 else "ELF Executable",
                        "arch": arch,
                        "offset": f"0x{off:x}",
                        "offset_int": off,
                        "sections": 0,
                        "size_of_image": 0,
                        "timestamp": 0,
                        "suspicious": e_type == 2,
                    }
                )
    return modules


def extract_memory_module(path: str, index: int = 0) -> tuple[str, bytes]:
    """Extract a carved in-memory PE or ELF module by index from a RAM dump (supports >512 MB dumps)."""
    mf = analyze_memory_image(path, max_scan_mb=64)
    mods = mf.get("modules", [])
    if index < 0 or index >= len(mods):
        raise ValueError(f"Memory module index {index} out of range (found {len(mods)})")
    m = mods[index]
    off = m["offset_int"]
    file_size = os.path.getsize(path)
    if m["kind"].startswith("PE"):
        size = m["size_of_image"] if 0x1000 <= m["size_of_image"] <= 16 * 1024 * 1024 else min(2 * 1024 * 1024, file_size - off)
        ext = "dll" if "DLL" in m["kind"] else "exe"
        out_name = f"mem_carved_{off:x}.{ext}"
    else:
        size = min(2 * 1024 * 1024, file_size - off)
        out_name = f"mem_carved_{off:x}.elf"
    with open(path, "rb") as f:
        f.seek(off)
        raw = f.read(size)
    return out_name, raw


def analyze_memory_image(path: str, max_scan_mb: int = 64) -> dict[str, Any]:
    """Run Volatility-style memory forensics plugins across the full RAM dump via fast chunked scanning."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Memory image not found: {path}")

    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(65536)

    det = detect_memory_image(path, head=head[:4096])
    fmt = det["format"] or "Raw Memory Dump"
    os_hint = det["os_hint"] or "Unknown"
    bits = det["bits"] or 64

    header_info: dict[str, Any] = {}
    lime_ranges: list[dict[str, Any]] = []
    if head.startswith(b"PAGEDU64"):
        header_info = _parse_windows_crash_header(head, is_64=True)
    elif head.startswith(b"PAGEDUMP"):
        header_info = _parse_windows_crash_header(head, is_64=False)
    elif head[:4] == b"EMiL":
        lime_ranges = _parse_lime_ranges(head)

    # Full-file fast chunked pass (16 MB chunks, up to 1 GB) for EPROCESS pool tags, hives, PE/ELF modules, TCP/UDP tags, .onion
    chunk_size = 16 * 1024 * 1024
    full_limit = min(file_size, 1024 * 1024 * 1024)
    string_limit = min(file_size, max_scan_mb * 1024 * 1024)

    banners: list[str] = []
    processes: list[dict[str, Any]] = []
    seen_proc_names: dict[str, int] = {}
    modules: list[dict[str, Any]] = []
    hives: list[dict[str, Any]] = []
    urls: set[str] = set()
    onions: set[str] = set()
    ips: set[str] = set()
    domains: set[str] = set()
    sockets: list[dict[str, Any]] = []
    cmdlines: list[dict[str, Any]] = []
    exe_paths: set[str] = set()
    seen_cmd: set[str] = set()
    seen_sock: set[str] = set()
    net_pool_counts = {"TcpE": 0, "TcpL": 0, "UdpA": 0, "TCPT": 0, "TCPA": 0}
    alerts: list[dict[str, str]] = []
    seen_alert_types: set[str] = set()

    def _scan_str(txt: str, off: int) -> None:
        for u in _URL_RE.findall(txt):
            clean = u.rstrip(".,;:)]}'\"\\")
            if len(clean) >= 8:
                urls.add(clean)
                try:
                    h = (urlparse(clean).hostname or "").strip().lower()
                    if h and "." in h and not _IP_PORT_RE.fullmatch(h):
                        domains.add(h)
                except Exception:
                    pass
        for on in _ONION_RE.findall(txt):
            onions.add(on.lower())
        for m_ip in _IP_PORT_RE.finditer(txt):
            ip, port = m_ip.group(1), m_ip.group(2)
            parts = ip.split(".")
            if parts[0] in ("0", "255") or ip.startswith(("127.", "2.5.", "1.2.", "1.3.", "2.16.")) or (parts[1] == "0" and parts[2] == "0" and parts[3] == "0"):
                continue
            ips.add(ip)
            if port and int(port) <= 65535 and len(sockets) < 60:
                sk = f"{ip}:{port}"
                if sk not in seen_sock:
                    seen_sock.add(sk)
                    sockets.append({"endpoint": sk, "offset": f"0x{off:x}", "proto": "TCP/UDP"})
        if len(cmdlines) < 60:
            for mc in _CMDLINE_RE.findall(txt):
                c = mc.strip()
                if len(c) >= 8 and c.lower() not in seen_cmd:
                    seen_cmd.add(c.lower())
                    cmdlines.append({"command": c[:180], "offset": f"0x{off:x}"})
        if len(exe_paths) < 60:
            for mp in _WIN_EXE_PATH_RE.findall(txt):
                exe_paths.add(mp.strip())

    with open(path, "rb") as f:
        base_off = 0
        while base_off < full_limit:
            chunk = f.read(min(chunk_size, full_limit - base_off))
            if not chunk:
                break

            # Kernel banner & OS detection
            if len(banners) < 4:
                for m in _LINUX_BANNER_RE.finditer(chunk):
                    b = m.group(0).decode("ascii", errors="replace").strip()
                    if b not in banners:
                        banners.append(b)
                        os_hint = "Linux"
                    if len(banners) >= 4:
                        break
            if len(banners) < 6:
                for m in _DARWIN_BANNER_RE.finditer(chunk):
                    b = m.group(0).decode("ascii", errors="replace").strip()
                    if b not in banners:
                        banners.append(b)
                        os_hint = "macOS"
                    if len(banners) >= 6:
                        break
            if os_hint == "Unknown" and (b"ntoskrnl.exe" in chunk or b"KDBG" in chunk or b"\\SystemRoot\\" in chunk or b"regf" in chunk):
                os_hint = "Windows"

            # Pool tag counts across full RAM
            for tag_k, tag_b in (("TcpE", b"TcpE"), ("TcpL", b"TcpL"), ("UdpA", b"UdpA"), ("TCPT", b"TCPT"), ("TCPA", b"TCPA")):
                net_pool_counts[tag_k] += chunk.count(tag_b)

            # psscan: EPROCESS pool tags across full RAM (`Proc` / `Pro\xe3`)
            if len(processes) < 120:
                for tag in (b"Pro\xe3", b"Proc"):
                    pos = 0
                    while len(processes) < 120:
                        idx = chunk.find(tag, pos)
                        if idx == -1:
                            break
                        pos = idx + 4
                        window = chunk[idx : min(len(chunk), idx + 0x260)]
                        m_exe = re.search(rb"([@A-Za-z0-9_\-]{2,24}\.exe)\x00", window, re.I)
                        if m_exe:
                            pname = m_exe.group(1).decode("ascii", errors="replace")
                            low_n = pname.lower()
                            if seen_proc_names.get(low_n, 0) < 3:
                                seen_proc_names[low_n] = seen_proc_names.get(low_n, 0) + 1
                                processes.append(
                                    {
                                        "name": pname,
                                        "offset": f"0x{base_off + idx:x}",
                                        "source": "EPROCESS pool tag",
                                        "path": "",
                                    }
                                )

            # malfind / dlldump: Page-aligned PE/ELF modules across full RAM
            if len(modules) < 40:
                c_mods = _carve_in_memory_modules(chunk, max_modules=40 - len(modules))
                for cm in c_mods:
                    cm["offset_int"] += base_off
                    cm["offset"] = f"0x{cm['offset_int']:x}"
                    cm["index"] = len(modules)
                    modules.append(cm)

            # hivescan: `regf` headers on page boundaries across full RAM
            if len(hives) < 32:
                for off in range(0, max(0, len(chunk) - 0x100), 0x1000):
                    if chunk[off : off + 4] == b"regf":
                        raw_name = chunk[off + 0x30 : off + 0x70]
                        try:
                            hname = raw_name.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
                        except Exception:
                            hname = ""
                        hives.append({"offset": f"0x{base_off + off:x}", "name": hname or "registry_hive"})
                        if len(hives) >= 32:
                            break

            # Secret / ransomware markers across full RAM
            for label, pat in _SECRET_PATTERNS:
                if label not in seen_alert_types:
                    m = pat.search(chunk)
                    if m:
                        seen_alert_types.add(label)
                        snippet = m.group(0).decode("ascii", errors="replace")[:90]
                        alerts.append({"severity": "high", "type": label, "detail": f"@ 0x{base_off + m.start():x}: {snippet}"})

            # Quick .onion scan across full RAM
            if b".onion" in chunk:
                for m_on in _ONION_RE.finditer(chunk.decode("latin-1", errors="ignore")):
                    onions.add(m_on.group(0).lower())

            # Full ASCII + UTF-16LE string / URL / IP / cmdline scan up to string_limit
            if base_off < string_limit:
                for m in re.finditer(rb"[\x20-\x7e]{6,256}", chunk):
                    _scan_str(m.group(0).decode("ascii", errors="ignore"), base_off + m.start())
                for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,200}", chunk):
                    _scan_str(m.group(0).decode("utf-16le", errors="ignore"), base_off + m.start())

            base_off += len(chunk)

    # Infer 32-bit vs 64-bit from carved PE/ELF modules when raw dump didn't specify header bits
    if det["format"].startswith("Raw RAM") and modules:
        x86_cnt = sum(1 for m in modules if m["arch"] in ("x86", "ARM"))
        x64_cnt = sum(1 for m in modules if m["arch"] in ("x86_64", "ARM64"))
        if x86_cnt > x64_cnt:
            bits = 32

    if onions:
        alerts.append(
            {
                "severity": "high",
                "type": "tor_onion_in_ram",
                "detail": f"Found {len(onions)} Tor .onion hidden service address(es) in RAM: {', '.join(sorted(onions)[:4])}",
            }
        )
    if any(m["suspicious"] for m in modules):
        alerts.append(
            {
                "severity": "medium",
                "type": "injected_executable_in_ram",
                "detail": f"Found {sum(1 for m in modules if m['suspicious'])} non-zero-offset PE/ELF executable(s) in RAM (malfind).",
            }
        )
    if cmdlines:
        alerts.append(
            {
                "severity": "info",
                "type": "command_lines_recovered",
                "detail": f"Recovered {len(cmdlines)} command-line invocation(s) from memory.",
            }
        )

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "scanned_bytes": full_limit,
        "truncated": file_size > full_limit,
        "format": fmt,
        "os_hint": os_hint,
        "bits": bits,
        "header": header_info,
        "lime_ranges": lime_ranges,
        "kernel_banners": banners,
        "processes": processes[:120],
        "executable_paths": sorted(exe_paths)[:60],
        "modules": modules,
        "hives": hives,
        "cmdlines": cmdlines,
        "network": {
            "pool_tags": net_pool_counts,
            "sockets": sockets,
            "urls": sorted(urls)[:80],
            "onions": sorted(onions)[:40],
            "ips": sorted(ips)[:80],
            "domains": sorted(domains)[:80],
        },
        "alerts": alerts,
        "summary": {
            "process_count": len(processes),
            "module_count": len(modules),
            "hive_count": len(hives),
            "cmdline_count": len(cmdlines),
            "url_count": len(urls),
            "onion_count": len(onions),
            "ip_count": len(ips),
            "alert_count": len(alerts),
        },
    }
