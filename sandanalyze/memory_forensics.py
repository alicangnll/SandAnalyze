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
_IP_PORT_RE = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{1,5}))?(?![0-9.])")
_CMDLINE_RE = re.compile(
    r"(?:(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|netsh|whoami|net\s+user|reg\s+add|curl|wget|bash|sh|nc|ncat|python3?)\s+[^\x00\r\n]{3,180})",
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
    """Extract a carved in-memory PE or ELF module by index from a RAM dump."""
    with open(path, "rb") as f:
        data = f.read(64 * 1024 * 1024)
    mods = _carve_in_memory_modules(data, max_modules=64)
    if index < 0 or index >= len(mods):
        raise ValueError(f"Memory module index {index} out of range (found {len(mods)})")
    m = mods[index]
    off = m["offset_int"]
    if m["kind"].startswith("PE"):
        size = m["size_of_image"] if 0x1000 <= m["size_of_image"] <= 16 * 1024 * 1024 else min(2 * 1024 * 1024, len(data) - off)
        ext = "dll" if "DLL" in m["kind"] else "exe"
        return f"mem_carved_{off:x}.{ext}", data[off : off + size]
    size = min(2 * 1024 * 1024, len(data) - off)
    return f"mem_carved_{off:x}.elf", data[off : off + size]


def analyze_memory_image(path: str, max_scan_mb: int = 64) -> dict[str, Any]:
    """Run Volatility-style memory forensics plugins (psscan, malfind, netscan, cmdline, hivescan, secrets)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Memory image not found: {path}")

    file_size = os.path.getsize(path)
    scan_limit = min(file_size, max_scan_mb * 1024 * 1024)
    with open(path, "rb") as f:
        data = f.read(scan_limit)

    det = detect_memory_image(path, head=data[:4096])
    fmt = det["format"] or "Raw Memory Dump"
    os_hint = det["os_hint"] or "Unknown"
    bits = det["bits"] or 64

    header_info: dict[str, Any] = {}
    lime_ranges: list[dict[str, Any]] = []
    if data.startswith(b"PAGEDU64"):
        header_info = _parse_windows_crash_header(data, is_64=True)
    elif data.startswith(b"PAGEDUMP"):
        header_info = _parse_windows_crash_header(data, is_64=False)
    elif data[:4] == b"EMiL":
        lime_ranges = _parse_lime_ranges(data)

    # 1. Kernel banner & OS detection
    banners: list[str] = []
    for m in _LINUX_BANNER_RE.finditer(data):
        b = m.group(0).decode("ascii", errors="replace").strip()
        if b not in banners:
            banners.append(b)
            os_hint = "Linux"
        if len(banners) >= 4:
            break
    for m in _DARWIN_BANNER_RE.finditer(data):
        b = m.group(0).decode("ascii", errors="replace").strip()
        if b not in banners:
            banners.append(b)
            os_hint = "macOS"
        if len(banners) >= 6:
            break
    if os_hint == "Unknown" and (b"ntoskrnl.exe" in data or b"KDBG" in data or b"\\SystemRoot\\" in data or b"regf" in data):
        os_hint = "Windows"

    # 2. psscan: Process discovery (pool tags + known process names + executable paths)
    processes: list[dict[str, Any]] = []
    seen_proc_keys: set[tuple[str, int]] = set()
    # Scan Windows EPROCESS pool tag (`Proc` / `Pro\xe3`)
    for tag in (b"Proc", b"Pro\xe3"):
        pos = 0
        while len(processes) < 80:
            idx = data.find(tag, pos)
            if idx == -1:
                break
            pos = idx + 4
            window = data[idx : min(len(data), idx + 0x600)]
            m_exe = re.search(rb"([A-Za-z0-9_\-]{2,20}\.exe)\x00", window, re.I)
            if m_exe:
                pname = m_exe.group(1).decode("ascii", errors="replace")
                key = (pname.lower(), idx // 0x1000)
                if key not in seen_proc_keys:
                    seen_proc_keys.add(key)
                    processes.append(
                        {
                            "name": pname,
                            "offset": f"0x{idx:x}",
                            "source": "EPROCESS pool tag",
                            "path": "",
                        }
                    )

    # Also scan well-known Windows process names & full executable paths
    for wp in _WELL_KNOWN_WIN_PROCS:
        if len(processes) >= 100:
            break
        needle = wp.encode("ascii") + b"\x00"
        idx = data.find(needle)
        if idx != -1:
            key = (wp.lower(), idx // 0x1000)
            if key not in seen_proc_keys:
                seen_proc_keys.add(key)
                processes.append({"name": wp, "offset": f"0x{idx:x}", "source": "image_name", "path": ""})

    # 3. malfind / dlldump: In-memory PE & ELF carving
    modules = _carve_in_memory_modules(data, max_modules=40)

    # 4. hivescan: Windows Registry hives (`regf` signature on page boundary)
    hives: list[dict[str, Any]] = []
    for off in range(0, max(0, len(data) - 0x100), 0x1000):
        if data[off : off + 4] == b"regf":
            # Try to read UTF-16LE hive name at +0x30 (standard regf header field)
            raw_name = data[off + 0x30 : off + 0x70]
            try:
                hname = raw_name.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
            except Exception:
                hname = ""
            hives.append({"offset": f"0x{off:x}", "name": hname or "registry_hive"})
            if len(hives) >= 32:
                break

    # 5. netscan / cmdline / paths / IOCs (scan ASCII + UTF-16LE strings)
    urls: set[str] = set()
    ips: set[str] = set()
    domains: set[str] = set()
    sockets: list[dict[str, Any]] = []
    cmdlines: list[dict[str, Any]] = []
    exe_paths: set[str] = set()
    seen_cmd: set[str] = set()
    seen_sock: set[str] = set()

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
                if len(c) >= 6 and c.lower() not in seen_cmd:
                    seen_cmd.add(c.lower())
                    cmdlines.append({"command": c[:180], "offset": f"0x{off:x}"})
        if len(exe_paths) < 60:
            for mp in _WIN_EXE_PATH_RE.findall(txt):
                exe_paths.add(mp.strip())

    # ASCII string pass
    for m in re.finditer(rb"[\x20-\x7e]{6,256}", data):
        _scan_str(m.group(0).decode("ascii", errors="ignore"), m.start())
    # UTF-16LE wide string pass (Windows PE/command-lines/paths in RAM)
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,200}", data):
        _scan_str(m.group(0).decode("utf-16le", errors="ignore"), m.start())

    # Count Windows network pool tags (TcpE, TcpL, UdpA)
    net_pool_counts = {
        "TcpE": data.count(b"TcpE"),
        "TcpL": data.count(b"TcpL"),
        "UdpA": data.count(b"UdpA"),
    }

    # 6. Secrets & behavioral alerts
    alerts: list[dict[str, str]] = []
    for label, pat in _SECRET_PATTERNS:
        m = pat.search(data)
        if m:
            snippet = m.group(0).decode("ascii", errors="replace")[:90]
            alerts.append({"severity": "high", "type": label, "detail": f"@ 0x{m.start():x}: {snippet}"})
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
        "scanned_bytes": len(data),
        "truncated": file_size > scan_limit,
        "format": fmt,
        "os_hint": os_hint,
        "bits": bits,
        "header": header_info,
        "lime_ranges": lime_ranges,
        "kernel_banners": banners,
        "processes": processes[:80],
        "executable_paths": sorted(exe_paths)[:60],
        "modules": modules,
        "hives": hives,
        "cmdlines": cmdlines,
        "network": {
            "pool_tags": net_pool_counts,
            "sockets": sockets,
            "urls": sorted(urls)[:80],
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
            "ip_count": len(ips),
            "alert_count": len(alerts),
        },
    }
