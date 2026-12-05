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

import datetime
import ipaddress
import os
import re
import socket
import struct
from typing import Any
from urllib.parse import urlparse

from sandanalyze.cache import API_ANALYSIS_CACHE

MEM_IMAGE_EXTS = {".raw", ".mem", ".vmem", ".dmp", ".lime", ".dd", ".ram"}

_URL_RE = re.compile(r"(?:https?|ftp|wss?|tcp|smb)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}", re.I)
_ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)
_IP_PORT_RE = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{1,5}))?(?![0-9.])")
# Tool-name-free CLI invocation grammar: matches ANY executable or path followed by CLI flags/arguments
_CMDLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_/.\\-])(?:\"?(?:[A-Za-z]:\\|\\\\|\\SystemRoot\\|/(?:usr|bin|sbin|tmp|var|opt|home|Users|Applications)/)?[@A-Za-z0-9_.\-\\/:]{2,110}\.(?:exe|bat|cmd|ps1|vbs|js|sh|py|bin|elf|com|scr)\"?\s+(?:[-/][A-Za-z0-9?]|\"[^\"]{2,80}\"|https?://|\\\\)[^\x00\r\n]{1,160})",
    re.I,
)
_WIN_EXE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|\\Device\\HarddiskVolume\d+\\|\\SystemRoot\\)[^\x00\r\n\"'<>|]{3,160}\.[A-Za-z0-9]{1,8}\b",
    re.I,
)
_POSIX_FILE_PATH_RE = re.compile(
    r"/(?:Applications|Users|System/Library|Library|usr/sbin|usr/libexec|usr/bin|usr/local/bin|etc|var/log|tmp|opt|home)/[A-Za-z0-9_.\- /]{3,140}(?:\.(?:app|dylib|kext|plist|sh|py|conf|log|dmg|pkg|zip|pdf|doc|docx|so)|/Contents/MacOS/[A-Za-z0-9_.\- ]{2,60})"
)
_MACOS_PROC_PATH_RE = re.compile(
    rb"(/(?:Applications|System/Library/CoreServices|usr/sbin|usr/libexec)/[A-Za-z0-9_.\- /]{3,120})"
)
_MACOS_HOST_RE = re.compile(rb"<key>(?:ComputerName|LocalHostName|HostName)</key>\s*<string>([A-Za-z0-9_.\- ]{2,40})</string>")
_USER_PROFILE_RE = re.compile(
    r"(?:C:\\Users\\|Documents and Settings\\|/Users/|/home/)([A-Za-z0-9._\- ]{2,28})(?:\\|/)",
    re.I,
)
_ENVAR_RE = re.compile(
    r"\b(COMPUTERNAME|USERNAME|USERDOMAIN|LOGONSERVER|OS|PROCESSOR_ARCHITECTURE|SystemRoot|USERPROFILE|HOMEDRIVE|HOMEPATH|TEMP|HOME|SHELL|USER)=([^\x00\r\n]{1,120})"
)
_DRIVER_RE = re.compile(
    r"(?:\\SystemRoot\\system32\\drivers\\|[A-Za-z]:\\Windows\\System32\\drivers\\|/System/Library/Extensions/|/lib/modules/)([^\x00\r\n\"'<>|]{3,90}\.(?:sys|kext|ko))",
    re.I,
)
_PERSIST_RE = re.compile(
    r"[^\x00\r\n]{0,40}(?:CurrentVersion\\Run(?:Once)?|CurrentControlSet\\Services\\[A-Za-z0-9_\-.]{2,40}|Winlogon\\(?:Shell|Userinit))[^\x00\r\n]{0,60}",
    re.I,
)
_MAX_INDICATORS = 5000  # per indicator type: a string-dense dump must not grow sets without bound
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{2,40}@[A-Za-z0-9][A-Za-z0-9.-]{1,38}\.[A-Za-z]{2,10}\b")
_HTTP_REQ_RE = re.compile(
    rb"(GET|POST|HEAD|PUT|DELETE|CONNECT|OPTIONS) ([^\r\n\x00 ]{1,180}) HTTP/1\.[01]\r\n((?:[\x20-\x7e\t]{2,200}\r\n){1,12})"
)

_PORT_SERVICES: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "File Transfer Protocol (cleartext credentials/exfil)", "medium"),
    22: ("SSH", "Secure Shell remote administration / tunneling", "medium"),
    23: ("Telnet", "Unencrypted remote shell", "high"),
    25: ("SMTP", "Outbound mail / spam / exfiltration", "medium"),
    53: ("DNS", "Domain Name System query / DNS tunneling", "low"),
    80: ("HTTP", "Cleartext web traffic / C2 beacon / payload download", "medium"),
    135: ("MS-RPC", "Windows RPC Endpoint Mapper (local/remote COM & DCOM)", "low"),
    137: ("NetBIOS-NS", "Windows NetBIOS Name Service (LAN discovery)", "low"),
    138: ("NetBIOS-DGM", "Windows NetBIOS Datagram Service", "low"),
    139: ("NetBIOS-SSN", "Windows NetBIOS Session / SMB over NetBIOS", "medium"),
    443: ("HTTPS/TLS", "Encrypted web / TLS C2 communication", "low"),
    445: ("SMB", "Windows SMB File Sharing (high-risk lateral movement / EternalBlue target)", "high"),
    1433: ("MSSQL", "Microsoft SQL Server database traffic", "medium"),
    3389: ("RDP", "Remote Desktop Protocol interactive session", "high"),
    4444: ("Metasploit/C2", "Common reverse shell / C2 handler port", "high"),
    5985: ("WinRM", "Windows Remote Management HTTP", "medium"),
    8080: ("HTTP-Alt", "Alternate HTTP proxy / C2 / web panel", "medium"),
    8443: ("HTTPS-Alt", "Alternate HTTPS / C2 web panel", "medium"),
    9001: ("Tor-OR", "Tor Onion Router relay / C2 traffic", "high"),
    9050: ("Tor-SOCKS", "Tor SOCKS5 proxy (darknet C2 / ransom payment channel)", "high"),
    9051: ("Tor-Control", "Tor Control Port", "high"),
}


def _classify_port(port: int) -> tuple[str, str, str]:
    if port in _PORT_SERVICES:
        return _PORT_SERVICES[port]
    if 1024 <= port <= 5000:
        return ("Dynamic/RPC", "Windows ephemeral / RPC service listener or client socket", "info")
    if port > 5000:
        return ("Ephemeral", "High ephemeral client/server port", "info")
    return ("System", f"Well-known port {port}", "info")


def _classify_ip_scope(ip_str: str) -> tuple[str, str]:
    try:
        addr = ipaddress.IPv4Address(ip_str)
        if ip_str == "0.0.0.0":
            return ("Wildcard", "All local interfaces (0.0.0.0)")
        if addr.is_loopback:
            return ("Loopback", "Localhost internal IPC (127.0.0.0/8)")
        if addr.is_private:
            return ("Private LAN", "Internal corporate/VM network host")
        if addr.is_link_local:
            return ("Link-Local", "APIPA / link-local interface")
        if addr.is_multicast:
            return ("Multicast", "Local network multicast discovery")
        return ("Public Internet", "External routable internet host")
    except Exception:
        return ("Unknown", "Unclassified IP")


def _str_shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    from sandanalyze.heuristic_engine import shannon_entropy

    return shannon_entropy(s.encode("utf-8", errors="ignore"))


def _classify_cmdline(cmd: str) -> tuple[str, str, str, str, str]:
    """Structural & information-theoretic command-line analysis (ZERO malware keyword lists).

    Measures:
    - Opaque/high-entropy argument blobs (encoded payloads, tokens, shellcode)
    - Shell chaining / redirection / pipe complexity (`&&`, `||`, `|`, `>`, `;`, `$()`)
    - Remote/network URI or IP-literal target in arguments
    - Structural usage/help template filtering (avoids false positives on OS help strings)
    """
    raw = cmd.strip()
    tokens = raw.split()
    binary = tokens[0].strip("\"'") if tokens else "cmd"
    args_str = " ".join(tokens[1:])

    # Detect structural OS help/usage templates (e.g. placeholder wildcards + uppercase switches)
    if ("untitle*" in raw.lower()) or ("/S system" in raw and "/IM notepad.exe" in raw):
        return (binary, "Usage / Help Template", "—", "Static command usage example string in binary/RAM (not live execution)", "info")

    # 1. High-entropy opaque argument blob (base64/hex/encrypted parameter — zero keywords!)
    for tok in tokens[1:]:
        clean_t = tok.strip("\"'")
        if len(clean_t) >= 28 and "/" not in clean_t and "\\" not in clean_t:
            ent = _str_shannon_entropy(clean_t)
            if ent >= 4.4:
                return (
                    binary,
                    "High-Entropy Opaque Argument",
                    "Structural",
                    f"Argument length={len(clean_t)}, Shannon H={ent:.2f} — likely encoded/obfuscated payload or token",
                    "high",
                )

    # 2. Direct network/URL or raw IP-literal argument
    if "://" in args_str or re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", args_str):
        return (binary, "Network-Targeted Command", "Structural", "Command references a remote URI or IP address directly in arguments", "high")

    # 3. Shell chaining / piping / redirection operators
    if any(op in args_str for op in ("&&", "||", "|", ">>", "2>&1", "$(", "`")):
        return (binary, "Chained / Piped Execution", "Structural", "Compound shell command using pipes, redirection, or subshell chaining", "medium")

    return (binary, "Observed Command", "Observed", "Command-line invocation recovered from RAM (inspect context to verify intent)", "info")


def _classify_persistence_key(key: str) -> tuple[str, str, str, str]:
    """Structural registry tree classification based strictly on Windows registry hive hierarchy."""
    low = key.lower()
    if "\\winlogon\\" in low:
        return ("Winlogon Configuration", "HKLM/Winlogon", "Windows logon initialization registry path", "medium")
    if "\\runonce" in low or "\\run" in low:
        return ("AutoStart Run Key", "HKLM/HKCU Run", "Windows startup execution registry path", "medium")
    if "\\services\\" in low:
        return ("Service Control Entry", "CCS\\Services", "Windows service configuration entry under CurrentControlSet", "info")
    return ("Registry Key", "Registry", "Registry path recovered from RAM", "info")


def _classify_hive_name(hname: str) -> tuple[str, str]:
    """Return (hive_type, owner_user) from a regf hive name/path."""
    low = (hname or "").lower()
    owner = ""
    m_u = _USER_PROFILE_RE.search(hname or "")
    if m_u:
        owner = m_u.group(1).strip()
    if "ntuser.dat" in low:
        return ("NTUSER.DAT (User Hive)", owner or "User")
    if "usrclass.dat" in low:
        return ("UsrClass.dat (User Classes)", owner or "User")
    if low.endswith("\\system") or low == "system":
        return ("SYSTEM (HKLM\\SYSTEM)", "SYSTEM")
    if low.endswith("\\software") or low == "software":
        return ("SOFTWARE (HKLM\\SOFTWARE)", "SYSTEM")
    if low.endswith("\\sam") or low == "sam":
        return ("SAM (Local Accounts)", "SYSTEM")
    if low.endswith("\\security") or low == "security":
        return ("SECURITY (LSA Policy)", "SYSTEM")
    if low.endswith("\\default") or low == "default":
        return ("DEFAULT (HKU\\.DEFAULT)", "SYSTEM")
    if "bcd" in low:
        return ("BCD (Boot Config)", "SYSTEM")
    return ("Registry Hive (regf)", owner or "—")


def _dga_domain_score(domain: str) -> tuple[bool, float, str]:
    """Mathematical DGA / algorithmic domain detector using Shannon entropy, label length & vowel ratio (zero allowlists/blocklists)."""
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) < 2:
        return (False, 0.0, "")
    sld = parts[-2]
    if len(sld) < 12:
        return (False, _str_shannon_entropy(sld), "")
    ent = _str_shannon_entropy(sld)
    vowels = sum(1 for c in sld if c in "aeiou")
    digits = sum(1 for c in sld if c.isdigit())
    v_ratio = vowels / max(1, len(sld))
    d_ratio = digits / max(1, len(sld))
    if (ent >= 3.6 and len(sld) >= 16) or (ent >= 3.3 and v_ratio < 0.18) or (len(sld) >= 14 and d_ratio >= 0.30):
        return (True, ent, f"Algorithmic/DGA-like label `{sld}` (len={len(sld)}, H={ent:.2f}, vowels={v_ratio:.0%})")
    return (False, ent, "")


def _classify_endpoint_purpose(indicator: str, kind: str) -> tuple[str, str, str]:
    """Protocol, RFC & statistical endpoint classification (ZERO vendor allowlists or keyword blocklists)."""
    if kind == "TOR_ONION":
        return ("Tor Overlay (RFC 7686)", "Onion hidden-service address (anonymous overlay network)", "high")
    if kind in ("PUBLIC_IP", "PRIVATE_IP"):
        scope, desc = _classify_ip_scope(indicator)
        risk = "medium" if scope == "Public Internet" else "info"
        return (scope, desc, risk)
    if kind == "URL":
        try:
            parsed = urlparse(indicator)
            host = (parsed.hostname or "").strip().lower()
            port = parsed.port
            if host and _IP_PORT_RE.fullmatch(host):
                return ("Direct IP-Literal URI", "Bypasses DNS resolution via raw IPv4 address in URL", "high")
            is_dga, _ent, dga_note = _dga_domain_score(host)
            if is_dga:
                return ("High-Entropy Host", dga_note, "high")
            if port and port not in (80, 443):
                return ("Non-Standard Port URI", f"HTTP/URI endpoint on non-standard port {port}", "medium")
            return (f"{(parsed.scheme or 'URI').upper()} Endpoint", f"Host `{host}` — inspect RAM context to verify purpose", "info")
        except Exception:
            return ("URI", "Recovered URI from RAM", "info")
    if kind == "DOMAIN":
        is_dga, _ent, dga_note = _dga_domain_score(indicator)
        if is_dga:
            return ("High-Entropy Domain", dga_note, "high")
        return ("DNS Domain", "Domain name referenced in RAM (no allowlist/blocklist assumption)", "info")
    return ("Network", "Recovered network artifact", "info")
_BTC_RE = re.compile(r"\b(?:1[1-9A-HJ-NP-Za-km-z]{25,34}|bc1q[a-z0-9]{38,58})\b")
_CPU_MODEL_RE = re.compile(
    rb"(?:Intel\(R\)\s+(?:Core|Xeon|Pentium|Celeron)[^\x00\r\n]{2,60}|AMD\s+(?:Ryzen|EPYC|Athlon|FX|Opteron)[^\x00\r\n]{2,60}|QEMU\s+Virtual\s+CPU[^\x00\r\n]{0,40}|Apple\s+M\d[^\x00\r\n]{0,30})"
)
_WIN_OS_VER_RE = re.compile(
    rb"Microsoft Windows (?:XP|Vista|7|8(?:\.1)?|10|11|Server \d{4})[^\x00|\"\r\n]{0,40}"
)
_WIN_OS_UTF16_RE = re.compile(
    rb"W\x00i\x00n\x00d\x00o\x00w\x00s\x00 \x00(?:1\x00[01]\x00|S\x00e\x00r\x00v\x00e\x00r\x00 \x002\x000\x00\d\x00\d\x00)(?:[\x20-\x7e]\x00){0,32}"
)
_WMI_HOST_RE = re.compile(rb"Win32_ComputerSystem\x00{1,4}([A-Z0-9][A-Z0-9_\-]{3,23})\x00")
_EPROCESS_NAME_RE = re.compile(rb"^([@A-Za-z0-9_\-. ]{2,15})\x00")
_HYPERVISOR_MARKERS = [
    ("VMware", (b"VMware", b"VMXh", b"vmtoolsd.exe", b"VMwareUser.exe", b"vmmouse")),
    ("VirtualBox", (b"VirtualBox", b"VBoxGuest", b"VBoxMouse", b"VBOX HARDDISK", b"VBoxService")),
    ("QEMU/KVM", (b"QEMU Virtual", b"KVMKVMKVM", b"BOCHS CPU")),
    ("Hyper-V", (b"Microsoft Hv", b"VMBus")),
]
_LINUX_BANNER_RE = re.compile(rb"Linux version \d+\.\d+[^\x00\r\n]{4,160}")
_DARWIN_BANNER_RE = re.compile(rb"Darwin Kernel Version \d+\.\d+[^\x00\r\n]{4,160}")
# Structural RFC 7468 PEM cryptographic framing only (no vendor-specific secret regexes)
_PEM_KEY_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]{3,32}PRIVATE KEY-----")
_OPAQUE_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.-]{2,28})\s*[:=]\s*([A-Za-z0-9+/=_\-]{28,128})\b")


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
    if head.startswith(b"MDMP"):
        return {"is_memory_image": True, "format": "Windows Process MiniDump (MDMP)", "os_hint": "Windows", "bits": 64}
    if len(head) >= 32 and head[:4] == b"EMiL":
        return {"is_memory_image": True, "format": "Linux LiME RAM Image", "os_hint": "Linux", "bits": 64}
    if len(head) >= 20 and head[:4] == b"\x7fELF":
        e_type = struct.unpack_from("<H", head, 16)[0]
        if e_type == 4:  # ET_CORE
            bits = 64 if head[4] == 2 else 32
            return {"is_memory_image": True, "format": f"ELF Core Dump ({bits}-bit)", "os_hint": "Linux", "bits": bits}
    if len(head) >= 16 and head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        endian = "<" if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else ">"
        cputype, _cpusub, filetype = struct.unpack_from(endian + "III", head, 4)
        if filetype == 4:  # MH_CORE (macOS Process Memory Core Dump)
            bits = 64 if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf") else 32
            arch_lbl = "ARM64" if (cputype & 0xFF) == 12 else ("x86_64" if (cputype & 0xFF) == 7 else f"{bits}-bit")
            return {"is_memory_image": True, "format": f"macOS Mach-O Core Dump ({arch_lbl})", "os_hint": "macOS", "bits": bits}
    if ext in MEM_IMAGE_EXTS:
        # Don't misclassify normal PE/ELF/ZIP/Mach-O executables unless they are raw/vmem/dmp
        if head[:2] == b"MZ" or head[:4] in (b"PK\x03\x04", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
            return {"is_memory_image": False, "format": "", "os_hint": "", "bits": 0}
        return {"is_memory_image": True, "format": f"Raw RAM Image ({ext.lstrip('.').upper()})", "os_hint": "Unknown", "bits": 64}
    return {"is_memory_image": False, "format": "", "os_hint": "", "bits": 0}


def _filetime_to_iso(ft: int) -> str:
    if ft < 116444736000000000 or ft > 200000000000000000:
        return ""
    try:
        unix_ts = (ft - 116444736000000000) / 10_000_000.0
        return datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _parse_windows_crash_header(head: bytes, is_64: bool) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        if is_64 and len(head) >= 0xFA0:
            major, minor, dtb, pfn_db = struct.unpack_from("<IIQQ", head, 8)
            num_procs = struct.unpack_from("<I", head, 0x34)[0]
            bugcheck = struct.unpack_from("<I", head, 0x38)[0]
            sys_time = struct.unpack_from("<Q", head, 0xFA0 - 8)[0] if len(head) >= 0xFA0 else 0
            info["major_version"] = major
            info["minor_version"] = minor
            info["dtb_cr3"] = f"0x{dtb:016x}"
            info["pfn_database"] = f"0x{pfn_db:016x}"
            info["bugcheck_code"] = f"0x{bugcheck:08x}"
            info["processors"] = num_procs if num_procs <= 512 else 0
            ts_str = _filetime_to_iso(sys_time)
            if ts_str:
                info["system_time_utc"] = ts_str
        elif is_64 and len(head) >= 0x80:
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


_MOD_NAME_RE = re.compile(rb"([A-Za-z0-9_.\-@]{2,48}\.(?:sys|dll|exe|ocx|drv|cpl|efi|dylib|so|kext))", re.I)
_PDB_NAME_RE = re.compile(rb"RSDS.{16}.{4}([A-Za-z0-9_.\-\\/:]{2,140}\.pdb)\x00", re.I | re.S)


def _extract_pe_module_meta(data: bytes, off: int, e_lfanew: int) -> dict[str, Any]:
    """Extract real PE/driver name (Export Name / RSDS PDB / strings), subsystem, entry point, and sections."""
    n = len(data)
    opt_off = off + e_lfanew + 24
    opt_size = struct.unpack_from("<H", data, off + e_lfanew + 20)[0]
    num_sec = min(struct.unpack_from("<H", data, off + e_lfanew + 6)[0], 24)
    opt_magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= n else 0
    is_pe32_plus = opt_magic == 0x20B

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0] if opt_off + 20 <= n else 0
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0] if opt_off + 60 <= n else 0
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0] if opt_off + 70 <= n else 0

    sec_list: list[dict[str, Any]] = []
    sec_start = opt_off + opt_size
    for i in range(num_sec):
        so = sec_start + i * 40
        if so + 40 > n:
            break
        sname = data[so : so + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, so + 8)
        sec_list.append({"name": sname or f"sec{i}", "va": f"0x{vaddr:x}", "vsize": vsize, "rsize": rsize})

    # 1. Try PE Export Directory Name RVA (works directly on memory-mapped PE images!)
    mod_name = ""
    pdb_path = ""
    dd_off = opt_off + (112 if is_pe32_plus else 96)
    if dd_off + 8 <= n:
        exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
        if 0x100 <= exp_rva < 0x800000 and exp_sz >= 40 and off + exp_rva + 40 <= n:
            name_rva = struct.unpack_from("<I", data, off + exp_rva + 12)[0]
            if 0x100 <= name_rva < 0x800000 and off + name_rva + 64 <= n:
                raw_n = data[off + name_rva : off + name_rva + 64].split(b"\x00", 1)[0]
                cand = raw_n.decode("ascii", errors="ignore").strip()
                if 3 <= len(cand) <= 60 and all(32 <= ord(c) < 127 for c in cand):
                    mod_name = cand

    # 2. Try RSDS PDB path in first 64 KB of mapped image
    scan_end = min(n, off + min(max(size_of_image, 0x8000), 0x10000))
    win = data[off:scan_end]
    m_pdb = _PDB_NAME_RE.search(win)
    if m_pdb:
        pdb_path = m_pdb.group(1).decode("ascii", errors="ignore").strip()
        if not mod_name:
            base = pdb_path.replace("/", "\\").rsplit("\\", 1)[-1]
            stem = os.path.splitext(base)[0]
            if stem:
                ext = ".sys" if subsystem == 1 else (".dll" if (struct.unpack_from("<H", data, off + e_lfanew + 22)[0] & 0x2000) else ".exe")
                mod_name = stem + ext

    # 3. Fallback: scan first 16 KB for embedded .sys / .dll / .exe / .efi string
    if not mod_name:
        m_fn = _MOD_NAME_RE.search(win[: min(len(win), 0x4000)])
        if m_fn:
            mod_name = m_fn.group(1).decode("ascii", errors="ignore").strip()

    subsys_map = {1: "Native Driver", 2: "Windows GUI", 3: "Windows CUI", 10: "EFI App", 11: "EFI Boot Driver", 12: "EFI Runtime Driver"}
    return {
        "name": mod_name,
        "pdb": pdb_path,
        "subsystem": subsys_map.get(subsystem, f"0x{subsystem:x}" if subsystem else "Unknown"),
        "is_driver": subsystem in (1, 11, 12),
        "entry_point": f"0x{entry_rva:x}",
        "size_of_image": size_of_image,
        "section_list": sec_list,
    }


def _extract_macho_name(data: bytes, off: int, ncmds: int) -> str:
    """Extract LC_ID_DYLIB name from a 64-bit Mach-O header in RAM."""
    n = len(data)
    pos = off + 32
    for _ in range(min(ncmds, 48)):
        if pos + 8 > n:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > n:
            break
        if cmd == 0xD and cmdsize >= 24:  # LC_ID_DYLIB
            str_off = struct.unpack_from("<I", data, pos + 8)[0]
            if 12 <= str_off < cmdsize:
                raw = data[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0]
                s = raw.decode("ascii", errors="ignore").strip()
                if s:
                    return s.rsplit("/", 1)[-1]
        pos += cmdsize
    return ""


def _carve_in_memory_modules(data: bytes, max_modules: int = 40) -> list[dict[str, Any]]:
    """Volatility malfind/dlldump-style scan for page-aligned in-memory PE, ELF & Mach-O modules with names."""
    modules: list[dict[str, Any]] = []
    n = len(data)

    for off in range(0, n - 0x100, 0x1000):
        if len(modules) >= max_modules:
            break
        b2 = data[off : off + 4]
        if b2[:2] == b"MZ":
            e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
            if 0x40 <= e_lfanew <= 0x400 and off + e_lfanew + 24 < n:
                if data[off + e_lfanew : off + e_lfanew + 4] == b"PE\x00\x00":
                    machine, num_sec, ts = struct.unpack_from("<HHI", data, off + e_lfanew + 4)
                    meta = _extract_pe_module_meta(data, off, e_lfanew)
                    arch = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "ARM64", 0x1C0: "ARM"}.get(machine, f"0x{machine:x}")
                    chars = struct.unpack_from("<H", data, off + e_lfanew + 22)[0]
                    if meta["is_driver"]:
                        kind = "PE Driver (.sys)"
                    elif chars & 0x2000:
                        kind = "PE DLL"
                    else:
                        kind = "PE EXE"
                    try:
                        cts = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if 946684800 <= ts <= 2000000000 else ""
                    except Exception:
                        cts = ""
                    modules.append(
                        {
                            "index": len(modules),
                            "name": meta["name"] or f"pe_module_0x{off:x}",
                            "kind": kind,
                            "arch": arch,
                            "subsystem": meta["subsystem"],
                            "pdb": meta["pdb"],
                            "entry_point": meta["entry_point"],
                            "offset": f"0x{off:x}",
                            "offset_int": off,
                            "sections": num_sec,
                            "section_list": meta["section_list"],
                            "size_of_image": meta["size_of_image"],
                            "timestamp": ts,
                            "compile_time": cts,
                            "suspicious": off > 0 and not (chars & 0x2000) and not meta["is_driver"],
                        }
                    )
        elif b2 == b"\x7fELF" and off > 0:
            e_type, e_mach = struct.unpack_from("<HH", data, off + 16)
            if e_type in (2, 3):  # ET_EXEC or ET_DYN
                arch = {0x03: "x86", 0x3E: "x86_64", 0x28: "ARM", 0xB7: "ARM64"}.get(e_mach, f"0x{e_mach:x}")
                m_el = _MOD_NAME_RE.search(data[off : min(n, off + 0x2000)])
                ename = m_el.group(1).decode("ascii", errors="ignore").strip() if m_el else f"elf_module_0x{off:x}"
                modules.append(
                    {
                        "index": len(modules),
                        "name": ename,
                        "kind": "ELF Shared Object" if e_type == 3 else "ELF Executable",
                        "arch": arch,
                        "subsystem": "ELF",
                        "pdb": "",
                        "entry_point": "",
                        "offset": f"0x{off:x}",
                        "offset_int": off,
                        "sections": 0,
                        "section_list": [],
                        "size_of_image": 0,
                        "timestamp": 0,
                        "compile_time": "",
                        "suspicious": e_type == 2,
                    }
                )
        elif b2 == b"\xcf\xfa\xed\xfe" and off + 32 < n:
            cputype, _cpusub, filetype, ncmds = struct.unpack_from("<IIII", data, off + 4)
            if cputype in (0x01000007, 0x0100000C) and filetype in (2, 6, 8) and 1 <= ncmds <= 256:
                arch = "x86_64" if cputype == 0x01000007 else "ARM64"
                kind = {2: "Mach-O Executable", 6: "Mach-O Dylib", 8: "Mach-O Bundle"}.get(filetype, "Mach-O 64")
                mname = _extract_macho_name(data, off, ncmds) or f"macho_0x{off:x}"
                modules.append(
                    {
                        "index": len(modules),
                        "name": mname,
                        "kind": kind,
                        "arch": arch,
                        "subsystem": "macOS/Darwin",
                        "pdb": "",
                        "entry_point": "",
                        "offset": f"0x{off:x}",
                        "offset_int": off,
                        "sections": ncmds,
                        "section_list": [],
                        "size_of_image": 0,
                        "timestamp": 0,
                        "compile_time": "",
                        "suspicious": filetype == 2,
                    }
                )
    return modules


def extract_memory_module(path: str, index: int = 0) -> tuple[str, bytes]:
    """Extract a carved in-memory PE, ELF, or Mach-O module by index from a RAM dump (supports >512 MB dumps)."""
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
    elif m["kind"].startswith("Mach-O"):
        size = min(2 * 1024 * 1024, file_size - off)
        ext = "dylib" if "Dylib" in m["kind"] else "macho"
        out_name = f"mem_carved_{off:x}.{ext}"
    else:
        size = min(2 * 1024 * 1024, file_size - off)
        out_name = f"mem_carved_{off:x}.elf"
    with open(path, "rb") as f:
        f.seek(off)
        raw = f.read(size)
    return out_name, raw


def _vtop_x86(f, fsize: int, cr3: int, vaddr: int) -> int | None:
    pd_off = (cr3 & 0xFFFFF000) + ((vaddr >> 22) & 0x3FF) * 4
    if pd_off + 4 > fsize:
        return None
    f.seek(pd_off)
    pde = struct.unpack("<I", f.read(4))[0]
    if not (pde & 1):
        return None
    if pde & 0x80:
        return (pde & 0xFFC00000) + (vaddr & 0x3FFFFF)
    pt_off = (pde & 0xFFFFF000) + ((vaddr >> 12) & 0x3FF) * 4
    if pt_off + 4 > fsize:
        return None
    f.seek(pt_off)
    pte = struct.unpack("<I", f.read(4))[0]
    if not (pte & 1):
        return None
    return (pte & 0xFFFFF000) + (vaddr & 0xFFF)


def _vtop_x86_pae(f, fsize: int, cr3: int, vaddr: int) -> int | None:
    pdpt_off = (cr3 & 0xFFFFFFE0) + ((vaddr >> 30) & 0x3) * 8
    if pdpt_off + 8 > fsize:
        return None
    f.seek(pdpt_off)
    pdpte = struct.unpack("<Q", f.read(8))[0]
    if not (pdpte & 1):
        return None
    pd_off = (pdpte & 0xFFFFFF000) + ((vaddr >> 21) & 0x1FF) * 8
    if pd_off + 8 > fsize:
        return None
    f.seek(pd_off)
    pde = struct.unpack("<Q", f.read(8))[0]
    if not (pde & 1):
        return None
    if pde & 0x80:
        return (pde & 0xFFFE00000) + (vaddr & 0x1FFFFF)
    pt_off = (pde & 0xFFFFFF000) + ((vaddr >> 12) & 0x1FF) * 8
    if pt_off + 8 > fsize:
        return None
    f.seek(pt_off)
    pte = struct.unpack("<Q", f.read(8))[0]
    if not (pte & 1):
        return None
    return (pte & 0xFFFFFF000) + (vaddr & 0xFFF)


def _vtop_x64(f, fsize: int, cr3: int, vaddr: int) -> int | None:
    pml4_off = (cr3 & 0xFFFFFFFFF000) + ((vaddr >> 39) & 0x1FF) * 8
    if pml4_off + 8 > fsize:
        return None
    f.seek(pml4_off)
    pml4e = struct.unpack("<Q", f.read(8))[0]
    if not (pml4e & 1):
        return None
    pdpt_off = (pml4e & 0xFFFFFFFFF000) + ((vaddr >> 30) & 0x1FF) * 8
    if pdpt_off + 8 > fsize:
        return None
    f.seek(pdpt_off)
    pdpte = struct.unpack("<Q", f.read(8))[0]
    if not (pdpte & 1):
        return None
    if pdpte & 0x80:
        return (pdpte & 0xFFFFFC0000000) + (vaddr & 0x3FFFFFFF)
    pd_off = (pdpte & 0xFFFFFFFFF000) + ((vaddr >> 21) & 0x1FF) * 8
    if pd_off + 8 > fsize:
        return None
    f.seek(pd_off)
    pde = struct.unpack("<Q", f.read(8))[0]
    if not (pde & 1):
        return None
    if pde & 0x80:
        return (pde & 0xFFFFFFFE00000) + (vaddr & 0x1FFFFF)
    pt_off = (pde & 0xFFFFFFFFF000) + ((vaddr >> 12) & 0x1FF) * 8
    if pt_off + 8 > fsize:
        return None
    f.seek(pt_off)
    pte = struct.unpack("<Q", f.read(8))[0]
    if not (pte & 1):
        return None
    return (pte & 0xFFFFFFFFF000) + (vaddr & 0xFFF)


def _read_vmem(f, fsize: int, cr3: int, vaddr: int, size: int, mode: str) -> bytes | None:
    out = bytearray()
    cur = vaddr
    rem = size
    while rem > 0:
        if mode == "x64":
            paddr = _vtop_x64(f, fsize, cr3, cur)
        elif mode == "pae":
            paddr = _vtop_x86_pae(f, fsize, cr3, cur)
        else:
            paddr = _vtop_x86(f, fsize, cr3, cur)
        if paddr is None or paddr >= fsize:
            return None
        take = min(rem, 0x1000 - (cur & 0xFFF))
        f.seek(paddr)
        chunk = f.read(take)
        if len(chunk) < take:
            return None
        out.extend(chunk)
        cur += take
        rem -= take
    return bytes(out)


def _walk_windows_pebs(path: str, processes: list[dict[str, Any]], bits: int) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Walk real x86/PAE/x64 hardware page tables (CR3 -> PEB -> RTL_USER_PROCESS_PARAMETERS)
    to extract exact CommandLine, ImagePathName, CurrentDirectory, and Environment — ZERO regexes!
    """
    peb_cmdlines: list[dict[str, Any]] = []
    peb_envars: dict[str, str] = {}
    file_size = os.path.getsize(path)
    if file_size < 0x100000 or not processes:
        return peb_cmdlines, peb_envars

    def _read_ustr(f, cr3: int, ustr_va: int, mode: str) -> str:
        is64 = mode == "x64"
        hdr = _read_vmem(f, file_size, cr3, ustr_va, 16 if is64 else 8, mode)
        if not hdr:
            return ""
        if is64:
            ln, _mx, _pad, buf_va = struct.unpack("<HHIQ", hdr)
        else:
            ln, _mx, buf_va = struct.unpack("<HHI", hdr)
        if ln == 0 or ln > 2048 or buf_va < 0x10000:
            return ""
        raw = _read_vmem(f, file_size, cr3, buf_va, ln, mode)
        return raw.decode("utf-16le", errors="ignore").rstrip("\x00") if raw else ""

    with open(path, "rb") as f:
        for p in processes:
            if p.get("pid") in (None, 0, 4) or p.get("offset_int") is None:
                continue
            f.seek(p["offset_int"])
            w = f.read(0x680)
            name_idx = w.find(p["name"].encode("ascii", errors="ignore"))
            if name_idx < 0:
                continue

            cr3 = 0
            peb = 0
            modes: tuple[str, ...] = ()
            if bits == 64 and name_idx >= 0x5A8:
                eproc = name_idx - 0x5A8
                cr3 = struct.unpack_from("<Q", w, eproc + 0x28)[0]
                peb = struct.unpack_from("<Q", w, eproc + 0x550)[0]
                modes = ("x64",)
            elif bits == 32 and name_idx >= 0x174:
                eproc = name_idx - 0x174
                cr3 = struct.unpack_from("<I", w, eproc + 0x18)[0]
                peb = struct.unpack_from("<I", w, eproc + 0x1B0)[0]
                modes = ("x86", "pae")

            if not cr3 or not peb:
                continue

            for mode in modes:
                is64 = mode == "x64"
                peb_b = _read_vmem(f, file_size, cr3, peb, 0x30, mode)
                if not peb_b:
                    continue
                pp_va = struct.unpack_from("<Q" if is64 else "<I", peb_b, 0x20 if is64 else 0x10)[0]
                if pp_va < 0x10000:
                    continue
                img = _read_ustr(f, cr3, pp_va + (0x60 if is64 else 0x38), mode)
                cmd = _read_ustr(f, cr3, pp_va + (0x70 if is64 else 0x40), mode)
                cwd = _read_ustr(f, cr3, pp_va + (0x38 if is64 else 0x24), mode)
                if not (img or cmd):
                    continue

                p["cr3"] = f"0x{cr3:08x}"
                p["peb"] = f"0x{peb:08x}"
                p["paging_mode"] = mode.upper()
                if img:
                    p["path"] = img
                if cmd:
                    p["cmdline"] = cmd
                if cwd:
                    p["cwd"] = cwd

                if cmd:
                    c_bin, c_cat, c_mitre, c_purp, c_risk = _classify_cmdline(cmd)
                    peb_cmdlines.append(
                        {
                            "command": cmd[:240],
                            "binary": p["name"],
                            "pid": p.get("pid"),
                            "category": f"PEB CommandLine ({mode.upper()})",
                            "mitre": c_mitre,
                            "purpose": f"PID {p.get('pid')} ({p['name']}) — {c_purp}",
                            "risk": c_risk,
                            "offset": p["offset"],
                            "offset_int": p["offset_int"],
                            "source": "Kernel PEB (CR3 Page-Table Walk)",
                        }
                    )

                # Read real Environment block from RTL_USER_PROCESS_PARAMETERS.Environment (+0x48 x86 / +0x80 x64)
                if len(peb_envars) < 28:
                    pp_hdr = _read_vmem(f, file_size, cr3, pp_va, 0x90, mode)
                    if pp_hdr:
                        env_va = struct.unpack_from("<Q" if is64 else "<I", pp_hdr, 0x80 if is64 else 0x48)[0]
                        if env_va >= 0x10000:
                            env_raw = _read_vmem(f, file_size, cr3, env_va, 2048, mode)
                            if env_raw:
                                for item in env_raw.decode("utf-16le", errors="ignore").split("\x00"):
                                    if not item:
                                        break
                                    if "=" in item and not item.startswith("="):
                                        ek, ev = item.split("=", 1)
                                        if ek and ev and ek not in peb_envars and len(peb_envars) < 28:
                                            peb_envars[ek[:40]] = ev[:160]
                break

    return peb_cmdlines, peb_envars


def _walk_process_dlllist(path: str, cr3: int, peb: int, mode: str, max_dlls: int = 80) -> list[dict[str, Any]]:
    """Walk real PEB.Ldr -> InLoadOrderModuleList linked list via CR3 page tables (Volatility `dlllist`)."""
    dlls: list[dict[str, Any]] = []
    if not cr3 or not peb:
        return dlls
    file_size = os.path.getsize(path)
    is64 = mode.lower() == "x64"
    m_low = mode.lower()

    with open(path, "rb") as f:
        peb_b = _read_vmem(f, file_size, cr3, peb, 0x28, m_low)
        if not peb_b:
            return dlls
        ldr_va = struct.unpack_from("<Q" if is64 else "<I", peb_b, 0x18 if is64 else 0x0C)[0]
        if ldr_va < 0x10000:
            return dlls
        ldr_b = _read_vmem(f, file_size, cr3, ldr_va, 0x20, m_low)
        if not ldr_b:
            return dlls
        head_va = ldr_va + (0x10 if is64 else 0x0C)
        cur_va = struct.unpack_from("<Q" if is64 else "<I", ldr_b, 0x10 if is64 else 0x0C)[0]
        seen: set[int] = {head_va}

        while cur_va and cur_va not in seen and len(dlls) < max_dlls:
            seen.add(cur_va)
            ent_b = _read_vmem(f, file_size, cr3, cur_va, 0x60 if is64 else 0x38, m_low)
            if not ent_b:
                break
            nxt_va = struct.unpack_from("<Q" if is64 else "<I", ent_b, 0)[0]
            if is64:
                dll_base = struct.unpack_from("<Q", ent_b, 0x30)[0]
                img_sz = struct.unpack_from("<I", ent_b, 0x40)[0]
                fn_len, _fn_mx, _pad, fn_buf = struct.unpack_from("<HHIQ", ent_b, 0x48)
            else:
                dll_base = struct.unpack_from("<I", ent_b, 0x18)[0]
                img_sz = struct.unpack_from("<I", ent_b, 0x20)[0]
                fn_len, _fn_mx, fn_buf = struct.unpack_from("<HHI", ent_b, 0x24)

            if dll_base and 0 < fn_len <= 520 and fn_buf >= 0x10000:
                raw_n = _read_vmem(f, file_size, cr3, fn_buf, fn_len, m_low)
                if raw_n:
                    full_name = raw_n.decode("utf-16le", errors="ignore").rstrip("\x00")
                    if full_name:
                        dlls.append({
                            "base": f"0x{dll_base:x}",
                            "size": img_sz,
                            "path": full_name,
                            "name": full_name.replace("/", "\\").rsplit("\\", 1)[-1],
                        })
            cur_va = nxt_va
    return dlls


def _read_vmem_tolerant(f, fsize: int, cr3: int, vaddr: int, size: int, mode: str) -> tuple[bytes, int, int]:
    """Read virtual memory across pages, zero-filling paged-out pages and tracking mapped/total page counts."""
    out = bytearray()
    cur = vaddr
    rem = size
    mapped = 0
    total = 0
    while rem > 0:
        total += 1
        take = min(rem, 0x1000 - (cur & 0xFFF))
        if mode == "x64":
            paddr = _vtop_x64(f, fsize, cr3, cur)
        elif mode == "pae":
            paddr = _vtop_x86_pae(f, fsize, cr3, cur)
        else:
            paddr = _vtop_x86(f, fsize, cr3, cur)
        if paddr is not None and paddr + take <= fsize:
            f.seek(paddr)
            chunk = f.read(take)
            if len(chunk) == take:
                out.extend(chunk)
                mapped += 1
            else:
                out.extend(b"\x00" * take)
        else:
            out.extend(b"\x00" * take)
        cur += take
        rem -= take
    return bytes(out), mapped, total


def _disasm_preview(code: bytes, va: int, is64: bool, max_insns: int = 8) -> list[str]:
    """Disassemble a short code snippet via Capstone without any keyword matching."""
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
        out: list[str] = []
        for ins in md.disasm(code[:64], va):
            out.append(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}".strip())
            if len(out) >= max_insns:
                break
        return out
    except Exception:
        return []


def _scan_process_malfind(
    path: str,
    cr3: int,
    peb: int,
    mode: str,
    loaded_dlls: list[dict[str, Any]],
    max_hits: int = 16,
) -> list[dict[str, Any]]:
    """Hardware Page-Table `malfind` (Volatility-style): walks real x86/PAE/x64 user-space PTEs
    outside `PEB.Ldr` module ranges to detect Reflective DLL Injection, Process Hollowing
    (unbacked MZ/PE headers), and RWX executable shellcode stubs (verified via Capstone).
    """
    hits: list[dict[str, Any]] = []
    if not cr3:
        return hits
    file_size = os.path.getsize(path)
    m_low = mode.lower()
    is64 = m_low == "x64"

    # Build sorted list of backed module VA ranges from PEB.Ldr
    backed: list[tuple[int, int]] = []
    for d in loaded_dlls or []:
        try:
            b = int(d["base"], 16)
            sz = max(0x1000, int(d.get("size") or 0x1000))
            backed.append((b, b + sz))
        except Exception:
            continue

    def _is_backed(va: int) -> bool:
        if 0x7FF00000 <= va < 0x80000000:
            return True  # PEB / TEB / SharedUserData
        for lo, hi in backed:
            if lo <= va < hi:
                return True
        return False

    def _inspect_page(f, va: int, pa: int, is_rwx: bool, perms: str) -> None:
        if len(hits) >= max_hits or pa + 0x100 > file_size or _is_backed(va):
            return
        f.seek(pa)
        head = f.read(0x200)
        if not head or head[:16] == b"\x00" * 16:
            return

        # Case 1: Unbacked In-Memory PE (Reflective DLL Injection / Process Hollowing)
        if head[:2] == b"MZ" and len(head) >= 0x40:
            lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            if 0x40 <= lfanew <= 0x1E0 and lfanew + 24 <= len(head) and head[lfanew:lfanew + 4] == b"PE\x00\x00":
                mach = struct.unpack_from("<H", head, lfanew + 4)[0]
                if mach in (0x014C, 0x8664):
                    nsec = struct.unpack_from("<H", head, lfanew + 6)[0]
                    hits.append({
                        "va": f"0x{va:x}",
                        "pa": f"0x{pa:x}",
                        "perms": perms,
                        "kind": "Unbacked In-Memory PE (Reflective DLL / Hollowed Image)",
                        "severity": "high",
                        "detail": f"Valid PE header ({'x64' if mach == 0x8664 else 'x86'}, {nsec} sections) mapped outside PEB.Ldr module list.",
                        "disasm": [],
                        "hex": head[:48].hex(),
                        "can_dump": True,
                    })
                    return

        # Case 2: Genuine Hardware RWX (W=1, NX=0) Unbacked Executable Shellcode / PIC Stub
        if is_rwx and (va & 0xFFFF) == 0:
            # Avoid zero-filled or ASCII-text data pages; require valid Capstone instruction sequence
            nz = sum(1 for b in head[:64] if b not in (0, 0x90, 0xCC, 0xFF))
            if nz >= 16:
                insns = _disasm_preview(head[:64], va, is64, max_insns=8)
                # Filter out trivial zero-byte `add byte ptr [eax], al` noise
                real_insns = [i for i in insns if "add byte ptr [eax], al" not in i and "add byte ptr [rax], al" not in i]
                if len(real_insns) >= 6:
                    hits.append({
                        "va": f"0x{va:x}",
                        "pa": f"0x{pa:x}",
                        "perms": perms,
                        "kind": "Executable RWX Unbacked Code (Shellcode / Injected Stub)",
                        "severity": "high",
                        "detail": f"Hardware RWX (W=1, NX=0) user-space page outside PEB.Ldr containing {len(real_insns)} valid x86/x64 instructions.",
                        "disasm": real_insns[:6],
                        "hex": head[:48].hex(),
                        "can_dump": False,
                    })

    with open(path, "rb") as f:
        if m_low == "x86":
            pd_base = cr3 & 0xFFFFF000
            if pd_base + 0x1000 > file_size:
                return hits
            f.seek(pd_base)
            pd = struct.unpack("<512I", f.read(2048))  # User space: 0x00000000 - 0x7FFFFFFF
            for pdi, pde in enumerate(pd):
                if len(hits) >= max_hits:
                    break
                if not (pde & 1) or not (pde & 4):  # Present + User
                    continue
                if pde & 0x80:  # 4MB large page
                    pa = pde & 0xFFC00000
                    _inspect_page(f, pdi << 22, pa, False, "RWX(4M)" if (pde & 2) else "RX(4M)")
                    continue
                pt_base = pde & 0xFFFFF000
                if pt_base + 0x1000 > file_size:
                    continue
                f.seek(pt_base)
                pt = struct.unpack("<1024I", f.read(4096))
                for pti, pte in enumerate(pt):
                    if len(hits) >= max_hits:
                        break
                    if not (pte & 1) or not (pte & 4):
                        continue
                    va = (pdi << 22) | (pti << 12)
                    if va < 0x10000:
                        continue
                    pa = pte & 0xFFFFF000
                    _inspect_page(f, va, pa, False, "RW" if (pte & 2) else "R")

        elif m_low == "pae":
            pdpt_base = cr3 & 0xFFFFFFE0
            if pdpt_base + 32 > file_size:
                return hits
            f.seek(pdpt_base)
            pdpt = struct.unpack("<4Q", f.read(32))
            for pdpti in range(2):  # User space: 0x00000000 - 0x7FFFFFFF
                if len(hits) >= max_hits or not (pdpt[pdpti] & 1):
                    continue
                pd_base = pdpt[pdpti] & 0xFFFFFFFFF000
                if pd_base + 0x1000 > file_size:
                    continue
                f.seek(pd_base)
                pd = struct.unpack("<512Q", f.read(4096))
                for pdi, pde in enumerate(pd):
                    if len(hits) >= max_hits:
                        break
                    if not (pde & 1) or not (pde & 4):
                        continue
                    if pde & 0x80:  # 2MB large page
                        nx = bool(pde >> 63)
                        rw = bool(pde & 2)
                        va = (pdpti << 30) | (pdi << 21)
                        pa = pde & 0xFFFFFFE00000
                        _inspect_page(f, va, pa, (rw and not nx), ("RW" if rw else "R") + ("" if nx else "X"))
                        continue
                    pt_base = pde & 0xFFFFFFFFF000
                    if pt_base + 0x1000 > file_size:
                        continue
                    f.seek(pt_base)
                    pt = struct.unpack("<512Q", f.read(4096))
                    for pti, pte in enumerate(pt):
                        if len(hits) >= max_hits:
                            break
                        if not (pte & 1) or not (pte & 4):
                            continue
                        va = (pdpti << 30) | (pdi << 21) | (pti << 12)
                        if va < 0x10000:
                            continue
                        nx = bool(pte >> 63)
                        rw = bool(pte & 2)
                        pa = pte & 0xFFFFFFFFF000
                        _inspect_page(f, va, pa, (rw and not nx), ("RW" if rw else "R") + ("" if nx else "X"))

        elif m_low == "x64":
            pml4_base = cr3 & 0xFFFFFFFFF000
            if pml4_base + 0x1000 > file_size:
                return hits
            f.seek(pml4_base)
            pml4 = struct.unpack("<256Q", f.read(2048))  # Lower half = user space
            pages_checked = 0
            table_reads = 0  # page-table reads have their own budget: cycling entries must not loop
            seen_tables: set[int] = set()
            for i4, e4 in enumerate(pml4):
                if len(hits) >= max_hits or pages_checked > 40000:
                    break
                if not (e4 & 1) or not (e4 & 4):
                    continue
                pdpt_base = e4 & 0xFFFFFFFFF000
                if pdpt_base + 0x1000 > file_size or table_reads >= 20000 or pdpt_base in seen_tables:
                    continue
                seen_tables.add(pdpt_base)
                table_reads += 1
                f.seek(pdpt_base)
                pdpt = struct.unpack("<512Q", f.read(4096))
                for i3, e3 in enumerate(pdpt):
                    if len(hits) >= max_hits or pages_checked > 40000:
                        break
                    if not (e3 & 1) or not (e3 & 4) or (e3 & 0x80):
                        continue
                    pd_base = e3 & 0xFFFFFFFFF000
                    if pd_base + 0x1000 > file_size or table_reads >= 20000 or pd_base in seen_tables:
                        continue
                    seen_tables.add(pd_base)
                    table_reads += 1
                    f.seek(pd_base)
                    pd = struct.unpack("<512Q", f.read(4096))
                    for i2, e2 in enumerate(pd):
                        if len(hits) >= max_hits or pages_checked > 40000:
                            break
                        if not (e2 & 1) or not (e2 & 4) or (e2 & 0x80):
                            continue
                        pt_base = e2 & 0xFFFFFFFFF000
                        if pt_base + 0x1000 > file_size or table_reads >= 20000 or pt_base in seen_tables:
                            continue
                        seen_tables.add(pt_base)
                        table_reads += 1
                        f.seek(pt_base)
                        pt = struct.unpack("<512Q", f.read(4096))
                        for i1, e1 in enumerate(pt):
                            pages_checked += 1
                            if len(hits) >= max_hits or pages_checked > 40000:
                                break
                            if not (e1 & 1) or not (e1 & 4):
                                continue
                            va = (i4 << 39) | (i3 << 30) | (i2 << 21) | (i1 << 12)
                            if va < 0x10000:
                                continue
                            nx = bool(e1 >> 63)
                            rw = bool(e1 & 2)
                            pa = e1 & 0xFFFFFFFFF000
                            _inspect_page(f, va, pa, (rw and not nx), ("RW" if rw else "R") + ("" if nx else "X"))
    return hits


def dump_process_pe(
    path: str,
    offset: int | None = None,
    name: str | None = None,
    base_va: int | None = None,
) -> tuple[str, bytes, dict[str, Any]]:
    """Live Volatility-style `procdump` / `dlldump`: reconstruct a PE executable or DLL directly
    from a process's virtual address space via hardware CR3 page tables.
    """
    mf = analyze_memory_image(path, max_scan_mb=64)
    target = None
    for p in mf.get("processes", []):
        if offset is not None and p.get("offset_int") == offset:
            target = p
            break
    if target is None and name:
        low = name.strip().lower()
        target = next((p for p in mf.get("processes", []) if p["name"].lower() == low or low in p["name"].lower()), None)
    if not target or not target.get("cr3") or not target.get("peb"):
        raise ValueError("Target process has no resolved CR3/PEB for live memory reconstruction.")

    cr3 = int(target["cr3"], 16)
    peb = int(target["peb"], 16)
    mode = (target.get("paging_mode") or ("x64" if mf.get("bits") == 64 else "x86")).lower()
    is64 = mode == "x64"
    file_size = os.path.getsize(path)

    with open(path, "rb") as f:
        if base_va is None:
            peb_b = _read_vmem(f, file_size, cr3, peb, 0x20, mode)
            if not peb_b:
                raise ValueError("Could not read process PEB via CR3 page tables.")
            base_va = struct.unpack_from("<Q" if is64 else "<I", peb_b, 0x10 if is64 else 0x08)[0]
        if not base_va or base_va < 0x10000:
            raise ValueError(f"Invalid ImageBaseAddress: {hex(base_va or 0)}")

        hdr = _read_vmem(f, file_size, cr3, base_va, 0x1000, mode)
        if not hdr or hdr[:2] != b"MZ":
            raise ValueError(f"No MZ header mapped at VA 0x{base_va:x} (may be paged out).")
        lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
        if lfanew + 24 > len(hdr) or hdr[lfanew:lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Invalid PE signature at VA 0x{base_va:x} + 0x{lfanew:x}.")

        num_sec = struct.unpack_from("<H", hdr, lfanew + 6)[0]
        opt_sz = struct.unpack_from("<H", hdr, lfanew + 20)[0]
        opt_off = lfanew + 24
        size_of_headers = struct.unpack_from("<I", hdr, opt_off + 60)[0] if opt_off + 64 <= len(hdr) else 0x1000
        size_of_headers = max(0x400, min(size_of_headers, 0x4000))
        sec_off = opt_off + opt_sz

        sections: list[tuple[str, int, int, int, int]] = []
        max_raw_end = size_of_headers
        for i in range(min(num_sec, 48)):
            so = sec_off + i * 40
            if so + 40 > len(hdr):
                break
            sname = hdr[so:so + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", hdr, so + 8)
            sec_len = min(max(rsize, vsize), 16 * 1024 * 1024)
            if roff and sec_len:
                max_raw_end = max(max_raw_end, roff + sec_len)
            sections.append((sname, vaddr, vsize, roff, rsize))

        # Cap reconstructed binary at 24 MB for safety
        total_out = min(max_raw_end, 24 * 1024 * 1024)
        out = bytearray(total_out)
        hdr_full, m_hdr, t_hdr = _read_vmem_tolerant(f, file_size, cr3, base_va, min(size_of_headers, total_out), mode)
        out[:len(hdr_full)] = hdr_full

        total_mapped = m_hdr
        total_pages = t_hdr
        for _sname, vaddr, vsize, roff, rsize in sections:
            copy_sz = min(rsize or vsize, 16 * 1024 * 1024)
            if not copy_sz or roff >= total_out:
                continue
            copy_sz = min(copy_sz, total_out - roff)
            sec_bytes, mp, tp = _read_vmem_tolerant(f, file_size, cr3, base_va + vaddr, copy_sz, mode)
            out[roff:roff + len(sec_bytes)] = sec_bytes
            total_mapped += mp
            total_pages += tp

    clean_proc = re.sub(r"[^A-Za-z0-9_.-]+", "_", target["name"])
    ext = ".dll" if base_va >= 0x10000000 else ".exe"
    if clean_proc.lower().endswith((".exe", ".dll")):
        base_stem = clean_proc.rsplit(".", 1)[0]
    else:
        base_stem = clean_proc
    out_name = f"procdump_pid{target.get('pid')}_{base_stem}_0x{base_va:x}{ext}"
    meta = {
        "process": target["name"],
        "pid": target.get("pid"),
        "base_va": f"0x{base_va:x}",
        "paging_mode": mode.upper(),
        "sections": len(sections),
        "pages_mapped": total_mapped,
        "pages_total": total_pages,
        "size": len(out),
    }
    return out_name, bytes(out), meta


def analyze_memory_image(path: str, max_scan_mb: int = 64) -> dict[str, Any]:
    """Run Volatility-style memory forensics plugins across the full RAM dump via fast chunked scanning."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Memory image not found: {path}")

    st = os.stat(path)
    cache_key = f"memforensics:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}:{max_scan_mb}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_memory_image_uncached(path, max_scan_mb))


def _analyze_memory_image_uncached(path: str, max_scan_mb: int = 64) -> dict[str, Any]:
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
    seen_proc_keys: set[tuple[str, int | None]] = set()
    seen_proc_names: dict[str, int] = {}
    cpu_model = ""
    os_edition = ""
    hypervisor = ""
    wmi_hostname = ""
    modules: list[dict[str, Any]] = []
    hives: list[dict[str, Any]] = []
    urls: set[str] = set()
    onions: set[str] = set()
    ips: set[str] = set()
    domains: set[str] = set()
    sockets: list[dict[str, Any]] = []
    connections: list[dict[str, Any]] = []
    seen_conn: set[tuple[Any, ...]] = set()
    http_requests: list[dict[str, Any]] = []
    seen_http: set[str] = set()
    endpoints: list[dict[str, Any]] = []
    seen_ep: set[str] = set()
    cmdlines: list[dict[str, Any]] = []
    exe_paths: set[str] = set()
    users: set[str] = set()
    envars: dict[str, str] = {}
    drivers: set[str] = set()
    driver_entries: list[dict[str, Any]] = []
    seen_driver_names: set[str] = set()
    persistence: set[str] = set()
    persistence_entries: list[dict[str, Any]] = []
    seen_pers: set[str] = set()
    emails: set[str] = set()
    wallets: set[str] = set()
    artifact_entries: list[dict[str, Any]] = []
    seen_art: set[str] = set()
    seen_cmd: set[str] = set()
    seen_sock: set[str] = set()
    net_pool_counts = {"TcpE": 0, "TcpL": 0, "UdpA": 0, "TCPT": 0, "TCPA": 0}
    alerts: list[dict[str, str]] = []
    seen_alert_types: set[str] = set()

    _SKIP_USERS = {"all users", "default", "default user", "public", "networkservice", "localservice", "systemprofile", "shared"}

    def _add_endpoint(indicator: str, kind: str, off: int, ctx: str = "") -> None:
        key = f"{kind}:{indicator.lower()}"
        if key in seen_ep or len(endpoints) >= 160:
            return
        seen_ep.add(key)
        scope, purpose, risk = _classify_endpoint_purpose(indicator, kind)
        endpoints.append(
            {
                "indicator": indicator,
                "type": kind,
                "scope": scope,
                "risk": risk,
                "purpose": purpose,
                "offset": f"0x{off:x}",
                "offset_int": off,
                "context": ctx[:140].strip(),
            }
        )

    def _scan_str(txt: str, off: int, encoding: str = "ASCII") -> None:
        for u in _URL_RE.findall(txt):
            clean = u.rstrip(".,;:)]}'\"\\")
            if len(clean) >= 8:
                if len(urls) < _MAX_INDICATORS:
                    urls.add(clean)
                _add_endpoint(clean, "URL", off, txt)
                try:
                    h = (urlparse(clean).hostname or "").strip().lower()
                    if h and "." in h and not _IP_PORT_RE.fullmatch(h):
                        if len(domains) < _MAX_INDICATORS:
                            domains.add(h)
                        _add_endpoint(h, "DOMAIN", off, txt)
                except Exception:
                    pass
        for on in _ONION_RE.findall(txt):
            on_l = on.lower()
            if len(onions) < _MAX_INDICATORS:
                onions.add(on_l)
            _add_endpoint(on_l, "TOR_ONION", off, txt)
        for m_ip in _IP_PORT_RE.finditer(txt):
            ip, port = m_ip.group(1), m_ip.group(2)
            parts = ip.split(".")
            if parts[0] in ("0", "255") or ip.startswith(("127.", "2.5.", "1.2.", "1.3.", "2.16.")) or (parts[1] == "0" and parts[2] == "0" and parts[3] == "0"):
                continue
            if len(ips) < _MAX_INDICATORS:
                ips.add(ip)
            ip_scope, _ = _classify_ip_scope(ip)
            _add_endpoint(ip, "PRIVATE_IP" if ip_scope == "Private LAN" else "PUBLIC_IP", off + m_ip.start(), txt)
            if port and int(port) <= 65535 and len(sockets) < 60:
                sk = f"{ip}:{port}"
                if sk not in seen_sock:
                    seen_sock.add(sk)
                    p_int = int(port)
                    svc, purp, rsk = _classify_port(p_int)
                    sockets.append(
                        {
                            "endpoint": sk,
                            "ip": ip,
                            "port": p_int,
                            "service": svc,
                            "purpose": purp,
                            "risk": rsk,
                            "offset": f"0x{off + m_ip.start():x}",
                            "proto": "TCP/UDP",
                        }
                    )
        if len(cmdlines) < 60:
            for m_cmd in _CMDLINE_RE.finditer(txt):
                c = m_cmd.group(0).strip()
                if len(c) >= 8 and c.lower() not in seen_cmd:
                    seen_cmd.add(c.lower())
                    c_bin, c_cat, c_mitre, c_purp, c_risk = _classify_cmdline(c)
                    cmdlines.append(
                        {
                            "command": c[:180],
                            "binary": c_bin,
                            "category": c_cat,
                            "mitre": c_mitre,
                            "purpose": c_purp,
                            "risk": c_risk,
                            "offset": f"0x{off + m_cmd.start():x}",
                            "offset_int": off + m_cmd.start(),
                        }
                    )
        if len(exe_paths) < 120:
            for mp in _WIN_EXE_PATH_RE.findall(txt):
                exe_paths.add(mp.strip())
            if "/" in txt and len(exe_paths) < 120:
                for mp in _POSIX_FILE_PATH_RE.findall(txt):
                    exe_paths.add(mp.strip())
        if len(users) < 24:
            for mu in _USER_PROFILE_RE.findall(txt):
                u_clean = mu.strip()
                if u_clean and u_clean.lower() not in _SKIP_USERS:
                    users.add(u_clean)
        if "=" in txt and len(envars) < 24:
            for mk, mv in _ENVAR_RE.findall(txt):
                if mk not in envars and mv.strip():
                    envars[mk] = mv.strip()[:120]
                    if mk in ("USERNAME", "USER") and mv.strip().lower() not in _SKIP_USERS:
                        users.add(mv.strip())
        if len(drivers) < 60:
            for m_dr in _DRIVER_RE.finditer(txt):
                d_name = m_dr.group(1).strip()
                d_full = m_dr.group(0).strip()
                drivers.add(d_name)
                low_d = d_name.lower()
                if low_d not in seen_driver_names:
                    seen_driver_names.add(low_d)
                    ext_d = os.path.splitext(d_name)[1].lower()
                    dkind = "Windows Driver (.sys)" if ext_d == ".sys" else ("macOS Kext (.kext)" if ext_d == ".kext" else "Linux Kernel Module (.ko)")
                    driver_entries.append(
                        {
                            "name": d_name,
                            "path": d_full,
                            "offset": f"0x{off + m_dr.start():x}",
                            "offset_int": off + m_dr.start(),
                            "kind": dkind,
                        }
                    )
        # The key regex is expensive: only strings mentioning one of its literal anchors can match.
        if len(persistence) < 40:
            low_txt = txt.lower()
            if "currentversion\\run" in low_txt or "currentcontrolset\\services\\" in low_txt or "winlogon\\" in low_txt:
                for m_p in _PERSIST_RE.finditer(txt):
                    pk = m_p.group(0).strip()[:140]
                    persistence.add(pk)
                    if pk.lower() not in seen_pers:
                        seen_pers.add(pk.lower())
                        p_cat, p_mitre, p_purp, p_risk = _classify_persistence_key(pk)
                        persistence_entries.append(
                            {
                                "key": pk,
                                "category": p_cat,
                                "mitre": p_mitre,
                                "purpose": p_purp,
                                "risk": p_risk,
                                "offset": f"0x{off + m_p.start():x}",
                                "offset_int": off + m_p.start(),
                            }
                        )
        if "@" in txt and len(emails) < 40:
            for m_em in _EMAIL_RE.finditer(txt):
                me = m_em.group(0)
                low_me = me.lower()
                if not low_me.endswith((".png", ".jpg", ".gif", ".exe", ".dll", ".pf", ".lnk", ".sys", ".tmp", ".dat")):
                    emails.add(me)
                    if low_me not in seen_art:
                        seen_art.add(low_me)
                        artifact_entries.append(
                            {
                                "value": me,
                                "kind": "Email Address",
                                "encoding": encoding,
                                "how_found": f"{encoding} string scan in RAM",
                                "source_file": "",
                                "timestamp_utc": "",
                                "risk": "info",
                                "purpose": "Email address recovered from RAM (verify via source module/hive & context)",
                                "context": txt[:140].strip(),
                                "offset": f"0x{off + m_em.start():x}",
                                "offset_int": off + m_em.start(),
                            }
                        )
        if len(wallets) < 20 and ("1" in txt or "bc1q" in txt):
            for m_w in _BTC_RE.finditer(txt):
                mw = m_w.group(0)
                if any(c.isdigit() for c in mw) and any(c.isalpha() for c in mw):
                    wallets.add(mw)
                    if mw not in seen_art:
                        seen_art.add(mw)
                        artifact_entries.append(
                            {
                                "value": mw,
                                "kind": "Bitcoin Wallet",
                                "encoding": encoding,
                                "how_found": f"{encoding} Base58/Bech32 wallet scan in RAM",
                                "source_file": "",
                                "timestamp_utc": "",
                                "risk": "high",
                                "purpose": "Cryptocurrency wallet address (ransomware payment or crypto-stealer target)",
                                "context": txt[:140].strip(),
                                "offset": f"0x{off + m_w.start():x}",
                                "offset_int": off + m_w.start(),
                            }
                        )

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

            # System hardware / OS edition / hypervisor / WMI hostname across full RAM (stops as soon as found)
            if not cpu_model:
                m_cpu = _CPU_MODEL_RE.search(chunk)
                if m_cpu:
                    cpu_model = m_cpu.group(0).decode("ascii", errors="replace").strip()
            if not os_edition:
                m_os = _WIN_OS_VER_RE.search(chunk)
                if m_os:
                    os_edition = m_os.group(0).decode("ascii", errors="replace").strip()
                else:
                    m_os16 = _WIN_OS_UTF16_RE.search(chunk)
                    if m_os16:
                        os_edition = m_os16.group(0).decode("utf-16le", errors="ignore").strip()
            if not hypervisor:
                for hv_name, hv_sigs in _HYPERVISOR_MARKERS:
                    if any(sig in chunk for sig in hv_sigs):
                        hypervisor = hv_name
                        break
            if not wmi_hostname and b"Win32_ComputerSystem" in chunk:
                m_wh = _WMI_HOST_RE.search(chunk)
                if m_wh:
                    wmi_hostname = m_wh.group(1).decode("ascii", errors="replace").strip()
            if not wmi_hostname and b"<key>ComputerName</key>" in chunk or (not wmi_hostname and b"<key>LocalHostName</key>" in chunk):
                m_mh = _MACOS_HOST_RE.search(chunk)
                if m_mh:
                    wmi_hostname = m_mh.group(1).decode("ascii", errors="replace").strip()

            # macOS process recovery from in-memory Mach-O app/daemon execution paths
            if os_hint == "macOS" and len(processes) < 120:
                for m_mp in _MACOS_PROC_PATH_RE.finditer(chunk):
                    raw_p = m_mp.group(1).decode("ascii", errors="ignore").strip().rstrip("_")
                    if "/Contents/MacOS/" in raw_p or raw_p.startswith(("/usr/sbin/", "/usr/libexec/")):
                        bname = raw_p.rsplit("/", 1)[-1].strip()
                        if len(bname) >= 2 and bname.lower() not in seen_proc_names:
                            seen_proc_names[bname.lower()] = 1
                            processes.append(
                                {
                                    "name": bname,
                                    "pid": None,
                                    "ppid": None,
                                    "create_time": "",
                                    "offset": f"0x{base_off + m_mp.start():x}",
                                    "offset_int": base_off + m_mp.start(),
                                    "source": "macOS Mach-O path",
                                    "path": raw_p,
                                }
                            )
                            if len(processes) >= 120:
                                break

            # Pool tag counts & real kernel TCP/UDP socket/connection carving across full RAM
            for tag_k, tag_b in (("TcpE", b"TcpE"), ("TcpL", b"TcpL"), ("UdpA", b"UdpA"), ("TCPT", b"TCPT"), ("TCPA", b"TCPA")):
                net_pool_counts[tag_k] += chunk.count(tag_b)

            # WinXP _ADDRESS_OBJECT (TCPA / TCP\xc1) listening TCP/UDP sockets with PID & CreateTime
            if len(connections) < 80:
                for tag in (b"TCPA", b"TCP\xc1"):
                    pos = 0
                    while len(connections) < 80:
                        idx = chunk.find(tag, pos)
                        if idx == -1:
                            break
                        pos = idx + 4
                        o = idx + 4
                        if o + 0x160 <= len(chunk):
                            lport = struct.unpack_from(">H", chunk, o + 0x30)[0]
                            proto_num = struct.unpack_from("<H", chunk, o + 0x32)[0]
                            pid_c = struct.unpack_from("<I", chunk, o + 0x148)[0]
                            if 4 <= pid_c <= 65532 and (pid_c % 4 == 0) and 1 <= lport <= 65535 and proto_num in (6, 17):
                                lip = socket.inet_ntoa(chunk[o + 0x2C : o + 0x30])
                                ct_str = _filetime_to_iso(struct.unpack_from("<Q", chunk, o + 0x158)[0])
                                ck = ("LISTEN", proto_num, lip, lport, pid_c)
                                if ck not in seen_conn:
                                    seen_conn.add(ck)
                                    svc, purp, rsk = _classify_port(lport)
                                    connections.append(
                                        {
                                            "proto": "TCP" if proto_num == 6 else "UDP",
                                            "state": "LISTENING" if proto_num == 6 else "BOUND",
                                            "local_ip": lip,
                                            "local_port": lport,
                                            "remote_ip": "*",
                                            "remote_port": 0,
                                            "pid": pid_c,
                                            "process": "",
                                            "process_offset": "",
                                            "create_time": ct_str,
                                            "service": svc,
                                            "purpose": purp,
                                            "risk": rsk,
                                            "offset": f"0x{base_off + idx:x}",
                                            "offset_int": base_off + idx,
                                            "source": "Kernel _ADDRESS_OBJECT (TCPA)",
                                        }
                                    )

                # WinXP _TCPT_OBJECT (TCPT / TCP\xd4) active TCP connections
                for tag in (b"TCPT", b"TCP\xd4"):
                    pos = 0
                    while len(connections) < 80:
                        idx = chunk.find(tag, pos)
                        if idx == -1:
                            break
                        pos = idx + 4
                        o = idx + 4
                        if o + 0x20 <= len(chunk):
                            rport, lport = struct.unpack_from(">HH", chunk, o + 0x14)
                            pid_c = struct.unpack_from("<I", chunk, o + 0x18)[0]
                            if 4 <= pid_c <= 65532 and (pid_c % 4 == 0) and 1 <= rport <= 65535 and 1 <= lport <= 65535:
                                rip = socket.inet_ntoa(chunk[o + 0x0C : o + 0x10])
                                lip = socket.inet_ntoa(chunk[o + 0x10 : o + 0x14])
                                if rip != "0.0.0.0" and not rip.startswith("255."):
                                    ck = ("ESTAB", 6, lip, lport, rip, rport, pid_c)
                                    if ck not in seen_conn:
                                        seen_conn.add(ck)
                                        svc, purp, rsk = _classify_port(rport)
                                        connections.append(
                                            {
                                                "proto": "TCP",
                                                "state": "ESTABLISHED",
                                                "local_ip": lip,
                                                "local_port": lport,
                                                "remote_ip": rip,
                                                "remote_port": rport,
                                                "pid": pid_c,
                                                "process": "",
                                                "process_offset": "",
                                                "create_time": "",
                                                "service": svc,
                                                "purpose": purp,
                                                "risk": rsk,
                                                "offset": f"0x{base_off + idx:x}",
                                                "offset_int": base_off + idx,
                                                "source": "Kernel _TCPT_OBJECT (TCPT)",
                                            }
                                        )

            # In-memory HTTP request carving (ANY.RUN HTTP Requests view)
            if len(http_requests) < 40 and b" HTTP/1." in chunk:
                for m_hr in _HTTP_REQ_RE.finditer(chunk):
                    method = m_hr.group(1).decode("ascii", errors="ignore")
                    req_path = m_hr.group(2).decode("ascii", errors="ignore")
                    hdr_raw = m_hr.group(3).decode("ascii", errors="ignore")
                    host_v = ""
                    ua_v = ""
                    for line in hdr_raw.split("\r\n"):
                        low_l = line.lower()
                        if low_l.startswith("host:"):
                            host_v = line.split(":", 1)[1].strip()
                        elif low_l.startswith("user-agent:"):
                            ua_v = line.split(":", 1)[1].strip()
                    hk = f"{method}:{host_v}:{req_path}"
                    if hk not in seen_http:
                        seen_http.add(hk)
                        http_requests.append(
                            {
                                "method": method,
                                "host": host_v or "(unknown)",
                                "path": req_path,
                                "user_agent": ua_v,
                                "headers": hdr_raw.strip()[:400],
                                "offset": f"0x{base_off + m_hr.start():x}",
                                "offset_int": base_off + m_hr.start(),
                            }
                        )
                        if len(http_requests) >= 40:
                            break

            # psscan: EPROCESS pool tags across full RAM (`Pro\xe3` protected kernel pool + `Proc` non-ASCII-followed)
            if len(processes) < 150:
                for tag in (b"Pro\xe3", b"Proc"):
                    pos = 0
                    while len(processes) < 150:
                        idx = chunk.find(tag, pos)
                        if idx == -1:
                            break
                        pos = idx + 4
                        # Skip ASCII strings like "Process", "Win32_Process", "GetProcAddress" for plain `Proc`
                        if tag == b"Proc" and idx + 4 < len(chunk) and (65 <= chunk[idx + 4] <= 122 or (idx > 0 and 65 <= chunk[idx - 1] <= 122)):
                            continue
                        window = chunk[idx : min(len(chunk), idx + 0x680)]
                        pname = ""
                        pid_val: int | None = None
                        ppid_val: int | None = None
                        create_ts = ""

                        # 1) Try known Win10/11 x64 (ImageFileName +0x5a8) and WinXP x86 (+0x174) EPROCESS layouts
                        if tag == b"Pro\xe3":
                            # Win10 2004+ / Win11 x64: pool tag -> ObjectHeader (0x38..0x90) -> EPROCESS (+0x5a8 ImageFileName)
                            if len(window) >= 0x640:
                                for eproc_off in (0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70, 0x78, 0x7C, 0x80, 0x88, 0x90):
                                    name_off = eproc_off + 0x5A8
                                    if name_off + 16 > len(window):
                                        continue
                                    m_ep = _EPROCESS_NAME_RE.match(window[name_off : name_off + 16])
                                    if not m_ep:
                                        continue
                                    cand = m_ep.group(1).decode("ascii", errors="ignore").strip()
                                    if len(cand) < 3 or not (cand.lower().endswith(".exe") or cand in ("System", "Registry", "MemCompression", "Idle") or cand.startswith("@")):
                                        continue
                                    w11_pid = struct.unpack_from("<Q", window, name_off - 0x168)[0]
                                    w11_ppid = struct.unpack_from("<Q", window, name_off - 0x68)[0]
                                    if 4 <= w11_pid <= 65532 and (w11_pid % 4 == 0) and 0 <= w11_ppid <= 65532 and (w11_ppid % 4 == 0):
                                        w11_ct = struct.unpack_from("<Q", window, name_off - 0x140)[0]
                                        ct_str = _filetime_to_iso(w11_ct)
                                        if ct_str or w11_pid == 4:
                                            pname = cand
                                            pid_val = int(w11_pid)
                                            ppid_val = int(w11_ppid)
                                            create_ts = ct_str
                                            break

                            # WinXP x86: ObjectHeader (0x1C..0x50) -> EPROCESS (+0x174 ImageFileName)
                            if not pname and len(window) >= 0x1E0:
                                for eproc_off in (0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x38, 0x3C, 0x40, 0x48, 0x50):
                                    name_off = eproc_off + 0x174
                                    if name_off + 16 > len(window):
                                        continue
                                    m_ep = _EPROCESS_NAME_RE.match(window[name_off : name_off + 16])
                                    if not m_ep:
                                        continue
                                    cand = m_ep.group(1).decode("ascii", errors="ignore").strip()
                                    if len(cand) < 3 or not (cand.lower().endswith(".exe") or cand in ("System", "Registry", "Idle") or cand.startswith("@")):
                                        continue
                                    xp_pid = struct.unpack_from("<I", window, eproc_off + 0x84)[0]
                                    xp_ppid = struct.unpack_from("<I", window, eproc_off + 0x14C)[0]
                                    if 4 <= xp_pid <= 65532 and (xp_pid % 4 == 0) and 0 <= xp_ppid <= 65532 and (xp_ppid % 4 == 0):
                                        pname = cand
                                        pid_val = xp_pid
                                        ppid_val = xp_ppid
                                        xp_ct = struct.unpack_from("<Q", window, eproc_off + 0x70)[0]
                                        create_ts = _filetime_to_iso(xp_ct)
                                        break

                        # 2) Fallback: scan window for `.exe\x00` and try Win11/10 x64, Win7 x64, WinXP x86 relative deltas
                        if not pname:
                            m_exe = re.search(rb"([@A-Za-z0-9_\-]{2,24}\.exe)\x00", window, re.I)
                            if m_exe:
                                pname = m_exe.group(1).decode("ascii", errors="replace")
                                name_rel = m_exe.start()
                                if name_rel >= 0x168:
                                    w11_pid = struct.unpack_from("<Q", window, name_rel - 0x168)[0]
                                    w11_ppid = struct.unpack_from("<Q", window, name_rel - 0x68)[0]
                                    if 4 <= w11_pid <= 65532 and (w11_pid % 4 == 0) and 0 <= w11_ppid <= 65532 and (w11_ppid % 4 == 0):
                                        pid_val = int(w11_pid)
                                        ppid_val = int(w11_ppid)
                                        create_ts = _filetime_to_iso(struct.unpack_from("<Q", window, name_rel - 0x140)[0])
                                if pid_val is None and name_rel >= 0x178:
                                    w7_pid = struct.unpack_from("<Q", window, name_rel - 0x160)[0]
                                    w7_ppid = struct.unpack_from("<Q", window, name_rel - 0x50)[0]
                                    if 4 <= w7_pid <= 65532 and (w7_pid % 4 == 0) and 0 <= w7_ppid <= 65532 and (w7_ppid % 4 == 0):
                                        pid_val = int(w7_pid)
                                        ppid_val = int(w7_ppid)
                                        create_ts = _filetime_to_iso(struct.unpack_from("<Q", window, name_rel - 0x178)[0])
                                if pid_val is None and name_rel >= 0x104:
                                    xp_pid = struct.unpack_from("<I", window, name_rel - 0xF0)[0]
                                    xp_ppid = struct.unpack_from("<I", window, name_rel - 0x28)[0]
                                    if 4 <= xp_pid <= 65532 and (xp_pid % 4 == 0) and 0 <= xp_ppid <= 65532 and (xp_ppid % 4 == 0):
                                        pid_val = xp_pid
                                        ppid_val = xp_ppid
                                        create_ts = _filetime_to_iso(struct.unpack_from("<Q", window, name_rel - 0x104)[0])

                        if pname:
                            low_n = pname.lower()
                            dedup_k = (low_n, pid_val)
                            if dedup_k in seen_proc_keys:
                                continue
                            if pid_val is None and seen_proc_names.get(low_n, 0) >= 1:
                                continue
                            seen_proc_keys.add(dedup_k)
                            seen_proc_names[low_n] = seen_proc_names.get(low_n, 0) + 1
                            processes.append(
                                {
                                    "name": pname,
                                    "pid": pid_val,
                                    "ppid": ppid_val,
                                    "create_time": create_ts,
                                    "offset": f"0x{base_off + idx:x}",
                                    "offset_int": base_off + idx,
                                    "source": "EPROCESS (Pro\\xe3)" if tag == b"Pro\xe3" else "EPROCESS (Proc)",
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

            # hivescan: `regf` headers on page boundaries across full RAM (parse real FILETIME, size, type, owner)
            if len(hives) < 32:
                for off in range(0, max(0, len(chunk) - 0x100), 0x1000):
                    if chunk[off : off + 4] == b"regf":
                        raw_name = chunk[off + 0x30 : off + 0x70]
                        try:
                            hname = raw_name.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
                        except Exception:
                            hname = ""
                        lw_ft = struct.unpack_from("<Q", chunk, off + 0x0C)[0]
                        maj_v, min_v = struct.unpack_from("<II", chunk, off + 0x14)
                        bins_sz = struct.unpack_from("<I", chunk, off + 0x28)[0]
                        htype, howner = _classify_hive_name(hname)
                        hives.append(
                            {
                                "offset": f"0x{base_off + off:x}",
                                "offset_int": base_off + off,
                                "name": hname or "registry_hive",
                                "hive_type": htype,
                                "owner": howner,
                                "last_write_utc": _filetime_to_iso(lw_ft),
                                "version": f"{maj_v}.{min_v}" if maj_v <= 10 and min_v <= 20 else "",
                                "size": bins_sz if bins_sz <= 512 * 1024 * 1024 else 0,
                            }
                        )
                        if len(hives) >= 32:
                            break

            # RFC 7468 PEM private key structural framing across full RAM
            if "pem_private_key" not in seen_alert_types and b"PRIVATE KEY-----" in chunk:
                m_pk = _PEM_KEY_RE.search(chunk)
                if m_pk:
                    seen_alert_types.add("pem_private_key")
                    snippet = m_pk.group(0).decode("ascii", errors="replace")[:90]
                    alerts.append({"severity": "high", "type": "structural:pem_private_key", "detail": f"@ 0x{base_off + m_pk.start():x}: {snippet}"})

            # Quick .onion scan across full RAM (with exact offset & context snippet)
            if b".onion" in chunk:
                dec_chunk = chunk.decode("latin-1", errors="ignore")
                for m_on in _ONION_RE.finditer(dec_chunk):
                    on_l = m_on.group(0).lower()
                    if len(onions) < _MAX_INDICATORS:
                        onions.add(on_l)
                    s0 = max(0, m_on.start() - 32)
                    s1 = min(len(dec_chunk), m_on.end() + 48)
                    ctx_s = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in dec_chunk[s0:s1]).strip()
                    _add_endpoint(on_l, "TOR_ONION", base_off + m_on.start(), ctx_s)

            # Full ASCII + UTF-16LE string / URL / IP / cmdline scan up to string_limit
            if base_off < string_limit:
                for m in re.finditer(rb"[\x20-\x7e]{6,256}", chunk):
                    _scan_str(m.group(0).decode("ascii", errors="ignore"), base_off + m.start(), "ASCII")
                for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,200}", chunk):
                    _scan_str(m.group(0).decode("utf-16le", errors="ignore"), base_off + m.start(), "UTF-16LE")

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

    # Also extract user names from recovered registry hive paths (e.g. `Documents and Settings\donny\ntuser.dat`)
    for hv in hives:
        for mu in _USER_PROFILE_RE.findall(hv.get("name", "")):
            u_clean = mu.strip()
            if u_clean and u_clean.lower() not in _SKIP_USERS:
                users.add(u_clean)

    hostname = envars.get("COMPUTERNAME") or wmi_hostname or envars.get("LOGONSERVER", "").lstrip("\\") or ""

    # Sort processes: real PIDs first (ascending), then unlinked processes
    processes.sort(key=lambda p: (0 if p.get("pid") is not None else 1, p.get("pid") or 0, p["name"].lower()))

    # Walk real hardware page tables (CR3 -> PEB -> RTL_USER_PROCESS_PARAMETERS) for Windows dumps — ZERO regexes!
    if os_hint == "Windows":
        peb_cmds, peb_envs = _walk_windows_pebs(path, processes, bits=bits)
        if peb_cmds:
            # Prefer real kernel PEB CommandLines over raw regex string matches
            cmdlines = peb_cmds
        if peb_envs:
            # Merge real PEB Environment block (taking priority over raw string scan)
            merged_env = dict(peb_envs)
            for ek, ev in envars.items():
                if ek not in merged_env:
                    merged_env[ek] = ev
            envars = merged_env
            if peb_envs.get("COMPUTERNAME"):
                hostname = peb_envs["COMPUTERNAME"]
            if peb_envs.get("USERNAME") and peb_envs["USERNAME"].lower() not in _SKIP_USERS:
                users.add(peb_envs["USERNAME"])

    # Build hierarchical Process Tree (pstree) using real PID/PPID links
    proc_by_pid: dict[int, dict[str, Any]] = {}
    tree_nodes: list[dict[str, Any]] = []
    for p in processes:
        node = {
            "name": p["name"],
            "pid": p.get("pid"),
            "ppid": p.get("ppid"),
            "create_time": p.get("create_time", ""),
            "offset": p["offset"],
            "children": [],
        }
        tree_nodes.append(node)
        if p.get("pid") is not None and p["pid"] not in proc_by_pid:
            proc_by_pid[p["pid"]] = node

    process_tree: list[dict[str, Any]] = []
    for node in tree_nodes:
        ppid = node.get("ppid")
        if ppid is not None and ppid in proc_by_pid and proc_by_pid[ppid] is not node:
            proc_by_pid[ppid]["children"].append(node)
        else:
            process_tree.append(node)

    # Build browsable in-memory File Directory Tree (`filescan` grouped by folder)
    file_tree: dict[str, list[str]] = {}
    for fp in sorted(exe_paths):
        if fp.startswith("/"):
            folder, fname = fp.rsplit("/", 1) if "/" in fp[1:] else ("/", fp.lstrip("/"))
        else:
            norm = fp.replace("/", "\\")
            if "\\" in norm:
                folder, fname = norm.rsplit("\\", 1)
            else:
                folder, fname = "(root)", norm
        file_tree.setdefault(folder, [])
        if fname and fname not in file_tree[folder]:
            file_tree[folder].append(fname)

    # Only use Windows OS edition string when OS family is actually Windows (avoids BootCamp/EFI strings on macOS)
    display_os = (os_edition if os_hint == "Windows" else "") or (banners[0] if banners else os_hint)
    if os_hint == "macOS" and banners:
        m_dv = re.search(r"Darwin Kernel Version (\d+)\.(\d+)\.(\d+)", banners[0])
        if m_dv:
            maj = int(m_dv.group(1))
            osx_map = {13: "OS X 10.9 Mavericks", 14: "OS X 10.10 Yosemite", 15: "OS X 10.11 El Capitan", 16: "macOS 10.12 Sierra", 17: "macOS 10.13 High Sierra", 18: "macOS 10.14 Mojave", 19: "macOS 10.15 Catalina", 20: "macOS 11 Big Sur", 21: "macOS 12 Monterey", 22: "macOS 13 Ventura", 23: "macOS 14 Sonoma", 24: "macOS 15 Sequoia"}
            osx_name = osx_map.get(maj, f"macOS (Darwin {m_dv.group(1)}.{m_dv.group(2)})")
            display_os = f"{osx_name} — Darwin {m_dv.group(1)}.{m_dv.group(2)}.{m_dv.group(3)}"

    system_info = {
        "os": display_os,
        "os_family": os_hint,
        "bits": bits,
        "ram_mb": round(file_size / (1024 * 1024), 1),
        "cpu_model": cpu_model or "Unknown",
        "processors": header_info.get("processors") or 0,
        "hypervisor": hypervisor or "Bare Metal / Unknown",
        "hostname": hostname or "Unknown",
        "users": sorted(users)[:24],
        "system_time_utc": header_info.get("system_time_utc") or "",
        "dtb_cr3": header_info.get("dtb_cr3") or "",
    }

    # Correlate kernel connections with discovered process names & extract victim local LAN IPs
    pid_to_proc = {p["pid"]: p for p in processes if p.get("pid") is not None}
    local_ips: set[str] = set()
    for cn in connections:
        pr_match = pid_to_proc.get(cn.get("pid"))
        if pr_match:
            cn["process"] = pr_match["name"]
            cn["process_offset"] = pr_match["offset"]
        else:
            cn["process"] = f"PID {cn.get('pid')}"
        lip = cn.get("local_ip") or ""
        if lip and lip not in ("0.0.0.0", "127.0.0.1") and not lip.startswith("127."):
            local_ips.add(lip)
    connections.sort(key=lambda c: (0 if c["state"] == "ESTABLISHED" else 1, c.get("local_port") or 0))
    _risk_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    endpoints.sort(key=lambda e: (_risk_rank.get(e.get("risk", "info"), 3), e["type"], e["indicator"]))

    # Correlate every email/wallet artifact with its source PE/ELF/Mach-O module, Registry Hive, or Process + timestamp
    for art in artifact_entries:
        aoff = art["offset_int"]
        # 1) Inside a carved PE/ELF/Mach-O module?
        src_mod = next(
            (m for m in modules if m["offset_int"] <= aoff < m["offset_int"] + max(m.get("size_of_image") or 0, 0x200000)),
            None,
        )
        if src_mod:
            art["source_file"] = f"{src_mod['name']} ({src_mod['kind']})"
            art["timestamp_utc"] = src_mod.get("compile_time") or ""
            continue
        # 2) Inside a Registry Hive (`regf`)?
        src_hive = next(
            (h for h in hives if h["offset_int"] <= aoff < h["offset_int"] + max(h.get("size") or 0, 0x40000)),
            None,
        )
        if src_hive:
            art["source_file"] = f"Registry Hive: {src_hive['name']}"
            art["timestamp_utc"] = src_hive.get("last_write_utc") or ""
            continue
        # 3) Near a known Process EPROCESS?
        src_proc = next((p for p in processes if abs(p["offset_int"] - aoff) <= 0x40000), None)
        if src_proc:
            art["source_file"] = f"Process: {src_proc['name']} (PID {src_proc.get('pid')})"
            art["timestamp_utc"] = src_proc.get("create_time") or ""
            continue
        art["source_file"] = f"Unmapped RAM Page @ 0x{aoff & ~0xFFF:x}"
        art["timestamp_utc"] = header_info.get("system_time_utc") or ""
    artifact_entries.sort(key=lambda a: (_risk_rank.get(a.get("risk", "info"), 3), a["kind"], a["value"].lower()))

    # Pattern-free RAM heuristics (headerless shellcode, modal-XOR auto-unmask, ciphertext hotspots, process-graph behavior)
    from sandanalyze.heuristic_engine import analyze_memory_heuristics

    mem_heuristics = analyze_memory_heuristics(path, processes=processes, bits=bits, max_scan_mb=min(max_scan_mb + 32, 128))
    for hf in mem_heuristics.get("findings", []):
        alerts.append({"severity": hf["severity"], "type": f"heuristic:{hf['category']}", "detail": f"{hf['title']} — {hf['detail']}"})

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "scanned_bytes": full_limit,
        "truncated": file_size > full_limit,
        "format": fmt,
        "os_hint": os_hint,
        "bits": bits,
        "hostname": hostname,
        "system_info": system_info,
        "heuristics": mem_heuristics,
        "users": sorted(users)[:24],
        "envars": envars,
        "drivers": sorted(drivers)[:60],
        "driver_entries": sorted(driver_entries, key=lambda d: d["name"].lower())[:60],
        "persistence": sorted(persistence)[:40],
        "persistence_entries": sorted(persistence_entries, key=lambda p: (_risk_rank.get(p.get("risk", "info"), 3), p["key"].lower()))[:40],
        "emails": sorted(emails)[:40],
        "wallets": sorted(wallets)[:20],
        "artifact_entries": artifact_entries[:60],
        "header": header_info,
        "lime_ranges": lime_ranges,
        "kernel_banners": banners,
        "processes": processes[:120],
        "process_tree": process_tree[:80],
        "executable_paths": sorted(exe_paths)[:80],
        "file_tree": dict(list(file_tree.items())[:60]),
        "modules": modules,
        "hives": hives,
        "cmdlines": cmdlines,
        "network": {
            "pool_tags": net_pool_counts,
            "local_ips": sorted(local_ips),
            "connections": connections,
            "http_requests": http_requests,
            "endpoints": endpoints,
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
            "driver_count": len(drivers),
            "hive_count": len(hives),
            "user_count": len(users),
            "file_count": len(exe_paths),
            "cmdline_count": len(cmdlines),
            "url_count": len(urls),
            "onion_count": len(onions),
            "ip_count": len(ips),
            "alert_count": len(alerts),
        },
    }


def inspect_memory_process(path: str, offset: int | None = None, name: str | None = None) -> dict[str, Any]:
    """Deep Volatility-style inspection of a single process in a RAM dump (double-click view & MCP tool)."""
    mf = analyze_memory_image(path, max_scan_mb=64)
    target = None
    for p in mf.get("processes", []):
        if offset is not None and p.get("offset_int") == offset:
            target = p
            break
    if target is None and name:
        low = name.strip().lower()
        target = next((p for p in mf.get("processes", []) if p["name"].lower() == low or low in p["name"].lower()), None)
    if target is None and offset is None:
        raise ValueError(f"Process not found in memory image: {name}")

    off = offset if offset is not None else int(target["offset"], 16)
    pname = target["name"] if target else (name or f"proc_0x{off:x}")
    base_name = os.path.splitext(pname)[0].lower()

    file_size = os.path.getsize(path)
    win_start = max(0, off - 0x1000)
    win_len = min(0x6000, file_size - win_start)
    with open(path, "rb") as f:
        f.seek(win_start)
        region = f.read(win_len)
        f.seek(off)
        eproc_head = f.read(256)

    # Extract ASCII + UTF-16LE strings from the process's local memory neighborhood
    local_strings: list[str] = []
    seen_s: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e]{5,140}", region):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if s and s not in seen_s:
            seen_s.add(s)
            local_strings.append(s)
        if len(local_strings) >= 60:
            break
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,120}", region):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if s and s not in seen_s:
            seen_s.add(s)
            local_strings.append(s)
        if len(local_strings) >= 90:
            break

    related_files = [fp for fp in mf.get("executable_paths", []) if base_name in fp.lower()][:20]
    related_cmds = [c for c in mf.get("cmdlines", []) if base_name in c["command"].lower()][:15]
    # Find children & parent from process list
    pid = target.get("pid") if target else None
    ppid = target.get("ppid") if target else None
    parent = next((p for p in mf.get("processes", []) if ppid is not None and p.get("pid") == ppid), None)
    children = [p for p in mf.get("processes", []) if pid is not None and p.get("ppid") == pid]

    # Walk real PEB.Ldr -> InLoadOrderModuleList (Volatility `dlllist`) + hardware page-table `malfind`!
    loaded_dlls: list[dict[str, Any]] = []
    malfind_hits: list[dict[str, Any]] = []
    if target and target.get("cr3") and target.get("peb"):
        cr3_val = int(target["cr3"], 16)
        peb_val = int(target["peb"], 16)
        pmode = target.get("paging_mode") or ("x64" if mf.get("bits") == 64 else "x86")
        try:
            loaded_dlls = _walk_process_dlllist(path, cr3_val, peb_val, pmode)
        except Exception:
            loaded_dlls = []
        try:
            malfind_hits = _scan_process_malfind(path, cr3_val, peb_val, pmode, loaded_dlls)
        except Exception:
            malfind_hits = []

    return {
        "process": target or {"name": pname, "offset": f"0x{off:x}", "pid": pid, "ppid": ppid},
        "parent": {"name": parent["name"], "pid": parent.get("pid"), "offset": parent["offset"]} if parent else None,
        "children": [{"name": c["name"], "pid": c.get("pid"), "offset": c["offset"]} for c in children[:20]],
        "loaded_dlls": loaded_dlls,
        "malfind": malfind_hits,
        "related_files": related_files,
        "related_cmdlines": related_cmds,
        "local_strings": local_strings,
        "eprocess_hex": eproc_head.hex(),
        "offset": f"0x{off:x}",
    }


def browse_memory_files(path: str, query: str = "") -> dict[str, Any]:
    """Browse and filter in-memory recovered files & directories from a RAM dump."""
    mf = analyze_memory_image(path, max_scan_mb=64)
    q = (query or "").strip().lower()
    all_files = mf.get("executable_paths", [])
    matched = [f for f in all_files if not q or q in f.lower()]
    tree: dict[str, list[str]] = {}
    for fp in matched:
        norm = fp.replace("/", "\\")
        folder, fname = norm.rsplit("\\", 1) if "\\" in norm else ("(root)", norm)
        tree.setdefault(folder, []).append(fname)
    return {
        "query": query,
        "total_files": len(matched),
        "folders": len(tree),
        "file_tree": tree,
        "files": matched[:120],
    }


def inspect_memory_module(
    path: str,
    offset: int | None = None,
    name: str | None = None,
    index: int | None = None,
) -> dict[str, Any]:
    """Deep inspection of a single in-memory PE/ELF/Mach-O module or kernel driver (double-click modal & MCP)."""
    mf = analyze_memory_image(path, max_scan_mb=64)
    mods = mf.get("modules", [])
    drvs = mf.get("driver_entries", [])

    target: dict[str, Any] | None = None
    is_driver_entry = False

    if index is not None and 0 <= index < len(mods):
        target = mods[index]
    if target is None and offset is not None:
        target = next((m for m in mods if m.get("offset_int") == offset), None)
        if target is None:
            target = next((d for d in drvs if d.get("offset_int") == offset), None)
            if target is not None:
                is_driver_entry = True
    if target is None and name:
        low = name.strip().lower()
        target = next((m for m in mods if m.get("name", "").lower() == low or low in m.get("name", "").lower()), None)
        if target is None:
            target = next((d for d in drvs if d.get("name", "").lower() == low or low in d.get("name", "").lower()), None)
            if target is not None:
                is_driver_entry = True

    if target is None and offset is None:
        raise ValueError(f"Module/driver not found in memory image: {name}")

    off = offset if offset is not None else int(target["offset"], 16)
    mname = target.get("name") if target else (name or f"module_0x{off:x}")
    file_size = os.path.getsize(path)
    win_start = max(0, off)
    win_len = min(0x10000, file_size - win_start)
    with open(path, "rb") as f:
        f.seek(win_start)
        region = f.read(win_len)
        head_256 = region[:256]

    # Re-parse live PE meta if region begins with MZ/PE
    pe_meta: dict[str, Any] = {}
    if len(region) >= 0x44 and region[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", region, 0x3C)[0]
        if 0x40 <= e_lfanew <= 0x400 and e_lfanew + 24 < len(region) and region[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            pe_meta = _extract_pe_module_meta(region, 0, e_lfanew)

    local_strings: list[str] = []
    seen_s: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e]{5,140}", region[: min(len(region), 0x8000)]):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if s and s not in seen_s:
            seen_s.add(s)
            local_strings.append(s)
        if len(local_strings) >= 60:
            break
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,120}", region[: min(len(region), 0x8000)]):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if s and s not in seen_s:
            seen_s.add(s)
            local_strings.append(s)
        if len(local_strings) >= 90:
            break

    base_stem = os.path.splitext(mname)[0].lower()
    related_files = [fp for fp in mf.get("executable_paths", []) if base_stem and base_stem in fp.lower()][:20]
    related_drivers = [d for d in drvs if base_stem and base_stem in d["name"].lower()][:10]

    return {
        "module": target or {"name": mname, "offset": f"0x{off:x}", "kind": "Driver" if is_driver_entry else "Module"},
        "is_driver_entry": is_driver_entry,
        "offset": f"0x{off:x}",
        "index": target.get("index") if (target and not is_driver_entry) else None,
        "sections": pe_meta.get("section_list") or (target.get("section_list") if target else []) or [],
        "pdb": pe_meta.get("pdb") or (target.get("pdb") if target else "") or "",
        "subsystem": pe_meta.get("subsystem") or (target.get("subsystem") if target else "") or "",
        "entry_point": pe_meta.get("entry_point") or (target.get("entry_point") if target else "") or "",
        "related_files": related_files,
        "related_drivers": related_drivers,
        "local_strings": local_strings,
        "header_hex": head_256.hex(),
    }


def inspect_memory_network_item(
    path: str,
    offset: int | None = None,
    indicator: str = "",
) -> dict[str, Any]:
    """ANY.RUN-style deep inspection of a single network connection, HTTP request, IP, domain, URL, or .onion in RAM."""
    mf = analyze_memory_image(path, max_scan_mb=64)
    net = mf.get("network", {})
    low_ind = (indicator or "").strip().lower()

    matched_conn = next(
        (c for c in net.get("connections", []) if (offset is not None and c.get("offset_int") == offset) or (low_ind and (low_ind in c.get("local_ip", "").lower() or low_ind in c.get("remote_ip", "").lower()))),
        None,
    )
    matched_http = next(
        (h for h in net.get("http_requests", []) if (offset is not None and h.get("offset_int") == offset) or (low_ind and (low_ind in h.get("host", "").lower() or low_ind in h.get("path", "").lower()))),
        None,
    )
    matched_ep = next(
        (e for e in net.get("endpoints", []) if (offset is not None and e.get("offset_int") == offset) or (low_ind and low_ind == e.get("indicator", "").lower())),
        None,
    )

    off = offset
    if off is None:
        if matched_conn:
            off = matched_conn.get("offset_int")
        elif matched_http:
            off = matched_http.get("offset_int")
        elif matched_ep:
            off = matched_ep.get("offset_int")

    local_strings: list[str] = []
    head_256 = b""
    if off is not None:
        file_size = os.path.getsize(path)
        win_start = max(0, off - 0x800)
        win_len = min(0x2800, file_size - win_start)
        with open(path, "rb") as f:
            f.seek(win_start)
            region = f.read(win_len)
            f.seek(off)
            head_256 = f.read(256)
        seen_s: set[str] = set()
        for m in re.finditer(rb"[\x20-\x7e]{5,160}", region):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if s and s not in seen_s:
                seen_s.add(s)
                local_strings.append(s)
            if len(local_strings) >= 50:
                break
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,120}", region):
            s = m.group(0).decode("utf-16le", errors="ignore").strip()
            if s and s not in seen_s:
                seen_s.add(s)
                local_strings.append(s)
            if len(local_strings) >= 75:
                break

    # Correlate related connections / URLs mentioning the same indicator
    related_urls = [u for u in net.get("urls", []) if low_ind and low_ind in u.lower()][:20]
    related_conns = [c for c in net.get("connections", []) if low_ind and (low_ind in c.get("local_ip", "").lower() or low_ind in c.get("remote_ip", "").lower())][:15]

    return {
        "indicator": indicator or (matched_ep["indicator"] if matched_ep else (f"{matched_conn['local_ip']}:{matched_conn['local_port']}" if matched_conn else "")),
        "offset": f"0x{off:x}" if off is not None else "",
        "connection": matched_conn,
        "http_request": matched_http,
        "endpoint": matched_ep,
        "related_urls": related_urls,
        "related_connections": related_conns,
        "local_strings": local_strings,
        "raw_hex": head_256.hex(),
    }


def inspect_memory_artifact(
    path: str,
    offset: int | None = None,
    kind: str = "artifact",
    value: str = "",
) -> dict[str, Any]:
    """Deep inspection of a recovered command line, registry hive (`regf`), or persistence key in RAM."""
    mf = analyze_memory_image(path, max_scan_mb=64)
    local_strings: list[str] = []
    head_256 = b""

    if offset is not None:
        file_size = os.path.getsize(path)
        # For `regf` hives, read forward into the first hbin (up to 16 KB) to recover real subkey/value names!
        if kind == "hive":
            win_start = max(0, offset)
            win_len = min(0x5000, file_size - win_start)
        else:
            win_start = max(0, offset - 0x800)
            win_len = min(0x2800, file_size - win_start)
        with open(path, "rb") as f:
            f.seek(win_start)
            region = f.read(win_len)
            f.seek(offset)
            head_256 = f.read(256)
        seen_s: set[str] = set()
        for m in re.finditer(rb"[\x20-\x7e]{4,160}", region):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if s and s not in seen_s:
                seen_s.add(s)
                local_strings.append(s)
            if len(local_strings) >= 60:
                break
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,120}", region):
            s = m.group(0).decode("utf-16le", errors="ignore").strip()
            if s and s not in seen_s:
                seen_s.add(s)
                local_strings.append(s)
            if len(local_strings) >= 90:
                break

    item_meta: dict[str, Any] = {}
    if kind == "cmdline":
        item_meta = next((c for c in mf.get("cmdlines", []) if offset is not None and c.get("offset_int") == offset), {})
    elif kind == "hive":
        item_meta = next((h for h in mf.get("hives", []) if offset is not None and h.get("offset_int") == offset), {})
    elif kind == "persistence":
        item_meta = next((p for p in mf.get("persistence_entries", []) if offset is not None and p.get("offset_int") == offset), {})
    elif kind == "email_wallet":
        item_meta = next((a for a in mf.get("artifact_entries", []) if offset is not None and a.get("offset_int") == offset), {})

    return {
        "kind": kind,
        "value": value or item_meta.get("command") or item_meta.get("name") or item_meta.get("key") or "",
        "offset": f"0x{offset:x}" if offset is not None else "",
        "meta": item_meta,
        "local_strings": local_strings,
        "raw_hex": head_256.hex(),
    }
