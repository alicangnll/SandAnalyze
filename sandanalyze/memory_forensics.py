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
import os
import re
import struct
from typing import Any
from urllib.parse import urlparse

from sandanalyze.cache import API_ANALYSIS_CACHE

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
    r"(?:[A-Za-z]:\\|\\Device\\HarddiskVolume\d+\\|\\SystemRoot\\)[^\x00\r\n\"'<>|]{3,160}\.(?:exe|dll|sys|ps1|bat|vbs|wnry|doc|docx|pdf|zip|tmp|dat)",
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
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{2,40}@[A-Za-z0-9.-]{2,40}\.[A-Za-z]{2,10}\b")
_BTC_RE = re.compile(r"\b(?:1[1-9A-HJ-NP-Za-km-z]{25,34}|bc1q[a-z0-9]{38,58})\b")
_CPU_MODEL_RE = re.compile(
    rb"(?:Intel\(R\)\s+(?:Core|Xeon|Pentium|Celeron)[^\x00\r\n]{2,60}|AMD\s+(?:Ryzen|EPYC|Athlon|FX|Opteron)[^\x00\r\n]{2,60}|QEMU\s+Virtual\s+CPU[^\x00\r\n]{0,40}|Apple\s+M\d[^\x00\r\n]{0,30})"
)
_WIN_OS_VER_RE = re.compile(
    rb"Microsoft Windows (?:XP|Vista|7|8(?:\.1)?|10|11|Server \d{4})[^\x00|\r\n]{0,40}"
)
_WIN_OS_UTF16_RE = re.compile(
    rb"W\x00i\x00n\x00d\x00o\x00w\x00s\x00 \x00(?:1\x00[01]\x00|S\x00e\x00r\x00v\x00e\x00r\x00 \x002\x000\x00\d\x00\d\x00)(?:[\x20-\x7e]\x00){0,32}"
)
_WMI_HOST_RE = re.compile(rb"Win32_ComputerSystem\x00{1,4}([A-Z0-9][A-Z0-9_\-]{3,23})\x00")
_EPROCESS_NAME_RE = re.compile(rb"^([@A-Za-z0-9_\-. ]{2,15})\x00")
_HYPERVISOR_MARKERS = [
    ("VirtualBox", (b"VBOX", b"VirtualBox", b"VBoxGuest", b"VBoxMouse")),
    ("VMware", (b"VMware", b"VMXh", b"vmmouse")),
    ("QEMU/KVM", (b"QEMU", b"KVMKVMKVM", b"BOCHS")),
    ("Hyper-V", (b"Microsoft Hv", b"VMBus")),
]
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
    cmdlines: list[dict[str, Any]] = []
    exe_paths: set[str] = set()
    users: set[str] = set()
    envars: dict[str, str] = {}
    drivers: set[str] = set()
    driver_entries: list[dict[str, Any]] = []
    seen_driver_names: set[str] = set()
    persistence: set[str] = set()
    emails: set[str] = set()
    wallets: set[str] = set()
    seen_cmd: set[str] = set()
    seen_sock: set[str] = set()
    net_pool_counts = {"TcpE": 0, "TcpL": 0, "UdpA": 0, "TCPT": 0, "TCPA": 0}
    alerts: list[dict[str, str]] = []
    seen_alert_types: set[str] = set()

    _SKIP_USERS = {"all users", "default", "default user", "public", "networkservice", "localservice", "systemprofile", "shared"}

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
        if len(persistence) < 40:
            for mp in _PERSIST_RE.findall(txt):
                persistence.add(mp.strip()[:140])
        if "@" in txt and len(emails) < 40:
            for me in _EMAIL_RE.findall(txt):
                if not me.lower().endswith((".png", ".jpg", ".gif", ".exe", ".dll")):
                    emails.add(me)
        if len(wallets) < 20 and ("1" in txt or "bc1q" in txt):
            for mw in _BTC_RE.findall(txt):
                if any(c.isdigit() for c in mw) and any(c.isalpha() for c in mw):
                    wallets.add(mw)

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

            # Pool tag counts across full RAM
            for tag_k, tag_b in (("TcpE", b"TcpE"), ("TcpL", b"TcpL"), ("UdpA", b"UdpA"), ("TCPT", b"TCPT"), ("TCPA", b"TCPA")):
                net_pool_counts[tag_k] += chunk.count(tag_b)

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

    # Also extract user names from recovered registry hive paths (e.g. `Documents and Settings\donny\ntuser.dat`)
    for hv in hives:
        for mu in _USER_PROFILE_RE.findall(hv.get("name", "")):
            u_clean = mu.strip()
            if u_clean and u_clean.lower() not in _SKIP_USERS:
                users.add(u_clean)

    hostname = envars.get("COMPUTERNAME") or wmi_hostname or envars.get("LOGONSERVER", "").lstrip("\\") or ""

    # Sort processes: real PIDs first (ascending), then unlinked processes
    processes.sort(key=lambda p: (0 if p.get("pid") is not None else 1, p.get("pid") or 0, p["name"].lower()))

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
        "emails": sorted(emails)[:40],
        "wallets": sorted(wallets)[:20],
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

    return {
        "process": target or {"name": pname, "offset": f"0x{off:x}", "pid": pid, "ppid": ppid},
        "parent": {"name": parent["name"], "pid": parent.get("pid"), "offset": parent["offset"]} if parent else None,
        "children": [{"name": c["name"], "pid": c.get("pid"), "offset": c["offset"]} for c in children[:20]],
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
