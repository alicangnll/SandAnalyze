"""API catalogs ported from Spectra: capabilities, ATT&CK, anti-debugging and bug sinks.

SandAnalyze's heuristic engine is signature-free on purpose: it measures structure and entropy
instead of matching names. That is the right tool for unknown threats, but it cannot answer the
questions an analyst asks about a known interface: *what can this binary do* through the APIs it
imports, *which ATT&CK technique* is that, *does it look for a debugger*, and *which classic bug
sinks* does it call. Spectra's catalogs answer those, and this module reads them from the binary
itself (imports, exported symbols and, for x86, the code) or from a sandbox report (the API calls
a job actually observed).

An import shows what a binary *can* do, not what it did; the ATT&CK IDs name the technique the
API is typically used for and are indicative, not a classification of the sample.
"""

from __future__ import annotations

import os
from typing import Any, Iterable

from sandanalyze.binary_facts import MiB, api_callers, binary_facts

ATTACK_NAMES = {
    "T1055": "Process Injection",
    "T1005": "Data from Local System",
    "T1059": "Command and Scripting Interpreter",
    "T1547": "Boot Autostart Execution",
    "T1012": "Query Registry",
    "T1083": "File and Directory Discovery",
    "T1071": "Application Layer Protocol",
    "T1573": "Encrypted Channel",
    "T1014": "Rootkit",
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
CATEGORY_ORDER = [
    "process_injection",
    "code_injection",
    "memory_manipulation",
    "process_manipulation",
    "crypto",
    "network",
    "registry",
    "file_system",
    "anti_analysis",
]
CODE_SCAN_BYTES = 8 * MiB
DEFAULT_MAX_MB = 64

# Windows and POSIX APIs that reveal a malware capability: category, severity, description and
# the MITRE ATT&CK technique the API is typically used for. Ported from Spectra, with one
# correction: crypto APIs map to T1573 instead of the retired T1020.
SUSPICIOUS_APIS = {
    "CreateRemoteThread": {"category": "process_injection", "severity": "critical", "description": "Injects code into remote process", "mitre": "T1055"},
    "WriteProcessMemory": {"category": "process_injection", "severity": "critical", "description": "Writes to remote process memory", "mitre": "T1055"},
    "ReadProcessMemory": {"category": "process_injection", "severity": "high", "description": "Reads from remote process memory", "mitre": "T1005"},
    "VirtualAllocEx": {"category": "process_injection", "severity": "critical", "description": "Allocates memory in remote process", "mitre": "T1055"},
    "NtAllocateVirtualMemory": {"category": "process_injection", "severity": "critical", "description": "Allocates memory in remote process", "mitre": "T1055"},
    "NtWriteVirtualMemory": {"category": "process_injection", "severity": "critical", "description": "Writes to remote process memory", "mitre": "T1055"},
    "NtReadVirtualMemory": {"category": "process_injection", "severity": "high", "description": "Reads from remote process memory", "mitre": "T1005"},
    "NtCreateThreadEx": {"category": "process_injection", "severity": "critical", "description": "Creates thread in remote process", "mitre": "T1055"},
    "RtlCreateUserThread": {"category": "process_injection", "severity": "critical", "description": "Creates thread in remote process", "mitre": "T1055"},
    "QueueUserAPC": {"category": "process_injection", "severity": "high", "description": "Queues APC to remote thread", "mitre": "T1055"},
    "NtQueueApcThread": {"category": "process_injection", "severity": "high", "description": "Queues APC to remote thread", "mitre": "T1055"},
    "SetWindowsHookEx": {"category": "code_injection", "severity": "high", "description": "Sets Windows hook for code injection", "mitre": "T1055"},
    "SetWindowsHookExA": {"category": "code_injection", "severity": "high", "description": "Sets Windows hook for code injection", "mitre": "T1055"},
    "SetWindowsHookExW": {"category": "code_injection", "severity": "high", "description": "Sets Windows hook for code injection", "mitre": "T1055"},
    "VirtualProtect": {"category": "memory_manipulation", "severity": "high", "description": "Changes memory protection (RWX)", "mitre": "T1055"},
    "VirtualProtectEx": {"category": "memory_manipulation", "severity": "high", "description": "Changes remote memory protection", "mitre": "T1055"},
    "NtProtectVirtualMemory": {"category": "memory_manipulation", "severity": "high", "description": "Changes memory protection", "mitre": "T1055"},
    "CreateProcess": {"category": "process_manipulation", "severity": "medium", "description": "Creates new process", "mitre": "T1059"},
    "CreateProcessA": {"category": "process_manipulation", "severity": "medium", "description": "Creates new process", "mitre": "T1059"},
    "CreateProcessW": {"category": "process_manipulation", "severity": "medium", "description": "Creates new process", "mitre": "T1059"},
    "ShellExecute": {"category": "process_manipulation", "severity": "medium", "description": "Executes program/file", "mitre": "T1059"},
    "ShellExecuteA": {"category": "process_manipulation", "severity": "medium", "description": "Executes program/file", "mitre": "T1059"},
    "ShellExecuteW": {"category": "process_manipulation", "severity": "medium", "description": "Executes program/file", "mitre": "T1059"},
    "WinExec": {"category": "process_manipulation", "severity": "medium", "description": "Executes program", "mitre": "T1059"},
    "NtCreateProcess": {"category": "process_manipulation", "severity": "medium", "description": "Creates new process", "mitre": "T1059"},
    "NtCreateProcessEx": {"category": "process_manipulation", "severity": "medium", "description": "Creates new process", "mitre": "T1059"},
    "NtCreateThread": {"category": "process_manipulation", "severity": "high", "description": "Creates new thread", "mitre": "T1055"},
    "RegCreateKey": {"category": "registry", "severity": "medium", "description": "Creates registry key", "mitre": "T1547"},
    "RegCreateKeyA": {"category": "registry", "severity": "medium", "description": "Creates registry key", "mitre": "T1547"},
    "RegCreateKeyW": {"category": "registry", "severity": "medium", "description": "Creates registry key", "mitre": "T1547"},
    "RegSetValue": {"category": "registry", "severity": "medium", "description": "Sets registry value", "mitre": "T1547"},
    "RegSetValueEx": {"category": "registry", "severity": "medium", "description": "Sets registry value", "mitre": "T1547"},
    "RegOpenKey": {"category": "registry", "severity": "low", "description": "Opens registry key", "mitre": "T1012"},
    "RegOpenKeyA": {"category": "registry", "severity": "low", "description": "Opens registry key", "mitre": "T1012"},
    "RegOpenKeyW": {"category": "registry", "severity": "low", "description": "Opens registry key", "mitre": "T1012"},
    "RegCloseKey": {"category": "registry", "severity": "low", "description": "Closes registry key", "mitre": "T1012"},
    "CreateFile": {"category": "file_system", "severity": "medium", "description": "Creates/opens file", "mitre": "T1005"},
    "CreateFileA": {"category": "file_system", "severity": "medium", "description": "Creates/opens file", "mitre": "T1005"},
    "CreateFileW": {"category": "file_system", "severity": "medium", "description": "Creates/opens file", "mitre": "T1005"},
    "DeleteFile": {"category": "file_system", "severity": "medium", "description": "Deletes file", "mitre": "T1005"},
    "DeleteFileA": {"category": "file_system", "severity": "medium", "description": "Deletes file", "mitre": "T1005"},
    "DeleteFileW": {"category": "file_system", "severity": "medium", "description": "Deletes file", "mitre": "T1005"},
    "CopyFile": {"category": "file_system", "severity": "medium", "description": "Copies file", "mitre": "T1005"},
    "CopyFileA": {"category": "file_system", "severity": "medium", "description": "Copies file", "mitre": "T1005"},
    "CopyFileW": {"category": "file_system", "severity": "medium", "description": "Copies file", "mitre": "T1005"},
    "MoveFile": {"category": "file_system", "severity": "medium", "description": "Moves file", "mitre": "T1005"},
    "MoveFileA": {"category": "file_system", "severity": "medium", "description": "Moves file", "mitre": "T1005"},
    "MoveFileW": {"category": "file_system", "severity": "medium", "description": "Moves file", "mitre": "T1005"},
    "FindFirstFile": {"category": "file_system", "severity": "low", "description": "Searches for files", "mitre": "T1083"},
    "FindNextFile": {"category": "file_system", "severity": "low", "description": "Continues file search", "mitre": "T1083"},
    "InternetOpen": {"category": "network", "severity": "medium", "description": "Initializes WinINet", "mitre": "T1071"},
    "InternetOpenA": {"category": "network", "severity": "medium", "description": "Initializes WinINet", "mitre": "T1071"},
    "InternetOpenW": {"category": "network", "severity": "medium", "description": "Initializes WinINet", "mitre": "T1071"},
    "InternetConnect": {"category": "network", "severity": "high", "description": "Establishes HTTP/FTP connection", "mitre": "T1071"},
    "InternetConnectA": {"category": "network", "severity": "high", "description": "Establishes HTTP/FTP connection", "mitre": "T1071"},
    "InternetConnectW": {"category": "network", "severity": "high", "description": "Establishes HTTP/FTP connection", "mitre": "T1071"},
    "HttpOpenRequest": {"category": "network", "severity": "high", "description": "Opens HTTP request", "mitre": "T1071"},
    "HttpSendRequest": {"category": "network", "severity": "high", "description": "Sends HTTP request", "mitre": "T1071"},
    "HttpSendRequestA": {"category": "network", "severity": "high", "description": "Sends HTTP request", "mitre": "T1071"},
    "HttpSendRequestW": {"category": "network", "severity": "high", "description": "Sends HTTP request", "mitre": "T1071"},
    "socket": {"category": "network", "severity": "medium", "description": "Creates socket", "mitre": "T1071"},
    "connect": {"category": "network", "severity": "medium", "description": "Connects to remote host", "mitre": "T1071"},
    "send": {"category": "network", "severity": "medium", "description": "Sends data over socket", "mitre": "T1071"},
    "recv": {"category": "network", "severity": "medium", "description": "Receives data from socket", "mitre": "T1071"},
    "WSAStartup": {"category": "network", "severity": "low", "description": "Initializes Winsock", "mitre": "T1071"},
    "CryptAcquireContext": {"category": "crypto", "severity": "medium", "description": "Acquires crypto context", "mitre": "T1573"},
    "CryptCreateHash": {"category": "crypto", "severity": "medium", "description": "Creates hash object", "mitre": "T1573"},
    "CryptHashData": {"category": "crypto", "severity": "medium", "description": "Hashes data", "mitre": "T1573"},
    "CryptEncrypt": {"category": "crypto", "severity": "high", "description": "Encrypts data", "mitre": "T1573"},
    "CryptDecrypt": {"category": "crypto", "severity": "high", "description": "Decrypts data", "mitre": "T1573"},
    "CryptGenKey": {"category": "crypto", "severity": "medium", "description": "Generates crypto key", "mitre": "T1573"},
    "CryptImportKey": {"category": "crypto", "severity": "high", "description": "Imports crypto key", "mitre": "T1573"},
    "CryptExportKey": {"category": "crypto", "severity": "high", "description": "Exports crypto key", "mitre": "T1573"},
    "CryptDeriveKey": {"category": "crypto", "severity": "medium", "description": "Derives crypto key", "mitre": "T1573"},
    "CryptDestroyKey": {"category": "crypto", "severity": "low", "description": "Destroys crypto key", "mitre": "T1573"},
    "GetModuleHandle": {"category": "anti_analysis", "severity": "low", "description": "Gets module handle (can detect analysis)", "mitre": "T1014"},
    "GetModuleHandleA": {"category": "anti_analysis", "severity": "low", "description": "Gets module handle", "mitre": "T1014"},
    "GetModuleHandleW": {"category": "anti_analysis", "severity": "low", "description": "Gets module handle", "mitre": "T1014"},
    "LoadLibrary": {"category": "anti_analysis", "severity": "medium", "description": "Loads DLL dynamically", "mitre": "T1014"},
    "LoadLibraryA": {"category": "anti_analysis", "severity": "medium", "description": "Loads DLL dynamically", "mitre": "T1014"},
    "LoadLibraryW": {"category": "anti_analysis", "severity": "medium", "description": "Loads DLL dynamically", "mitre": "T1014"},
    "GetProcAddress": {"category": "anti_analysis", "severity": "high", "description": "Gets function address (API resolution)", "mitre": "T1014"},
}

# Imports through which a program notices a debugger.
ANTI_DEBUG_APIS = {
    "IsDebuggerPresent": {"category": "windows_api", "severity": "high", "description": "Checks if debugger is present via Windows API"},
    "CheckRemoteDebuggerPresent": {"category": "windows_api", "severity": "high", "description": "Checks if process is being debugged remotely"},
    "OutputDebugStringA": {"category": "windows_api", "severity": "medium", "description": "Can detect debugger by DebugBreak behavior"},
    "OutputDebugStringW": {"category": "windows_api", "severity": "medium", "description": "Can detect debugger by DebugBreak behavior"},
    "DebugBreak": {"category": "windows_api", "severity": "medium", "description": "Triggers breakpoint to detect debugger"},
    "ContinueDebugEvent": {"category": "windows_api", "severity": "medium", "description": "Can be used for anti-debugging"},
    "WaitForDebugEvent": {"category": "windows_api", "severity": "medium", "description": "Can be used for anti-debugging"},
    "UnhandledExceptionFilter": {"category": "exception", "severity": "high", "description": "Exception-based anti-debugging"},
    "SetUnhandledExceptionFilter": {"category": "exception", "severity": "high", "description": "Sets up exception-based anti-debug"},
    "AddVectoredExceptionHandler": {"category": "exception", "severity": "high", "description": "Vectored exception handler for anti-debug"},
    "RaiseException": {"category": "exception", "severity": "medium", "description": "Can trigger anti-debug via exceptions"},
    "NtQueryInformationProcess": {"category": "nt_api", "severity": "high", "description": "Queries ProcessDebugPort/ProcessDebugObjectHandle"},
    "NtSetInformationThread": {"category": "nt_api", "severity": "high", "description": "Can hide thread from debugger"},
    "NtQueryObject": {"category": "nt_api", "severity": "medium", "description": "Can detect debugger via object namespaces"},
    "NtClose": {"category": "nt_api", "severity": "medium", "description": "Invalid handle close to detect debugger"},
    "GetTickCount": {"category": "timing", "severity": "low", "description": "Timing check via tick count"},
    "QueryPerformanceCounter": {"category": "timing", "severity": "medium", "description": "High-resolution timing check"},
    "timeGetTime": {"category": "timing", "severity": "low", "description": "Timing check via multimedia timer"},
}

# x86 instructions that only anti-debugging, anti-VM or timing code has a reason to execute.
ANTI_DEBUG_INSTRUCTIONS = {
    "rdtsc": {"category": "timing", "severity": "medium", "description": "Read Time-Stamp Counter for timing checks"},
    "int 2d": {"category": "exception", "severity": "high", "description": "INT 2D exception-based anti-debug"},
    "int 3": {"category": "exception", "severity": "medium", "description": "Software breakpoint (can be anti-debug)"},
    "icebp": {"category": "exception", "severity": "high", "description": "ICEBP instruction (F1 byte) for anti-debug"},
    "str": {"category": "hardware", "severity": "medium", "description": "Store Task Register - detects hardware debug registers"},
    "sidt": {"category": "hardware", "severity": "medium", "description": "Store IDT - can detect debugger patches"},
    "sgdt": {"category": "hardware", "severity": "medium", "description": "Store GDT - can detect debugger modifications"},
    "smsw": {"category": "hardware", "severity": "low", "description": "Store Machine Status Word"},
}

# Classic bug sinks (taint sinks). The lstrcpy / lstrcat / wsprintf entries are a SandAnalyze
# addition for Windows binaries.
DANGEROUS_FUNCTIONS = {
    "strcpy": "Copies without bounds check - overflow if src > dst",
    "strcat": "Concatenates without bounds - overflow",
    "vsprintf": "Format string without bounds - overflow",
    "gets": "Reads without bounds - definite overflow",
    "strncpy": "Can overflow if no null terminator",
    "strncat": "Can overflow if no null terminator",
    "scanf": "Can overflow buffer with %s",
    "sscanf": "Can overflow with %s",
    "fscanf": "Can overflow with %s",
    "realpath": "Can overflow buffer",
    "memcpy": "Overflow if size > dest",
    "memmove": "Overflow if size > dest",
    "memset": "Overflow if size > dest",
    "bcopy": "Overflow if size > dest",
    "wcscat": "Wide char version of strcat",
    "wcscpy": "Wide char overflow",
    "mbscpy": "Multi-byte overflow",
    "printf": "Format string if format controlled",
    "fprintf": "Format string vulnerability",
    "sprintf": "Buffer overflow + format string",
    "snprintf": "Format string (rarely overflow)",
    "syslog": "Format string vulnerability",
    "setproctitle": "Format string vulnerability",
    "dprintf": "Format string vulnerability",
    "system": "Command injection if argument controlled",
    "popen": "Command injection",
    "execl": "Command injection",
    "execle": "Command injection",
    "execlp": "Command injection",
    "execv": "Command injection",
    "execvp": "Command injection",
    "execve": "Command injection",
    "fopen": "Path traversal if filename controlled",
    "open": "Path traversal",
    "opendir": "Path traversal",
    "access": "TOCTOU vulnerability",
    "stat": "Path traversal",
    "lstat": "Path traversal",
    "free": "Use-after-free if pointer used after",
    "kfree": "Kernel use-after-free",
    "dealloc": "Use-after-free",
    "release": "Use-after-free",
    "lstrcpyA": "Copies without bounds check - overflow if src > dst",
    "lstrcpyW": "Copies without bounds check - overflow if src > dst",
    "lstrcatA": "Concatenates without bounds - overflow",
    "lstrcatW": "Concatenates without bounds - overflow",
    "wsprintfA": "Buffer overflow + format string",
    "wsprintfW": "Buffer overflow + format string",
}

# Functions that take in data an attacker may control (taint sources).
TAINT_SOURCES = {
    "read": "Reads from file descriptor",
    "recv": "Network receive",
    "recvfrom": "Network receive",
    "fgets": "Reads string from stream",
    "fread": "Reads binary data",
    "scanf": "Reads formatted input",
    "sscanf": "Reads from string",
    "fscanf": "Reads from file",
    "getchar": "Reads character",
    "getc": "Reads character",
    "gets": "Reads line (DANGEROUS)",
    "getline": "Reads line dynamically",
    "getenv": "Environment variable",
    "secure_getenv": "Environment variable (safe check)",
    "socket": "Socket descriptor (potential)",
    "accept": "New connection (potential)",
    "select": "File descriptor check",
    "poll": "File descriptor check",
    "epoll_wait": "Event notification",
    "fopen": "User-controlled path",
    "open": "User-controlled path",
    "opendir": "User-controlled path",
    "stat": "User-controlled path",
    "access": "User-controlled path",
    "argv": "Command line arguments",
    "argc": "Argument count",
}


def base_symbol(symbol: str) -> str:
    """A symbol without its version suffix (ELF `@GLIBC_2.2.5`), Mach-O prefix or A/W variant."""
    name = symbol.split("@")[0].split("$")[0].lstrip("_")
    catalogued = name in SUSPICIOUS_APIS or name in ANTI_DEBUG_APIS or name in DANGEROUS_FUNCTIONS or name in TAINT_SOURCES
    if len(name) > 3 and not catalogued and name[-1] in "AW":
        name = name[:-1]
    return name


def classify_api(symbol: str) -> dict[str, Any]:
    """What the catalogs know about one API name (only the keys that apply)."""
    name = base_symbol(symbol)
    known: dict[str, Any] = {}
    if name in SUSPICIOUS_APIS:
        known["capability"] = SUSPICIOUS_APIS[name]
    if name in ANTI_DEBUG_APIS:
        known["anti_debug"] = ANTI_DEBUG_APIS[name]
    if name in DANGEROUS_FUNCTIONS:
        known["dangerous"] = DANGEROUS_FUNCTIONS[name]
    if name in TAINT_SOURCES:
        known["taint_source"] = TAINT_SOURCES[name]
    return known


def _highest(records: list[dict[str, Any]]) -> str:
    return max((record["severity"] for record in records), key=SEVERITY_RANK.get)


def _capability_view(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Group catalogued APIs into capabilities, ATT&CK techniques and anti-debug evidence."""
    by_category: dict[str, list[dict[str, Any]]] = {}
    techniques: dict[str, set[str]] = {}
    anti_debug: list[dict[str, Any]] = []
    for entry in entries:
        record: dict[str, Any] = {"api": entry["api"], "count": entry.get("count", 1), "callers": entry.get("callers", [])}
        capability = entry.get("capability")
        if capability:
            record.update({"severity": capability["severity"], "description": capability["description"]})
            by_category.setdefault(capability["category"], []).append(record)
            if capability.get("mitre"):
                techniques.setdefault(capability["mitre"], set()).add(capability["category"])
        if entry.get("anti_debug"):
            info = entry["anti_debug"]
            anti_debug.append({**record, "category": info["category"], "severity": info["severity"], "description": info["description"]})

    capabilities = []
    for category in CATEGORY_ORDER:
        records = by_category.get(category)
        if not records:
            continue
        records.sort(key=lambda record: (-SEVERITY_RANK[record["severity"]], record["api"]))
        capabilities.append({"category": category, "severity": _highest(records), "apis": records})
    anti_debug.sort(key=lambda record: (-SEVERITY_RANK[record["severity"]], record["api"]))

    notable = [
        {"category": capability["category"], "severity": record["severity"], "api": record["api"], "count": record["count"], "callers": record["callers"], "description": record["description"]}
        for capability in capabilities
        for record in capability["apis"]
        if record["severity"] in ("critical", "high")
    ]
    return {
        "capabilities": capabilities,
        "techniques": [{"id": technique, "name": ATTACK_NAMES.get(technique, ""), "categories": sorted(categories)} for technique, categories in sorted(techniques.items())],
        "notable": notable,
        "anti_debug_apis": anti_debug,
    }


def _summary(view: dict[str, Any], instructions: dict[str, Any] | None = None) -> str:
    if not view["capabilities"] and not view["anti_debug_apis"]:
        return "No catalogued capability or anti-debug API found."
    parts = []
    for capability in view["capabilities"]:
        top = ", ".join(record["api"] for record in capability["apis"] if record["severity"] == capability["severity"])
        parts.append(f"{capability['category'].replace('_', ' ')} ({capability['severity']}: {top[:120]})")
    if not view["capabilities"]:
        text = "No catalogued capability APIs"
    else:
        text = f"{len(view['capabilities'])} capabilit{'y' if len(view['capabilities']) == 1 else 'ies'}: " + "; ".join(parts)
    if view["techniques"]:
        text += ". ATT&CK: " + ", ".join(f"{technique['id']} {technique['name']}".strip() for technique in view["techniques"])
    if view["anti_debug_apis"]:
        text += ". Anti-debug APIs: " + ", ".join(record["api"] for record in view["anti_debug_apis"])
    if instructions and instructions.get("hits"):
        text += ". Anti-debug instructions: " + ", ".join(f"{name} x{hit['count']}" for name, hit in instructions["hits"].items())
    return text


def scan_anti_debug_instructions(facts: dict[str, Any]) -> dict[str, Any]:
    """Count the catalogued x86 instructions in the executable sections of a file.

    A linear sweep of the code: `int 3` padding between functions is skipped, and a hit inside
    data-in-code should be verified at the address given.
    """
    if facts["arch"] not in ("x86", "x86_64"):
        return {"scanned": False, "hits": {}, "note": "The instruction scan covers x86 and x86-64 only."}
    try:
        from sandanalyze.cfg import _get_capstone

        disassembler = _get_capstone(facts["arch"])
    except Exception:
        disassembler = None
    if disassembler is None:
        return {"scanned": False, "hits": {}, "note": "Capstone is not installed."}

    hits: dict[str, dict[str, Any]] = {}
    budget, scanned = CODE_SCAN_BYTES, 0
    data = facts["data"]
    for section in facts["sections"]:
        if not section["exec"] or budget <= 0 or section["size"] == 0:
            continue
        chunk = data[section["offset"] : section["offset"] + min(section["size"], budget)]
        budget -= len(chunk)
        scanned += len(chunk)
        previous_int3 = False
        for address, size, mnemonic, operands in disassembler.disasm_lite(chunk, section["vaddr"]):
            name = ""
            if mnemonic in ("rdtsc", "sidt", "sgdt", "smsw", "str", "int1", "icebp"):
                name = "icebp" if mnemonic == "int1" else mnemonic
            elif mnemonic == "int3":
                name = "int 3"
            elif mnemonic == "int":
                value = operands.strip().lower().rstrip("h")
                value = str(int(value, 16)) if value.startswith("0x") else value
                name = "int 2d" if value == "45" else "int 3" if value == "3" else ""
            if name == "int 3":
                # Consecutive int 3 bytes are alignment padding, not a check.
                following = chunk[address - section["vaddr"] + size : address - section["vaddr"] + size + 1]
                if previous_int3 or following == b"\xcc":
                    previous_int3 = True
                    continue
                previous_int3 = True
            else:
                previous_int3 = False
            if not name:
                continue
            hit = hits.setdefault(name, {"count": 0, "addresses": [], **ANTI_DEBUG_INSTRUCTIONS[name]})
            hit["count"] += 1
            if len(hit["addresses"]) < 6:
                hit["addresses"].append(f"0x{address:x}")
    return {
        "scanned": True,
        "bytes_scanned": scanned,
        "truncated": budget <= 0,
        "hits": hits,
        "note": "Linear disassembly: check a hit at the given address before relying on it.",
    }


def analyze_capabilities(path: str, with_callers: bool = True, scan_code: bool = True, max_mb: int = DEFAULT_MAX_MB) -> dict[str, Any]:
    """Capabilities, ATT&CK techniques and anti-debug evidence of a binary's imports."""
    facts = binary_facts(path, max_mb=max_mb)
    resolve = with_callers and facts["format"] == "pe"
    callers = api_callers(path) if resolve else {}
    entries = []
    for symbol in facts["imports"]:
        known = classify_api(symbol)
        if known:
            entries.append({"api": symbol, **known, "callers": callers.get(symbol, [])[:5]})
    view = _capability_view(entries)
    instructions = scan_anti_debug_instructions(facts) if scan_code else {"scanned": False, "hits": {}, "note": "Code scan skipped."}
    return {
        **view,
        "anti_debug_instructions": instructions,
        "summary": _summary(view, instructions),
        "filename": os.path.basename(path),
        "format": facts["format"],
        "arch": facts["arch"],
        "imports_scanned": len(facts["imports"]),
        "native_libraries": facts.get("native_libraries", []),
        "truncated": facts["truncated"],
        "note": "An imported API shows what the binary can do, not what it did; use job_id to map what a sandbox run observed. "
        "Exception handlers and timing APIs are also part of ordinary runtime startup code, so weigh the anti-debug APIs together with the instruction hits. "
        + ("" if resolve else "Calling functions are resolved for PE files only. "),
    }


def map_observed_apis(api_names: Iterable[str]) -> dict[str, Any]:
    """The same view for API calls that were actually observed (a sandbox job report)."""
    counts: dict[str, int] = {}
    for name in api_names:
        name = str(name)
        if classify_api(name):
            counts[name] = counts.get(name, 0) + 1
    entries = [{"api": name, "count": count, **classify_api(name)} for name, count in counts.items()]
    view = _capability_view(entries)
    return {
        **view,
        "summary": _summary(view),
        "observed_apis": sum(counts.values()),
        "note": "Only API calls the emulation actually made are listed, within what the emulation covered.",
    }


def audit_dangerous_calls(path: str, with_callers: bool = True, max_mb: int = DEFAULT_MAX_MB) -> dict[str, Any]:
    """Classic bug sinks and taint sources among a binary's imports, with their callers."""
    facts = binary_facts(path, max_mb=max_mb)
    resolve = with_callers and facts["format"] == "pe"
    callers = api_callers(path) if resolve else {}
    sinks, sources = [], []
    for symbol in facts["imports"]:
        known = classify_api(symbol)
        record = {"api": symbol, "callers": callers.get(symbol, [])[:5]}
        if "dangerous" in known:
            sinks.append({**record, "risk": known["dangerous"]})
        if "taint_source" in known:
            sources.append({**record, "description": known["taint_source"]})
    if sinks:
        summary = f"{len(sinks)} classic bug sinks and {len(sources)} input sources imported"
        summary += "; sinks with a resolved caller: " + (", ".join(sink["api"] for sink in sinks if sink["callers"]) or "none")
    else:
        summary = f"No classic bug sinks imported ({len(sources)} input sources)"
    return {
        "sinks": sinks,
        "sources": sources,
        "summary": summary,
        "filename": os.path.basename(path),
        "format": facts["format"],
        "imports_scanned": len(facts["imports"]),
        "truncated": facts["truncated"],
        "note": "Static triage only: it cannot tell whether the argument reaching a sink is bounded or attacker-controlled, "
        "and a statically linked sink is only visible through its exported symbol. "
        + ("" if resolve else "Calling functions are resolved for PE files only."),
    }
