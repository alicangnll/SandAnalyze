"""Isolated emulation worker supporting Qiling Framework and native ReverseEasy mode.

Produces a unified behavioral JSON report (API calls, alerts, IOCs, file/registry/network
activity, memory maps, dynamic strings, and execution statistics) alongside live console output.
"""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import json
import platform
import shlex
import shutil
import struct
import time
from collections import defaultdict
from typing import Any

from sandanalyze.rootfs_overlay import RootfsNotWritable, job_rootfs, use_rootfs
from sandanalyze.rootfs_setup import (
    RootfsNotReadyError,
    bundled_rootfs_available,
    prepare_windows_rootfs,
    rootfs_not_writable_error,
)


WINDOWS_MONITORED_APIS = [
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    "VirtualAlloc",
    "VirtualProtect",
    "CreateFileA",
    "CreateFileW",
    "WriteFile",
    "DeleteFileA",
    "DeleteFileW",
    "RegOpenKeyExA",
    "RegOpenKeyExW",
    "RegSetValueExA",
    "RegSetValueExW",
    "CreateProcessA",
    "CreateProcessW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "InternetOpenA",
    "InternetOpenW",
    "InternetOpenUrlA",
    "InternetOpenUrlW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WSAStartup",
    "connect",
]


def _write_report(report_path: str | None, report: dict[str, Any]) -> None:
    if not report_path:
        return
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)


def _new_report(engine: str, mode: str, target: str) -> dict[str, Any]:
    return {
        "engine": engine,
        "mode": mode,
        "target": target,
        "host_os": platform.system(),
        "timestamp": time.time(),
        "summary": {
            "api_count": 0,
            "file_events": 0,
            "registry_events": 0,
            "network_events": 0,
            "basic_blocks": 0,
            "entry_points": 0,
        },
        "apis": [],
        "file_access": [],
        "registry_access": [],
        "network_events": [],
        "process_events": [],
        "dynamic_strings": [],
        "memory_maps": [],
        "entry_points": [],
        "alerts": [],
        "strings": [],
        "iocs": {"urls": [], "ips": [], "domains": []},
        "errors": [],
    }


def _patch_qiling_pe_ordinal_fallback() -> None:
    """Prevent Qiling's QlLoaderPE.init_imports from crashing with KeyError when a PE imports by ordinal
    (e.g. comctl32.dll ordinal #380) that is missing from Wine/rootfs DLLs by providing a safe `xor eax, eax; ret` stub.
    """
    try:
        from qiling.loader.pe import QlLoaderPE
    except Exception:
        return
    if getattr(QlLoaderPE, "_sandanalyze_ord_patched", False):
        return

    class _OrdinalFallbackDict(dict):
        def __init__(self, orig: dict, ql_inst: Any, dll_name: str):
            super().__init__(orig)
            self._ql = ql_inst
            self._dll = dll_name

        def __missing__(self, key: Any) -> int:
            if isinstance(key, int):
                stub_base = 0x7FF00000 if getattr(self._ql.arch, "bits", 64) == 64 else 0x7F000000
                try:
                    if not self._ql.mem.is_mapped(stub_base, 0x1000):
                        self._ql.mem.map(stub_base, 0x1000, info="[ordinal_stubs]")
                        self._ql.mem.write(stub_base, b"\x31\xc0\xc3" * 256)  # xor eax, eax; ret
                except Exception:
                    pass
                addr = stub_base + (key % 256) * 3
                print(f"[!] Stubbed missing ordinal #{key} in {self._dll} -> 0x{addr:x}", flush=True)
                self[key] = addr
                return addr
            raise KeyError(key)

    orig_load_dll = QlLoaderPE.load_dll

    def _wrapped_load_dll(self: Any, dll_name: str, is_driver: bool = False) -> Any:
        res = orig_load_dll(self, dll_name, is_driver)
        key = dll_name.casefold()
        if hasattr(self, "import_address_table") and key in self.import_address_table:
            cur = self.import_address_table[key]
            if not isinstance(cur, _OrdinalFallbackDict):
                self.import_address_table[key] = _OrdinalFallbackDict(cur, self.ql, key)
        return res

    QlLoaderPE.load_dll = _wrapped_load_dll
    QlLoaderPE._sandanalyze_ord_patched = True


def _extract_file_iocs(file_path: str, report: dict[str, Any]) -> None:
    """Extract embedded URLs, IPv4 addresses, and domains from the target binary (ASCII + UTF-16LE + APK DEX)."""
    if not file_path or not os.path.isfile(file_path):
        return
    import re
    from urllib.parse import urlparse

    url_re = re.compile(r"(?:https?|ftp|wss?|tcp|smb)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}", re.I)
    ip_re = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9.])")

    urls: set[str] = set(report.get("iocs", {}).get("urls", []))
    ips: set[str] = set(report.get("iocs", {}).get("ips", []))
    domains: set[str] = set(report.get("iocs", {}).get("domains", []))

    def _scan_text(txt: str) -> None:
        for u in url_re.findall(txt):
            clean = u.rstrip(".,;:)]}'\"\\")
            if len(clean) >= 8:
                urls.add(clean)
                try:
                    host = (urlparse(clean).hostname or "").strip().lower()
                    if host and "." in host and not ip_re.fullmatch(host):
                        domains.add(host)
                except Exception:
                    pass
        for ip in ip_re.findall(txt):
            parts = ip.split(".")
            # Skip invalid/loopback/mask and common ASN.1 X.509 OID prefixes (2.5.*, 1.2.*, 1.3.*)
            if (
                parts[0] in ("0", "255")
                or ip.startswith(("127.", "2.5.", "1.2.", "1.3.", "2.16."))
                or (parts[1] == "0" and parts[2] == "0" and parts[3] == "0")
            ):
                continue
            ips.add(ip)

    try:
        with open(file_path, "rb") as f:
            raw = f.read(24 * 1024 * 1024)
        # 1. Raw ASCII strings
        for m in re.finditer(rb"[\x20-\x7e]{6,256}", raw):
            _scan_text(m.group(0).decode("ascii", errors="ignore"))
        # 2. Raw UTF-16LE wide strings (Windows PE L"...")
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,200}", raw):
            _scan_text(m.group(0).decode("utf-16le", errors="ignore"))
        # 3. APK/ZIP embedded DEX strings
        if raw[:4] == b"PK\x03\x04":
            try:
                from sandanalyze.dex_analyzer import DexFile, load_all_dex_bytes

                for _dn, db in load_all_dex_bytes(file_path):
                    d = DexFile(db)
                    for s in d.strings:
                        if "://" in s or "." in s:
                            _scan_text(s)
            except Exception:
                pass
    except Exception:
        return

    sorted_urls = sorted(urls)[:100]
    sorted_ips = sorted(ips)[:100]
    sorted_domains = sorted(domains)[:100]

    report.setdefault("iocs", {})
    report["iocs"]["urls"] = sorted_urls
    report["iocs"]["ips"] = sorted_ips
    report["iocs"]["domains"] = sorted_domains

    existing_net = {json.dumps(e, sort_keys=True) for e in report["network_events"]}
    for u in sorted_urls[:30]:
        ev = {"type": "static_url", "params": {"url": u}}
        key = json.dumps(ev, sort_keys=True)
        if key not in existing_net:
            existing_net.add(key)
            report["network_events"].append(ev)
    for ip in sorted_ips[:30]:
        ev = {"type": "static_ip", "params": {"ip": ip}}
        key = json.dumps(ev, sort_keys=True)
        if key not in existing_net:
            existing_net.add(key)
            report["network_events"].append(ev)

    report["summary"]["network_events"] = len(report["network_events"])
    if sorted_urls or sorted_ips:
        print(
            f"[+] Static IOC scan | URLs={len(sorted_urls)} | IPs={len(sorted_ips)} | Domains={len(sorted_domains)}",
            flush=True,
        )
        for u in sorted_urls[:10]:
            print(f"    [URL] {u}", flush=True)
        for ip in sorted_ips[:10]:
            print(f"    [IP]  {ip}", flush=True)


def _find_elf_so_entry(elf_path: str) -> tuple[int, str, list[tuple[str, int]]]:
    """Parse ELF32/ELF64 header & .dynsym to find a real runnable entry point for Android .so libraries.
    Returns (entry_offset, symbol_name, exported_funcs).
    """
    try:
        with open(elf_path, "rb") as f:
            data = f.read()
    except OSError:
        return 0, "", []
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return 0, "", []
    is_64 = data[4] == 2
    if is_64:
        e_entry, _e_phoff, e_shoff = struct.unpack_from("<QQQ", data, 24)
        e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    else:
        e_entry, _e_phoff, e_shoff = struct.unpack_from("<III", data, 24)
        e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)

    # Parse section headers to locate SHT_DYNSYM (11) and its linked string table
    shdrs: list[tuple[int, int, int, int, int]] = []
    if e_shoff and e_shentsize and e_shnum:
        for i in range(min(e_shnum, 128)):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > len(data):
                break
            if is_64:
                sh_type = struct.unpack_from("<I", data, off + 4)[0]
                sh_off, sh_size = struct.unpack_from("<QQ", data, off + 24)
                sh_link = struct.unpack_from("<I", data, off + 40)[0]
                sh_entsize = struct.unpack_from("<Q", data, off + 56)[0]
            else:
                sh_type = struct.unpack_from("<I", data, off + 4)[0]
                sh_off, sh_size = struct.unpack_from("<II", data, off + 16)
                sh_link = struct.unpack_from("<I", data, off + 24)[0]
                sh_entsize = struct.unpack_from("<I", data, off + 36)[0]
            shdrs.append((sh_type, sh_off, sh_size, sh_link, sh_entsize))

    exported: list[tuple[str, int]] = []
    for sh_type, sh_off, sh_size, sh_link, sh_entsize in shdrs:
        if sh_type not in (2, 11) or not sh_entsize or sh_link >= len(shdrs):
            continue
        _, str_off, str_size, _, _ = shdrs[sh_link]
        if str_off + str_size > len(data):
            continue
        strtab = data[str_off : str_off + str_size]
        count = min(sh_size // sh_entsize, 4096)
        for j in range(count):
            eo = sh_off + j * sh_entsize
            if eo + sh_entsize > len(data):
                break
            if is_64:
                st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from("<IBBHQQ", data, eo)
            else:
                st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from("<IIIBBH", data, eo)
            st_type = st_info & 0xF
            if st_value == 0 or st_shndx == 0 or st_type != 2:  # STT_FUNC = 2
                continue
            if st_name < len(strtab):
                end = strtab.find(b"\x00", st_name)
                nm = strtab[st_name : end if end != -1 else st_name + 128].decode("utf-8", errors="replace")
                if nm and not nm.startswith(("__cxa_", "_init", "_fini", "__aeabi_")):
                    exported.append((nm, st_value))

    if e_entry:
        return e_entry, "_start", exported
    # Priority: JNI_OnLoad -> Java_* JNI methods -> first exported function
    for nm, va in exported:
        if nm == "JNI_OnLoad":
            return va, nm, exported
    for nm, va in exported:
        if nm.startswith("Java_"):
            return va, nm, exported
    if exported:
        return exported[0][1], exported[0][0], exported
    return 0, "", exported


def _ensure_bin_copy(src_path: str, rootfs: str) -> str:
    bin_dir = os.path.join(rootfs, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    dst_path = os.path.join(bin_dir, os.path.basename(src_path))
    shutil.copyfile(src_path, dst_path)
    return dst_path


def _parse_verbosity(level: str, QL_VERBOSE: Any) -> Any:
    mapping = {
        "off": QL_VERBOSE.OFF,
        "default": QL_VERBOSE.DEFAULT,
        "debug": QL_VERBOSE.DEBUG,
        "disasm": QL_VERBOSE.DISASM,
        "dump": QL_VERBOSE.DUMP,
    }
    return mapping.get((level or "debug").lower(), QL_VERBOSE.DEBUG)


def _apply_debugger(ql: Any, debugger: str | None) -> None:
    if debugger and debugger.lower() not in ("nodebug", "none", ""):
        print(f"[*] Attaching debugger: {debugger}", flush=True)
        ql.debugger = str(debugger)


def _patch_qiling_compat() -> None:
    """Apply runtime compatibility shims for known Qiling loader/thread bugs."""
    # 1. Guard QlLoaderPE.init_imports against DLLs without DIRECTORY_ENTRY_IMPORT (e.g. ntdll.dll)
    try:
        from qiling.loader.pe import QlLoaderPE  # type: ignore

        orig_init_imports = QlLoaderPE.init_imports
        if not getattr(orig_init_imports, "_sandanalyze_patched", False):
            def safe_init_imports(self: Any, pe: Any, *args: Any, **kwargs: Any):
                if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    return
                return orig_init_imports(self, pe, *args, **kwargs)

            safe_init_imports._sandanalyze_patched = True  # type: ignore[attr-defined]
            QlLoaderPE.init_imports = safe_init_imports
    except Exception:
        pass

    # 2. Guard QlMachoThreadManagement missing .stop() method on iOS/macOS exit
    try:
        from qiling.os.macos.thread import QlMachoThreadManagement  # type: ignore

        if not hasattr(QlMachoThreadManagement, "stop"):
            QlMachoThreadManagement.stop = lambda self: None  # type: ignore[attr-defined]
    except Exception:
        pass

    # 3. Guard QlOsUtils.read_string against NULL / unmapped pointers in sprintf/printf hooks
    try:
        from qiling.os.utils import QlOsUtils  # type: ignore

        orig_read_string = QlOsUtils.read_string
        if not getattr(orig_read_string, "_sandanalyze_patched", False):
            def safe_read_string(self: Any, address: int, *args: Any, **kwargs: Any) -> str:
                if not address:
                    return ""
                try:
                    return orig_read_string(self, address, *args, **kwargs)
                except Exception:
                    return ""

            safe_read_string._sandanalyze_patched = True  # type: ignore[attr-defined]
            QlOsUtils.read_string = safe_read_string
    except Exception:
        pass

    # 4. Fix Qiling QDB bugs: qdb_print(QDB_MSG.ERROR) missing msg, broken do_disassemble, and command resilience
    try:
        from qiling.debugger.qdb import qdb as qdb_mod, utils as qdb_utils  # type: ignore

        orig_qdb_print = qdb_utils.qdb_print
        if not getattr(orig_qdb_print, "_sandanalyze_patched", False):
            def safe_qdb_print(msgtype: Any, msg: str = "QDB command failed") -> None:
                return orig_qdb_print(msgtype, msg)

            safe_qdb_print._sandanalyze_patched = True  # type: ignore[attr-defined]
            qdb_utils.qdb_print = safe_qdb_print
            qdb_mod.qdb_print = safe_qdb_print

        def safe_do_disassemble(self: Any, line: str = "") -> None:
            arg = (line or "").strip() if isinstance(line, str) else line
            try:
                if arg in ("", None):
                    addr = self.ql.arch.regs.arch_pc
                elif isinstance(arg, int):
                    addr = arg
                else:
                    addr = int(arg, 0)
                code = bytes(self.ql.mem.read(addr, 64))
                md = self.ql.arch.disassembler
                pc = self.ql.arch.regs.arch_pc
                for idx, ins in enumerate(md.disasm(code, addr)):
                    if idx >= 15:
                        break
                    mark = " ► " if ins.address == pc else "   "
                    print(f"{mark}0x{ins.address:08x} │ {ins.bytes.hex():<16} {ins.mnemonic:<10} {ins.op_str}", flush=True)
            except Exception as exc:
                qdb_mod.qdb_print(qdb_mod.QDB_MSG.ERROR, f"disassemble failed: {exc}")

        qdb_mod.QlQdb.do_disassemble = safe_do_disassemble
        qdb_mod.QlQdb.do_dis = safe_do_disassemble
        qdb_mod.QlQdb.do_d = safe_do_disassemble

        orig_onecmd = qdb_mod.QlQdb.onecmd
        if not getattr(orig_onecmd, "_sandanalyze_patched", False):
            def safe_onecmd(self: Any, line: str) -> Any:
                try:
                    return orig_onecmd(self, line)
                except SystemExit:
                    raise
                except Exception as exc:
                    print(f"[!] QDB command error: {type(exc).__name__}: {exc}", flush=True)
                    return False

            safe_onecmd._sandanalyze_patched = True  # type: ignore[attr-defined]
            qdb_mod.QlQdb.onecmd = safe_onecmd
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Qiling Framework Backend (Multi-OS & Architecture)
# ---------------------------------------------------------------------------
def _run_qiling(config: dict[str, Any]) -> int:
    mode = config["mode"]
    target = os.path.basename(config.get("file_path", "shellcode"))
    report = _new_report("qiling", mode, target)
    _extract_file_iocs(config.get("file_path", ""), report)
    _patch_qiling_pe_ordinal_fallback()

    try:
        from qiling import Qiling
        from qiling.const import QL_ARCH, QL_INTERCEPT, QL_OS, QL_VERBOSE
        from qiling.os.mapper import QlFsMappedObject
    except ImportError as exc:
        msg = (
            f"Qiling Framework is not installed in this Python environment ({sys.executable}). "
            f"Install with: pip install qiling pefile capstone ({exc})"
        )
        print(f"[!] {msg}", flush=True)
        report["errors"].append(msg)
        _write_report(config.get("report_path"), report)
        return 2

    class FakeDrive(QlFsMappedObject):
        def read(self, size: int) -> bytes:
            return os.urandom(max(0, size))

        def write(self, bs: bytes) -> int:
            return len(bs)

        def fstat(self) -> int:
            return -1

        def close(self) -> int:
            return 0

    class FakeMaps(QlFsMappedObject):
        def __init__(self, ql_inst: Qiling):
            self.ql = ql_inst

        def read(self, size: int) -> bytes:
            return "".join(
                f"{lbound:x}-{ubound:x} {perms}p {label}\n"
                for lbound, ubound, perms, label, _ in self.ql.mem.get_mapinfo()
            ).encode()

        def fstat(self) -> defaultdict:
            return defaultdict(int)

        def close(self) -> int:
            return 0

    debugger = config.get("debugger", "nodebug")
    verbose = _parse_verbosity(config.get("verbose", "debug"), QL_VERBOSE)
    timeout = max(1000, min(int(config.get("timeout", 0) or 0) or 300000, 1800000))
    rootfs_base = config.get("rootfs_base", "examples/rootfs")
    extra_args = shlex.split(config.get("argv") or "")
    capture_telemetry = bool(config.get("capture_telemetry", True))
    block_counter = {"count": 0}

    def _classify_and_record_api(name: str, args: Any, ret_val: Any, pc: Any, context: str = "qiling") -> None:
        if len(report["apis"]) >= 2000:
            return
        name = str(name).removeprefix("hook_")
        norm_args = {str(k): str(v) for k, v in args.items()} if isinstance(args, dict) else args
        pc_str = hex(pc) if isinstance(pc, int) else (str(pc) if pc is not None else None)
        ret_str = hex(ret_val) if isinstance(ret_val, int) else (str(ret_val) if ret_val is not None else None)
        entry = {
            "api": str(name),
            "args": norm_args,
            "ret_val": ret_str,
            "pc": pc_str,
            "context": context,
        }
        report["apis"].append(entry)

        low = str(name).lower()
        if any(k in low for k in ("file", "directory", "path", "open", "readfile", "writefile", "deletefile", "resource")):
            report["file_access"].append({"api": str(name), "params": norm_args, "ret_val": ret_str, "pc": pc_str})
        if low.startswith("reg") or "shgetvalue" in low or ("key" in low and any(p in low for p in ("ntopen", "ntquery", "ntset", "ntcreate", "ntdelete"))):
            report["registry_access"].append({"op": str(name), "key": str(norm_args), "ret_val": ret_str, "pc": pc_str})
        if any(k in low for k in ("internet", "http", "url", "wsa", "socket", "connect", "dns", "recv", "send", "gethost")):
            report["network_events"].append({"type": str(name), "params": norm_args, "ret_val": ret_str, "pc": pc_str})
        if any(k in low for k in ("service", "scmanager", "process", "winexec", "shellexecute", "getprocaddress", "loadlibrary", "thread", "mutex")):
            report["process_events"].append({"api": str(name), "params": norm_args, "ret_val": ret_str, "pc": pc_str})

    def attach_telemetry(ql_inst: Qiling, is_windows: bool = False) -> None:
        if not capture_telemetry:
            return

        def _on_block(_ql: Qiling, _addr: int, _size: int) -> None:
            block_counter["count"] += 1

        try:
            ql_inst.hook_block(_on_block)
        except Exception:
            pass

        # Hook Qiling's built-in stats.log_api_call to capture ALL Windows API / syscall invocations
        stats = getattr(ql_inst.os, "stats", None)
        if stats is not None and hasattr(stats, "log_api_call"):
            orig_log_api = stats.log_api_call

            def _wrapped_log_api(address: Any, name: Any, params: Any, retval: Any = None, retaddr: Any = None, *a: Any, **kw: Any):
                try:
                    _classify_and_record_api(str(name), params or {}, retval, address)
                except Exception:
                    pass
                return orig_log_api(address, name, params, retval, retaddr, *a, **kw)

            stats.log_api_call = _wrapped_log_api

        # Hook Qiling RegistryManager directly to record all registry reads/writes/creates
        reg_mgr = getattr(ql_inst.os, "registry_manager", None)
        if reg_mgr is not None:
            for op_name in ("read", "write", "create", "delete", "exists"):
                if hasattr(reg_mgr, op_name):
                    orig_fn = getattr(reg_mgr, op_name)

                    def _make_reg_wrap(op: str, fn: Any):
                        def _wrapped(*a: Any, **kw: Any):
                            res = fn(*a, **kw)
                            try:
                                key_str = str(a[0]) if len(a) > 0 else str(kw.get("key", ""))
                                sub_str = str(a[1]) if len(a) > 1 else str(kw.get("subkey", ""))
                                report["registry_access"].append(
                                    {
                                        "op": f"Registry.{op}",
                                        "key": key_str,
                                        "value": sub_str,
                                        "ret_val": str(res)[:120] if res is not None else None,
                                    }
                                )
                            except Exception:
                                pass
                            return res

                        return _wrapped

                    try:
                        setattr(reg_mgr, op_name, _make_reg_wrap(op_name, orig_fn))
                    except Exception:
                        pass
            return

        # Fallback: hook monitored Windows APIs via QL_INTERCEPT if stats.log_api_call is absent
        if is_windows:
            for api_name in WINDOWS_MONITORED_APIS:
                def _make_hook(name: str):
                    def _hook(_ql: Qiling, address: int, params: dict[str, Any]):
                        _classify_and_record_api(name, params or {}, None, address)
                        return address, params

                    return _hook

                try:
                    ql_inst.os.set_api(api_name, _make_hook(api_name), QL_INTERCEPT.ENTER)
                except Exception:
                    pass

    def harvest_qiling_stats(ql_inst: Qiling) -> None:
        stats = getattr(ql_inst.os, "stats", None)
        if stats is None:
            return

        # Harvest strings seen during emulation
        raw_strings = getattr(stats, "strings", None)
        if isinstance(raw_strings, dict):
            report["dynamic_strings"] = [str(s) for s in list(raw_strings.keys())[:300]]
        elif isinstance(raw_strings, (list, set)):
            report["dynamic_strings"] = [str(s) for s in list(raw_strings)[:300]]

        # If log_api_call wrapper didn't capture anything, harvest stats.call_api / api_calls directly
        if not report["apis"]:
            for attr in ("call_api", "api_calls", "syscalls"):
                calls = getattr(stats, attr, None)
                if isinstance(calls, dict):
                    for api_name, records in calls.items():
                        if isinstance(records, list):
                            for rec in records:
                                if isinstance(rec, dict):
                                    _classify_and_record_api(
                                        api_name,
                                        rec.get("params", {}),
                                        rec.get("retval", rec.get("ret_val")),
                                        rec.get("address", rec.get("pc")),
                                    )
                    break

    def capture_mem_maps(ql_inst: Qiling) -> None:
        try:
            maps = []
            for item in ql_inst.mem.get_mapinfo():
                lbound, ubound, perms, label = item[0], item[1], item[2], item[3]
                maps.append(
                    {
                        "start": f"0x{lbound:08x}",
                        "end": f"0x{ubound:08x}",
                        "size": ubound - lbound,
                        "perms": str(perms),
                        "label": str(label),
                    }
                )
            report["memory_maps"] = maps
        except Exception:
            pass

    print(f"[*] Starting Qiling | mode={mode} | debugger={debugger} | host={platform.system()}", flush=True)
    _patch_qiling_compat()
    ql: Any = None

    try:
        # 1. Windows PE Sandbox
        if mode == "windows_sandbox":
            src = config["file_path"]
            arch_choice = config.get("arch", "auto")
            if arch_choice == "auto":
                from sandanalyze.inspector import inspect_binary

                meta = inspect_binary(src)
                arch_choice = "x86_64" if meta.get("bits") == 64 else "x86"
                print(f"[+] Detected PE architecture: {arch_choice}", flush=True)

            ql_arch = QL_ARCH.X8664 if arch_choice == "x86_64" else QL_ARCH.X86
            rootfs = config.get("rootfs") or use_rootfs(
                rootfs_base, "x8664_windows" if arch_choice == "x86_64" else "x86_windows"
            )
            prepare_windows_rootfs(rootfs)
            target_bin = _ensure_bin_copy(src, rootfs)
            ql = Qiling([target_bin, *extra_args], rootfs, archtype=ql_arch, ostype=QL_OS.WINDOWS, verbose=verbose)
            attach_telemetry(ql, is_windows=True)
            if config.get("hook_getprocaddress"):
                def _hook_gpa(_ql: Qiling, addr: int, params: dict[str, Any]):
                    print(f"[HOOK] GetProcAddress -> {params}", flush=True)
                    return addr, params

                ql.os.set_api("GetProcAddress", _hook_gpa, QL_INTERCEPT.ENTER)
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout) if timeout > 0 else ql.run()

        # 2. Windows Disk / Raw Binary
        elif mode == "windows_disk":
            src = config["file_path"]
            drive_id = int(config.get("drive_id", 0))
            rootfs = config.get("rootfs") or use_rootfs(rootfs_base, "x86_windows")
            prepare_windows_rootfs(rootfs)
            target_bin = _ensure_bin_copy(src, rootfs)
            print(f"[*] Mapping \\\\.\\PHYSICALDRIVE{drive_id} -> FakeDrive", flush=True)
            ql = Qiling([target_bin, *extra_args], rootfs, archtype=QL_ARCH.X86, ostype=QL_OS.WINDOWS, verbose=verbose)
            ql.add_fs_mapper(rf"\\.\PHYSICALDRIVE{drive_id}", FakeDrive())
            attach_telemetry(ql, is_windows=True)
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout or 5000)

        # 3. Android (ARM / ARM64) — supports both native ELF binaries AND .apk archives
        elif mode in ("android_arm64", "android_arm"):
            import re
            import zipfile
            from qiling.os.posix import syscall

            src = config["file_path"]
            is_64 = mode == "android_arm64"
            rootfs = config.get("rootfs") or use_rootfs(rootfs_base, "arm64_android6")

            with open(src, "rb") as _f:
                magic4 = _f.read(4)

            is_apk = magic4 == b"PK\x03\x04" or src.lower().endswith(".apk")
            target_bin: str | None = None

            if is_apk:
                print(f"[*] Detected Android APK archive: {os.path.basename(src)}", flush=True)
                from sandanalyze.inspector import _parse_apk

                with open(src, "rb") as _f:
                    apk_bytes = _f.read()
                apk_meta = _parse_apk(src, apk_bytes)
                apk_info = apk_meta.get("apk_info", {})
                dex_files = apk_info.get("dex_files", [])
                native_libs = apk_info.get("native_libs", [])
                perms = apk_info.get("permissions", [])

                print(
                    f"[+] APK summary | DEX={len(dex_files)} | Native .so={len(native_libs)} | "
                    f"ABIs={apk_info.get('abis', [])} | Permissions={len(perms)}",
                    flush=True,
                )

                # Flag high-risk Android permissions as behavioral alerts
                dangerous_perms = {
                    "SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "RECORD_AUDIO",
                    "CAMERA", "ACCESS_FINE_LOCATION", "SYSTEM_ALERT_WINDOW",
                    "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE",
                    "RECEIVE_BOOT_COMPLETED", "WRITE_EXTERNAL_STORAGE", "READ_PHONE_STATE",
                    "BIND_DEVICE_ADMIN",
                }
                report.setdefault("alerts", [])
                report.setdefault("strings", [])
                report.setdefault("iocs", {})

                for p in perms:
                    short_p = p.split(".")[-1]
                    if short_p in dangerous_perms:
                        report["alerts"].append({"severity": "medium", "type": "android_permission", "detail": p})
                        print(f"[!] Permission: {p}", flush=True)

                # Record strings & IOCs extracted from Manifest + DEX
                apk_strings = apk_meta.get("strings", [])
                report["strings"].extend(apk_strings[:200])
                url_re = re.compile(r"https?://[^\s'\"<>]{4,160}", re.I)
                ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
                urls, ips = set(), set()
                for s in apk_strings:
                    for u in url_re.findall(s):
                        urls.add(u)
                    for ip in ip_re.findall(s):
                        if not ip.startswith(("0.", "127.", "255.")):
                            ips.add(ip)
                report["iocs"]["urls"] = sorted(urls)[:50]
                report["iocs"]["ips"] = sorted(ips)[:50]
                for u in sorted(urls)[:10]:
                    report["network_events"].append({"type": "apk_dex_url", "params": {"url": u}})
                for lib in native_libs:
                    report["file_access"].append({"api": "apk_native_lib", "params": lib})

                # Pick best matching native .so for Qiling emulation (prefer app/security libs over generic runtime libs)
                _BOILERPLATE_SO = (
                    "libdatastore_shared_counter.so",
                    "libc++_shared.so",
                    "libflutter.so",
                    "libhermes.so",
                    "libjsi.so",
                    "libfbjni.so",
                )
                preferred_abi = "arm64-v8a" if is_64 else "armeabi-v7a"

                def _so_rank(item: dict[str, Any]) -> tuple[int, int, str]:
                    bn = os.path.basename(item["name"]).lower()
                    abi_rank = 0 if item["abi"] == preferred_abi else (1 if item["abi"] in ("arm64-v8a", "armeabi-v7a", "armeabi") else 2)
                    bp_rank = 1 if (bn in _BOILERPLATE_SO or bn.startswith("libandroidx")) else 0
                    return (abi_rank, bp_rank, bn)

                arm_libs = [n for n in native_libs if n["abi"] in ("arm64-v8a", "armeabi-v7a", "armeabi")]
                chosen_lib = sorted(arm_libs, key=_so_rank)[0] if arm_libs else None
                if chosen_lib is not None and chosen_lib["abi"] != preferred_abi:
                    is_64 = chosen_lib["abi"] == "arm64-v8a"
                    print(f"[*] Switching emulation ABI to {chosen_lib['abi']} ({'64-bit' if is_64 else '32-bit'})", flush=True)

                if chosen_lib is None:
                    # Deep Multi-DEX behavioral & API call analysis so Sandbox APIs/Alerts/IOCs tabs are populated
                    try:
                        from sandanalyze.dex_analyzer import DexFile, load_all_dex_bytes

                        all_dex = load_all_dex_bytes(src)
                        if all_dex:
                            sensitive_markers = [
                                ("Runtime;->exec", "process_exec", "high"),
                                ("ProcessBuilder", "process_exec", "high"),
                                ("DexClassLoader", "dynamic_code_load", "high"),
                                ("PathClassLoader", "dynamic_code_load", "medium"),
                                ("SmsManager;->send", "sms_send", "high"),
                                ("Cipher;->getInstance", "crypto_usage", "info"),
                                ("HttpURLConnection", "network_http", "medium"),
                                ("okhttp3", "network_http", "medium"),
                                ("TelephonyManager", "device_fingerprint", "medium"),
                                ("getDeviceId", "device_fingerprint", "medium"),
                                ("java/lang/reflect/Method;->invoke", "reflection", "medium"),
                                ("android/content/Intent;", "android_intent", "info"),
                                ("android/app/Activity;->onCreate", "activity_lifecycle", "info"),
                            ]
                            seen_refs: set[str] = set()
                            logged_methods = 0
                            for dname, dex_bytes in all_dex:
                                dex = DexFile(dex_bytes)
                                print(
                                    f"[+] Parsed {dname} | Methods={len(dex.defined_methods)} | "
                                    f"MethodRefs={len(dex.methods)} | Strings={len(dex.strings)}",
                                    flush=True,
                                )
                                for mref in dex.methods:
                                    sig = mref["smali_sig"]
                                    for needle, tag, sev in sensitive_markers:
                                        if needle in sig and sig not in seen_refs:
                                            seen_refs.add(sig)
                                            report["apis"].append({
                                                "api": sig,
                                                "args": {"category": tag, "dex": dname},
                                                "ret_val": mref["ret_type"],
                                                "pc": dname,
                                                "context": "dalvik_dex",
                                            })
                                            if sev in ("high", "medium"):
                                                report["alerts"].append({"severity": sev, "type": tag, "detail": f"{dname}: {sig}"})
                                            print(f"[=] DEX API [{tag}] ({dname}): {sig}", flush=True)
                                            break
                                for am in dex.defined_methods:
                                    if logged_methods >= 20:
                                        break
                                    if not am["full_name"].startswith(("android.", "androidx.", "kotlin.", "java.")):
                                        print(f"[+] App Method ({dname}): {am['smali_sig']} @ {am['address']}", flush=True)
                                        logged_methods += 1
                    except Exception as dex_exc:
                        print(f"[!] DEX analysis note: {dex_exc}", flush=True)

                    if debugger == "qdb":
                        from sandanalyze.dex_analyzer import run_dalvik_qdb

                        rc_qdb = run_dalvik_qdb(src)
                        report["summary"]["exit_code"] = rc_qdb
                        report["summary"]["status"] = "completed"
                        _write_report(config.get("report_path"), report)
                        return rc_qdb

                    print(
                        "[*] Pure Dalvik/DEX APK (no native ARM/ARM64 .so). Note: Qiling emulates native ELF binaries, "
                        "not Android ART/GUI apps. Use Inspector (Smali), Graph (CFG), and Pseudo-Code to inspect methods.",
                        flush=True,
                    )
                    report["summary"]["exit_code"] = 0
                    report["summary"]["status"] = "completed"
                    _write_report(config.get("report_path"), report)
                    return 0

                bin_dir = os.path.join(rootfs, "bin")
                os.makedirs(bin_dir, exist_ok=True)
                extracted_so = os.path.join(bin_dir, os.path.basename(chosen_lib["name"]))
                with zipfile.ZipFile(src, "r") as zf:
                    with open(extracted_so, "wb") as out_f:
                        out_f.write(zf.read(chosen_lib["name"]))
                os.chmod(extracted_so, 0o755)
                target_bin = extracted_so
                print(
                    f"[+] Extracted native library {chosen_lib['name']} ({chosen_lib['size']} B) -> {target_bin}",
                    flush=True,
                )
            else:
                target_bin = _ensure_bin_copy(src, rootfs)

            def my_syscall_close(ql_inst: Qiling, fd: int) -> int:
                return 0 if fd in (0, 1, 2) else syscall.ql_syscall_close(ql_inst, fd)

            env = {"ANDROID_DATA": "/data", "ANDROID_ROOT": "/system"}
            profile_key = "OS64" if is_64 else "OS32"
            # Detect shared libraries (.so with e_entry == 0) so we jump to a real exported symbol instead of the ELF header!
            so_entry_off, so_entry_name, so_exports = _find_elf_so_entry(target_bin)
            is_shared_lib = target_bin.lower().endswith(".so") or (so_entry_name not in ("", "_start"))
            if is_shared_lib and so_exports:
                print(
                    f"[+] ELF .so exports ({len(so_exports)}): {', '.join(nm for nm, _ in so_exports[:8])}",
                    flush=True,
                )

            # Avoid gevent greenlet + Unicorn JIT crashes on macOS or direct .so symbol invocation
            use_mt = (platform.system() == "Linux") and not is_shared_lib
            try:
                ql = Qiling(
                    [target_bin, *extra_args],
                    rootfs,
                    env=env,
                    profile={profile_key: {"mmap_address": 0x68000000}},
                    multithread=use_mt,
                    verbose=verbose,
                )
                ql.os.set_syscall("close", my_syscall_close)
                if ql.os.thread_management is None:
                    def my_syscall_futex(_ql: Qiling, *a: Any) -> int:
                        return 0

                    ql.os.set_syscall("futex", my_syscall_futex)
                ql.add_fs_mapper("/proc/self/task/2000/maps", FakeMaps(ql))

                # Enable ARM64 VFP/NEON so FP/SIMD ops never trap with intno=0x1
                if is_64:
                    try:
                        if hasattr(ql.arch, "enable_vfp"):
                            ql.arch.enable_vfp()
                        else:
                            from unicorn.arm64_const import UC_ARM64_REG_CPACR_EL1  # type: ignore

                            cpacr = ql.uc.reg_read(UC_ARM64_REG_CPACR_EL1)
                            ql.uc.reg_write(UC_ARM64_REG_CPACR_EL1, cpacr | (0x3 << 20))
                    except Exception:
                        pass

                # Graceful CPU interrupt hook so unhandled interrupts stop cleanly without raw gevent tracebacks
                def _safe_intr_hook(ql_inst: Qiling, intno: int) -> None:
                    pc = getattr(ql_inst.arch.regs, "arch_pc", 0)
                    print(f"[*] Stopped on CPU interrupt 0x{intno:x} @ 0x{pc:x}", flush=True)
                    ql_inst.emu_stop()

                try:
                    ql.hook_intr(_safe_intr_hook)
                except Exception:
                    pass

                attach_telemetry(ql)
                _apply_debugger(ql, debugger)

                if is_shared_lib and so_entry_off:
                    load_base = getattr(ql.loader, "load_address", 0) or 0x555555554000
                    begin_addr = load_base + so_entry_off
                    # Map a safe scratch page for dummy JNIEnv*/JavaVM*/args and a clean return trampoline
                    scratch = 0x70000000
                    try:
                        if not ql.mem.is_mapped(scratch, 0x4000):
                            ql.mem.map(scratch, 0x4000, info="[jni_scratch]")
                        # Fill a dummy pointer table at scratch so dereferencing JNIEnv->func doesn't immediately unmap-fault
                        exit_addr = scratch + 0x3F00
                        ql.mem.write(exit_addr, b"\x1f\x20\x03\xd5" if is_64 else b"\x00\xf0\x20\xe3")  # NOP
                        if is_64:
                            ql.arch.regs.x0 = scratch + 0x100
                            ql.arch.regs.x1 = scratch + 0x200
                            ql.arch.regs.x2 = 0
                            ql.arch.regs.x3 = 0
                            ql.arch.regs.x30 = exit_addr
                        else:
                            ql.arch.regs.r0 = scratch + 0x100
                            ql.arch.regs.r1 = scratch + 0x200
                            ql.arch.regs.r2 = 0
                            ql.arch.regs.r3 = 0
                            ql.arch.regs.lr = exit_addr
                    except Exception:
                        exit_addr = 0
                    print(
                        f"[+] Emulating exported .so symbol {so_entry_name} @ 0x{begin_addr:x} (base=0x{load_base:x} + 0x{so_entry_off:x})",
                        flush=True,
                    )
                    if timeout > 0:
                        ql.run(begin=begin_addr, end=exit_addr, timeout=timeout)
                    else:
                        ql.run(begin=begin_addr, end=exit_addr)
                else:
                    ql.run(timeout=timeout) if timeout > 0 else ql.run()
            except Exception as apk_emu_exc:
                if is_apk:
                    print(
                        f"[*] Native .so emulation note (shared libraries often lack a standalone _start entry): {apk_emu_exc}",
                        flush=True,
                    )
                    print(
                        "[*] Tip: Use Inspector -> Extractor -> 'Load Sample' on any .so inside the APK "
                        "to inspect its ELF symbols, CFG, and Pseudo-C directly.",
                        flush=True,
                    )
                    report["alerts"].append({"severity": "info", "type": "apk_so_emulation_note", "detail": str(apk_emu_exc)})
                else:
                    raise

        # 4. iOS (ARM64) & macOS (x86_64)
        elif mode in ("ios_arm64", "macos_x86_64"):
            from qiling.os.posix import syscall

            src = config["file_path"]
            default_rtfs = "arm64_ios" if mode == "ios_arm64" else "x8664_macos"
            rootfs = config.get("rootfs") or use_rootfs(rootfs_base, default_rtfs)
            target_bin = _ensure_bin_copy(src, rootfs)

            dyld_path = os.path.join(rootfs, "usr", "lib", "dyld")
            if not os.path.isfile(dyld_path):
                print(
                    f"[!] Warning: {dyld_path} not found. Dynamically linked Mach-O binaries require Apple's dyld "
                    f"(extract from an iOS IPSW / device for arm64_ios, or run ./dylibcollector_macos.sh for x8664_macos).",
                    flush=True,
                )

            kwargs: dict[str, Any] = {"verbose": verbose}
            if mode == "ios_arm64":
                kwargs["profile"] = {"OS64": {"mmap_address": 0x68000000}}

            ql = Qiling([target_bin, *extra_args], rootfs, **kwargs)
            if ql.os.thread_management is None:
                try:
                    ql.os.set_syscall("futex", lambda _ql, *a: 0)
                except Exception:
                    pass
            if mode == "ios_arm64":
                # Enable ARM64 FP/NEON so SIMD/FP instructions (e.g. stp d9, d8) do not trap with EXCP_UDEF
                try:
                    if hasattr(ql.arch, "enable_vfp"):
                        ql.arch.enable_vfp()
                    else:
                        from unicorn.arm64_const import UC_ARM64_REG_CPACR_EL1  # type: ignore

                        cpacr = ql.uc.reg_read(UC_ARM64_REG_CPACR_EL1)
                        ql.uc.reg_write(UC_ARM64_REG_CPACR_EL1, cpacr | (0x3 << 20))
                except Exception:
                    pass

                def my_syscall_close(ql_inst: Qiling, fd: int) -> int:
                    return 0 if fd in (0, 1, 2) else syscall.ql_syscall_close(ql_inst, fd)

                ql.os.set_syscall("close", my_syscall_close)
                ql.add_fs_mapper("/proc/self/task/2000/maps", FakeMaps(ql))
            attach_telemetry(ql)
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout) if timeout > 0 else ql.run()

        # 5. Linux (x86/x64/ARM/ARM64/MIPS/PowerPC/RISC-V) / FreeBSD
        elif mode in (
            "linux_x86_64", "linux_x86", "linux_arm", "linux_arm64",
            "linux_mips", "linux_mipsel", "linux_powerpc",
            "linux_riscv64", "linux_riscv32", "freebsd_x86_64",
        ):
            src = config["file_path"]
            default_rootfs = {
                "linux_x86_64": "x8664_linux",
                "linux_x86": "x86_linux",
                "linux_arm": "arm_linux",
                "linux_arm64": "arm64_linux",
                "linux_mips": "mips32_linux",
                "linux_mipsel": "mips32el_linux",
                "linux_powerpc": "powerpc_linux",
                "linux_riscv64": "riscv64_linux",
                "linux_riscv32": "riscv32_linux",
                "freebsd_x86_64": "x8664_freebsd",
            }[mode]
            rootfs = config.get("rootfs") or use_rootfs(rootfs_base, default_rootfs)
            target_bin = _ensure_bin_copy(src, rootfs)

            kwargs = {"verbose": verbose, "multithread": False}
            if mode == "linux_x86":
                kwargs["ostype"] = QL_OS.LINUX
                kwargs["archtype"] = QL_ARCH.X86

            ql = Qiling([target_bin, *extra_args], rootfs, **kwargs)
            if ql.os.thread_management is None:
                try:
                    ql.os.set_syscall("futex", lambda _ql, *a: 0)
                except Exception:
                    pass

            patch_addr = config.get("patch_addr")
            patch_hex = config.get("patch_hex")
            patch_target = config.get("patch_target")
            if patch_addr and patch_hex:
                addr_int = int(str(patch_addr), 0)
                patch_bytes = bytes.fromhex(patch_hex.replace(" ", ""))
                print(f"[*] Applying patch at {hex(addr_int)} ({len(patch_bytes)} bytes)", flush=True)
                if patch_target:
                    ql.patch(addr_int, patch_bytes, target=patch_target)
                else:
                    ql.patch(addr_int, patch_bytes)

            if config.get("mem_snapshot"):
                print("[*] Taking and restoring Qiling state snapshot...", flush=True)
                snap = ql.save()
                ql.restore(snap)

            attach_telemetry(ql)
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout) if timeout > 0 else ql.run()

        # 6. Shellcode (Qiling)
        elif mode == "shellcode":
            hex_str = (config.get("shellcode_hex") or "").replace(" ", "").replace("\\x", "").replace("0x", "").strip()
            if not hex_str:
                raise ValueError("Shellcode hex payload is empty.")
            shellcode = bytes.fromhex(hex_str)
            target_os = (config.get("target_os") or "linux").lower()
            arch_choice = (config.get("arch") or "x86").lower()

            os_map = {"windows": QL_OS.WINDOWS, "linux": QL_OS.LINUX}
            arch_map = {
                "x86": QL_ARCH.X86,
                "x86_64": QL_ARCH.X8664,
                "arm": QL_ARCH.ARM,
                "arm64": QL_ARCH.ARM64,
                "mips": QL_ARCH.MIPS,
                "powerpc": getattr(QL_ARCH, "PPC", QL_ARCH.X86),
                "riscv32": getattr(QL_ARCH, "RISCV", QL_ARCH.X86),
                "riscv64": getattr(QL_ARCH, "RISCV64", QL_ARCH.X86),
            }
            rootfs_arch_map = {
                "x86": f"x86_{target_os}",
                "x86_64": f"x8664_{target_os}",
                "arm": "arm_linux",
                "arm64": "arm64_linux",
                "mips": "mips32el_linux",
                "powerpc": "powerpc_linux",
                "riscv32": "riscv32_linux",
                "riscv64": "riscv64_linux",
            }
            ql_os = os_map.get(target_os, QL_OS.LINUX)
            ql_arch = arch_map.get(arch_choice, QL_ARCH.X86)
            default_rtfs = rootfs_arch_map.get(arch_choice, f"x86_{target_os}")
            rootfs = config.get("rootfs") or use_rootfs(rootfs_base, default_rtfs)
            if target_os == "windows" and arch_choice in ("x86", "x86_64"):
                prepare_windows_rootfs(rootfs, require_dlls=False)

            print(f"[*] Running {len(shellcode)} bytes of shellcode ({target_os}/{arch_choice})", flush=True)
            ql = Qiling(code=shellcode, rootfs=rootfs, archtype=ql_arch, ostype=ql_os, verbose=verbose)
            attach_telemetry(ql, is_windows=(target_os == "windows"))
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout or 5000)

        else:
            raise ValueError(f"Unsupported Qiling mode: {mode}")

        return 0
    except Exception as exc:
        # A rootfs problem is an operator task, not an emulation failure: print it as written.
        err = str(exc) if isinstance(exc, RootfsNotReadyError) else f"{type(exc).__name__}: {exc}"
        if ql is not None:
            try:
                pc = ql.arch.regs.arch_pc
                code_bytes = bytes(ql.mem.read(pc, 4))
                err += f" | pc={hex(pc)} bytes={code_bytes.hex()}"
            except Exception:
                pass
        print(f"[!] Qiling error: {err}", flush=True)
        report["errors"].append(err)
        return 1
    finally:
        if ql is not None:
            harvest_qiling_stats(ql)
            capture_mem_maps(ql)
        report["summary"].update(
            {
                "api_count": len(report["apis"]),
                "file_events": len(report["file_access"]),
                "registry_events": len(report["registry_access"]),
                "network_events": len(report["network_events"]),
                "basic_blocks": block_counter["count"],
            }
        )
        _write_report(config.get("report_path"), report)


def run_job(config: dict[str, Any]) -> int:
    rootfs = config.get("rootfs_base", "examples/rootfs")
    # The job emulates in a private copy of the rootfs: what the sample writes cannot outlive it.
    try:
        with job_rootfs(rootfs, config.get("job_id")) as view:
            config = {**config, "rootfs_base": view}
            mode = config.get("mode", "")
            if mode.startswith("reverseeasy_") or config.get("engine") == "reverseeasy":
                from sandanalyze.reverseeasy import run_reverseeasy

                return run_reverseeasy(config, _patch_qiling_compat, _write_report)
            return _run_qiling(config)
    except RootfsNotWritable as exc:
        raise RootfsNotReadyError(rootfs_not_writable_error(bundled_rootfs_available(), rootfs, str(exc))) from exc


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 -m sandanalyze.worker <json_config>", file=sys.stderr)
        sys.exit(1)
    try:
        cfg = json.loads(sys.argv[1])
        sys.exit(run_job(cfg))
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", flush=True)
        sys.exit(1)
