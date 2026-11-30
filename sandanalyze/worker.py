"""Isolated emulation worker supporting both Qiling Framework and Mandiant Speakeasy.

Produces a unified behavioral JSON report (API calls, file/registry/network activity,
memory maps, dynamic strings, and execution statistics) alongside live console output.
"""

from __future__ import annotations

import json
import os
import platform
import shlex
import shutil
import sys
import time
from collections import defaultdict
from typing import Any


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
        "dynamic_strings": [],
        "memory_maps": [],
        "entry_points": [],
        "errors": [],
    }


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


# ---------------------------------------------------------------------------
# Mandiant Speakeasy Backend (Windows PE / DLL / SYS / Shellcode)
# ---------------------------------------------------------------------------
def _run_speakeasy(config: dict[str, Any]) -> int:
    mode = config["mode"]
    target = os.path.basename(config.get("file_path", "shellcode"))
    report = _new_report("speakeasy", mode, target)

    try:
        import inspect
        import speakeasy  # type: ignore
    except ImportError as exc:
        msg = (
            f"Speakeasy is not installed in this Python environment ({sys.executable}). "
            f"Install with: pip install speakeasy-emulator ({exc})"
        )
        print(f"[!] {msg}", flush=True)
        report["errors"].append(msg)
        _write_report(config.get("report_path"), report)
        return 2

    timeout_ms = int(config.get("timeout", 0) or 0)
    max_api_count = int(config.get("max_api_count", 0) or 0)
    se_config: Any = None
    try:
        from speakeasy.config import SpeakeasyConfig  # type: ignore

        cfg_obj = SpeakeasyConfig()
        if timeout_ms > 0:
            cfg_obj.limits.per_run_time = max(1, timeout_ms // 1000)
        if max_api_count > 0:
            cfg_obj.limits.api_calls = max_api_count
        if config.get("api_hammering"):
            cfg_obj.limits.api_loop_calls = 500
        se_config = cfg_obj
    except Exception:
        se_config = None

    print(f"[*] Initializing Speakeasy emulator | mode={mode} | target={target}", flush=True)
    se = speakeasy.Speakeasy(config=se_config)

    try:
        if mode == "speakeasy_pe":
            src = config["file_path"]
            all_eps = bool(config.get("all_entrypoints", True))
            print(f"[*] Loading PE module: {src}", flush=True)
            module = se.load_module(path=src)
            sig = inspect.signature(se.run_module)
            if "all_entrypoints" in sig.parameters:
                se.run_module(module, all_entrypoints=all_eps)
            else:
                se.run_module(module)
        elif mode == "speakeasy_shellcode":
            hex_str = (config.get("shellcode_hex") or "").replace(" ", "").replace("\\x", "").replace("0x", "").strip()
            if not hex_str:
                raise ValueError("Shellcode hex payload is empty.")
            raw = bytes.fromhex(hex_str)
            arch_str = (config.get("arch") or "x86").lower()
            se_arch: Any = "amd64" if arch_str in ("x86_64", "amd64", "64") else "x86"
            try:
                from speakeasy.winenv import arch as e_arch  # type: ignore

                se_arch = e_arch.ARCH_AMD64 if se_arch == "amd64" else e_arch.ARCH_X86
            except Exception:
                pass
            print(f"[*] Loading {len(raw)} bytes of Windows shellcode ({arch_str})", flush=True)
            sc_addr = se.load_shellcode(None, se_arch, data=raw)
            se.run_shellcode(sc_addr)
        else:
            raise ValueError(f"Unsupported Speakeasy mode: {mode}")

        raw_obj = se.get_report()
        raw_report = raw_obj.model_dump(mode="json") if hasattr(raw_obj, "model_dump") else (raw_obj or {})
        _normalize_speakeasy_report(raw_report, report)
        print(
            f"[+] Speakeasy finished | APIs={report['summary']['api_count']} "
            f"| Files={report['summary']['file_events']} "
            f"| Registry={report['summary']['registry_events']} "
            f"| Network={report['summary']['network_events']}",
            flush=True,
        )
        return 0
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        print(f"[!] Speakeasy error: {err}", flush=True)
        report["errors"].append(err)
        try:
            raw_obj = se.get_report()
            raw_report = raw_obj.model_dump(mode="json") if hasattr(raw_obj, "model_dump") else (raw_obj or {})
            _normalize_speakeasy_report(raw_report, report)
        except Exception:
            pass
        return 1
    finally:
        try:
            se.shutdown()
        except Exception:
            pass
        _write_report(config.get("report_path"), report)


def _normalize_speakeasy_report(raw: dict[str, Any], out: dict[str, Any]) -> None:
    # Speakeasy 2.x schema (`runs` + `events` + `strings.in_memory`)
    runs = raw.get("runs")
    if isinstance(runs, list):
        out["entry_points"] = [
            {
                "type": str(r.get("type", "run")),
                "name": r.get("name"),
                "start_addr": r.get("start_address"),
                "ret_val": r.get("return_value"),
                "error": r.get("error"),
            }
            for r in runs
        ]
        for r in runs:
            ctx = str(r.get("type", "run"))
            for ev in r.get("events") or []:
                ev_type = str(ev.get("event", "")).lower()
                if ev_type == "api" or "api_name" in ev:
                    raw_args = ev.get("args") or []
                    fmt_args = {
                        str(a.get("name", f"arg{i}")): a.get("display", a.get("value"))
                        for i, a in enumerate(raw_args)
                        if isinstance(a, dict)
                    } if isinstance(raw_args, list) else raw_args
                    pc = (ev.get("pos") or {}).get("pc")
                    out["apis"].append(
                        {
                            "api": str(ev.get("api_name", "")),
                            "args": fmt_args,
                            "ret_val": ev.get("return_value"),
                            "pc": pc,
                            "context": ctx,
                        }
                    )
                elif "file" in ev_type:
                    out["file_access"].append(ev)
                elif "reg" in ev_type:
                    out["registry_access"].append(ev)
                elif any(k in ev_type for k in ("net", "dns", "http", "socket")):
                    out["network_events"].append(ev)

            accesses = r.get("accesses") or {}
            if isinstance(accesses, dict):
                out["file_access"].extend(accesses.get("files") or [])
                out["registry_access"].extend(accesses.get("registry") or [])
                out["network_events"].extend(accesses.get("network") or [])

        strings = raw.get("strings") or {}
        if isinstance(strings, dict):
            in_mem = strings.get("in_memory") or strings
            dyn: list[str] = []
            if isinstance(in_mem, dict):
                for grp in ("ansi", "unicode"):
                    for item in (in_mem.get(grp) or [])[:150]:
                        dyn.append(item.get("string", str(item)) if isinstance(item, dict) else str(item))
            out["dynamic_strings"] = dyn

        out["summary"].update(
            {
                "api_count": len(out["apis"]),
                "file_events": len(out["file_access"]),
                "registry_events": len(out["registry_access"]),
                "network_events": len(out["network_events"]),
                "entry_points": len(out["entry_points"]),
            }
        )
        return

    # Speakeasy 1.x legacy schema (`entry_points`)
    eps = raw.get("entry_points", [])
    out["entry_points"] = [
        {
            "type": ep.get("ep_type", "unknown"),
            "start_addr": ep.get("start_addr"),
            "ret_val": ep.get("ret_val"),
            "error": ep.get("error"),
        }
        for ep in eps
    ]

    for ep in eps:
        ep_label = ep.get("ep_type", "ep")
        for api in ep.get("apis", []):
            out["apis"].append(
                {
                    "api": api.get("api_name", ""),
                    "args": api.get("args", []),
                    "ret_val": api.get("ret_val"),
                    "pc": api.get("pc"),
                    "context": ep_label,
                }
            )
        for fa in ep.get("file_access", []):
            out["file_access"].append(fa)
        for ra in ep.get("registry_access", []):
            out["registry_access"].append(ra)
        net = ep.get("network_events", {})
        if isinstance(net, dict):
            for kind, events in net.items():
                if isinstance(events, list):
                    for ev in events:
                        out["network_events"].append({"type": kind, **ev} if isinstance(ev, dict) else {"type": kind, "value": ev})
        elif isinstance(net, list):
            out["network_events"].extend(net)

    strings = raw.get("strings", {})
    if isinstance(strings, dict):
        dyn = []
        for grp in ("ansi", "unicode"):
            for item in strings.get(grp, [])[:200]:
                dyn.append(item.get("string", str(item)) if isinstance(item, dict) else str(item))
        out["dynamic_strings"] = dyn

    out["summary"].update(
        {
            "api_count": len(out["apis"]),
            "file_events": len(out["file_access"]),
            "registry_events": len(out["registry_access"]),
            "network_events": len(out["network_events"]),
            "entry_points": len(out["entry_points"]),
        }
    )


# ---------------------------------------------------------------------------
# Qiling Framework Backend (Multi-OS & Architecture)
# ---------------------------------------------------------------------------
def _run_qiling(config: dict[str, Any]) -> int:
    mode = config["mode"]
    target = os.path.basename(config.get("file_path", "shellcode"))
    report = _new_report("qiling", mode, target)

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
    timeout = int(config.get("timeout", 0) or 0)
    rootfs_base = config.get("rootfs_base", "examples/rootfs")
    extra_args = shlex.split(config.get("argv") or "")
    capture_telemetry = bool(config.get("capture_telemetry", True))
    block_counter = {"count": 0}

    def _classify_and_record_api(name: str, args: Any, ret_val: Any, pc: Any, context: str = "qiling") -> None:
        if len(report["apis"]) >= 2000:
            return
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
        if any(k in low for k in ("file", "directory", "path", "open", "readfile", "writefile")):
            report["file_access"].append({"api": str(name), "params": norm_args, "ret_val": ret_str})
        if low.startswith("reg") or "key" in low and ("ntopen" in low or "ntquery" in low or "ntset" in low):
            report["registry_access"].append({"api": str(name), "params": norm_args, "ret_val": ret_str})
        if any(k in low for k in ("internet", "http", "url", "wsa", "socket", "connect", "dns", "recv", "send")):
            report["network_events"].append({"type": str(name), "params": norm_args, "ret_val": ret_str})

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
            rootfs = config.get("rootfs") or os.path.join(
                rootfs_base, "x8664_windows" if arch_choice == "x86_64" else "x86_windows"
            )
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
            rootfs = config.get("rootfs") or os.path.join(rootfs_base, "x86_windows")
            target_bin = _ensure_bin_copy(src, rootfs)
            print(f"[*] Mapping \\\\.\\PHYSICALDRIVE{drive_id} -> FakeDrive", flush=True)
            ql = Qiling([target_bin, *extra_args], rootfs, archtype=QL_ARCH.X86, ostype=QL_OS.WINDOWS, verbose=verbose)
            ql.add_fs_mapper(rf"\\.\PHYSICALDRIVE{drive_id}", FakeDrive())
            attach_telemetry(ql, is_windows=True)
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout or 5000)

        # 3. Android (ARM / ARM64)
        elif mode in ("android_arm64", "android_arm"):
            from qiling.os.posix import syscall

            src = config["file_path"]
            is_64 = mode == "android_arm64"
            rootfs = config.get("rootfs") or os.path.join(rootfs_base, "arm64_android6")
            target_bin = _ensure_bin_copy(src, rootfs)

            def my_syscall_close(ql_inst: Qiling, fd: int) -> int:
                return 0 if fd in (0, 1, 2) else syscall.ql_syscall_close(ql_inst, fd)

            env = {"ANDROID_DATA": "/data", "ANDROID_ROOT": "/system"}
            profile_key = "OS64" if is_64 else "OS32"
            ql = Qiling(
                [target_bin, *extra_args],
                rootfs,
                env=env,
                profile={profile_key: {"mmap_address": 0x68000000}},
                multithread=True,
                verbose=verbose,
            )
            ql.os.set_syscall("close", my_syscall_close)
            ql.add_fs_mapper("/proc/self/task/2000/maps", FakeMaps(ql))
            attach_telemetry(ql)
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout) if timeout > 0 else ql.run()

        # 4. iOS (ARM64) & macOS (x86_64)
        elif mode in ("ios_arm64", "macos_x86_64"):
            from qiling.os.posix import syscall

            src = config["file_path"]
            default_rtfs = "arm64_ios" if mode == "ios_arm64" else "x8664_macos"
            rootfs = config.get("rootfs") or os.path.join(rootfs_base, default_rtfs)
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

        # 5. Linux / FreeBSD
        elif mode in ("linux_x86_64", "linux_x86", "linux_arm", "freebsd_x86_64"):
            src = config["file_path"]
            default_rootfs = {
                "linux_x86_64": "x8664_linux",
                "linux_x86": "x86_linux",
                "linux_arm": "arm_linux",
                "freebsd_x86_64": "x8664_freebsd",
            }[mode]
            rootfs = config.get("rootfs") or os.path.join(rootfs_base, default_rootfs)
            target_bin = _ensure_bin_copy(src, rootfs)

            kwargs = {"verbose": verbose}
            if mode == "linux_x86":
                kwargs["ostype"] = QL_OS.LINUX
                kwargs["archtype"] = QL_ARCH.X86

            ql = Qiling([target_bin, *extra_args], rootfs, **kwargs)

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
            }
            ql_os = os_map.get(target_os, QL_OS.LINUX)
            ql_arch = arch_map.get(arch_choice, QL_ARCH.X86)
            default_rtfs = f"{'x8664' if arch_choice == 'x86_64' else arch_choice}_{target_os}"
            rootfs = config.get("rootfs") or os.path.join(rootfs_base, default_rtfs)

            print(f"[*] Running {len(shellcode)} bytes of shellcode ({target_os}/{arch_choice})", flush=True)
            ql = Qiling(code=shellcode, rootfs=rootfs, archtype=ql_arch, ostype=ql_os, verbose=verbose)
            attach_telemetry(ql, is_windows=(target_os == "windows"))
            _apply_debugger(ql, debugger)
            ql.run(timeout=timeout or 5000)

        else:
            raise ValueError(f"Unsupported Qiling mode: {mode}")

        return 0
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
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
    mode = config.get("mode", "")
    if mode.startswith("speakeasy_") or config.get("engine") == "speakeasy":
        return _run_speakeasy(config)
    return _run_qiling(config)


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
