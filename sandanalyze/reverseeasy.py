"""ReverseEasy — Native behavioral malware analysis engine combining Qiling emulation
with Speakeasy-style telemetry, anti-analysis bypasses, API hammering protection,
in-memory string/IOC extraction, and structured JSON reporting.

Requires only Qiling + Capstone (no `speakeasy-emulator` dependency).
"""

from __future__ import annotations

import os
import platform
import re
import shlex
import shutil
import sys
import time
from collections import Counter
from typing import Any

from sandanalyze.rootfs_overlay import use_rootfs
from sandanalyze.rootfs_setup import RootfsNotReadyError, prepare_windows_rootfs


URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|onion|de|uk|tk|cc|me)\b", re.IGNORECASE)
REG_KEY_RE = re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|Software\\[^\s\"']{3,120})\b", re.IGNORECASE)
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|*?]{3,160}")
ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,180}")


def _extract_iocs(texts: list[str]) -> dict[str, list[str]]:
    blob = "\n".join(texts)
    urls = sorted(set(URL_RE.findall(blob)))[:100]
    ips = sorted(set(ip for ip in IPV4_RE.findall(blob) if not ip.startswith(("0.", "127.", "255."))))[:100]
    domains = sorted(set(DOMAIN_RE.findall(blob)))[:100]
    reg_keys = sorted(set(REG_KEY_RE.findall(blob)))[:100]
    paths = sorted(set(WIN_PATH_RE.findall(blob)))[:100]
    return {
        "urls": urls,
        "ips": ips,
        "domains": domains,
        "registry_keys": reg_keys,
        "file_paths": paths,
    }


def _scan_dynamic_strings(ql: Any, limit: int = 200) -> list[str]:
    """Scan heap and writable/RWX memory segments for newly decrypted/unpacked strings."""
    found: list[str] = []
    seen: set[str] = set()
    try:
        for item in ql.mem.get_mapinfo():
            lbound, ubound, perms, label = item[0], item[1], str(item[2]), str(item[3])
            size = ubound - lbound
            # Focus on heap, stack-adjacent, or dynamically allocated writable regions
            if size <= 0 or size > 2 * 1024 * 1024:
                continue
            if "[heap]" not in label.lower() and "w" not in perms.lower():
                continue
            if label.lower().endswith(".dll"):
                continue
            try:
                raw = bytes(ql.mem.read(lbound, min(size, 256 * 1024)))
            except Exception:
                continue
            for m in ASCII_STR_RE.findall(raw):
                s = m.decode("ascii", errors="ignore").strip()
                if len(s) >= 5 and s not in seen:
                    seen.add(s)
                    found.append(s)
                    if len(found) >= limit:
                        return found
    except Exception:
        pass
    return found


def run_reverseeasy(config: dict[str, Any], patch_qiling_compat: Any, write_report: Any) -> int:
    mode = config.get("mode", "reverseeasy_pe")
    target = os.path.basename(config.get("file_path", "shellcode"))

    report: dict[str, Any] = {
        "engine": "reverseeasy",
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
            "alerts": 0,
            "iocs_found": 0,
        },
        "alerts": [],
        "iocs": {"urls": [], "ips": [], "domains": [], "registry_keys": [], "file_paths": []},
        "apis": [],
        "file_access": [],
        "registry_access": [],
        "network_events": [],
        "process_events": [],
        "dynamic_strings": [],
        "memory_maps": [],
        "errors": [],
    }

    try:
        from qiling import Qiling
        from qiling.const import QL_ARCH, QL_INTERCEPT, QL_OS, QL_VERBOSE
    except ImportError as exc:
        msg = f"ReverseEasy requires Qiling Framework ({exc}). Install with: pip install qiling pefile capstone"
        print(f"[!] {msg}", flush=True)
        report["errors"].append(msg)
        write_report(config.get("report_path"), report)
        return 2

    patch_qiling_compat()

    rootfs_base = config.get("rootfs_base", "examples/rootfs")
    timeout = max(1000, min(int(config.get("timeout", 0) or 0) or 300000, 1800000))
    max_api_count = int(config.get("max_api_count", 0) or 0)
    api_hammering = bool(config.get("api_hammering", True))
    anti_analysis_bypass = bool(config.get("anti_analysis_bypass", True))
    extra_args = shlex.split(config.get("argv") or "")

    api_counts: Counter[str] = Counter()
    block_counter = {"count": 0}
    hammering_limit = 500
    seen_alerts: set[str] = set()

    def add_alert(kind: str, detail: str) -> None:
        key = f"{kind}:{detail}"
        if key not in seen_alerts:
            seen_alerts.add(key)
            report["alerts"].append({"type": kind, "detail": detail})
            print(f"[ALERT][{kind}] {detail}", flush=True)

    def record_api(ql_inst: Any, name: str, params: Any, retval: Any, address: Any) -> None:
        name = name.removeprefix("hook_")
        api_counts[name] += 1
        norm_args = {str(k): str(v) for k, v in params.items()} if isinstance(params, dict) else params
        pc_str = hex(address) if isinstance(address, int) else (str(address) if address is not None else None)
        ret_str = hex(retval) if isinstance(retval, int) else (str(retval) if retval is not None else None)

        if len(report["apis"]) < 2500:
            report["apis"].append(
                {
                    "api": name,
                    "args": norm_args,
                    "ret_val": ret_str,
                    "pc": pc_str,
                    "context": "reverseeasy",
                }
            )

        low = name.lower()
        if any(k in low for k in ("file", "directory", "path", "open", "readfile", "writefile", "deletefile", "resource")):
            report["file_access"].append({"api": name, "params": norm_args, "ret_val": ret_str, "pc": pc_str})
        if low.startswith("reg") or "shgetvalue" in low or ("key" in low and any(p in low for p in ("ntopen", "ntquery", "ntset", "ntcreate", "ntdelete"))):
            report["registry_access"].append({"op": name, "key": str(norm_args), "ret_val": ret_str, "pc": pc_str})
        if any(k in low for k in ("internet", "http", "url", "wsa", "socket", "connect", "dns", "recv", "send", "gethost")):
            report["network_events"].append({"type": name, "params": norm_args, "ret_val": ret_str, "pc": pc_str})
        if any(k in low for k in ("service", "scmanager", "process", "winexec", "shellexecute", "getprocaddress", "loadlibrary", "thread", "mutex")):
            report["process_events"].append({"api": name, "params": norm_args, "ret_val": ret_str, "pc": pc_str})

        # Behavioral alerts (Speakeasy-inspired)
        if any(k in low for k in ("virtualalloc", "virtualprotect")):
            args_txt = str(norm_args).lower()
            if "0x40" in args_txt or "64" in args_txt:
                add_alert("rwx_memory", f"{name} requested PAGE_EXECUTE_READWRITE (0x40) at {pc_str}")
        if any(k in low for k in ("writeprocessmemory", "createremotethread", "ntunmapviewofsection", "setthreadcontext")):
            add_alert("process_injection", f"Potential injection API called: {name} ({norm_args})")
        if any(k in low for k in ("createprocess", "winexec", "shellexecute")):
            add_alert("process_execution", f"Process execution attempt via {name}: {norm_args}")
        if any(k in low for k in ("internetopenurl", "urldownloadtofile", "connect")):
            add_alert("network_activity", f"Outbound network call via {name}: {norm_args}")

        # API hammering protection
        if api_hammering and api_counts[name] == hammering_limit:
            add_alert("api_hammering", f"{name} called {hammering_limit}+ times; stopping hammering loop")
            try:
                ql_inst.emu_stop()
            except Exception:
                pass

        if max_api_count > 0 and len(report["apis"]) >= max_api_count:
            add_alert("api_limit", f"Reached configured max_api_count ({max_api_count})")
            try:
                ql_inst.emu_stop()
            except Exception:
                pass

    print(
        f"[*] Starting ReverseEasy | mode={mode} | target={target} | "
        f"anti_analysis_bypass={anti_analysis_bypass} | api_hammering={api_hammering}",
        flush=True,
    )
    from sandanalyze.worker import _extract_file_iocs, _patch_qiling_pe_ordinal_fallback

    _patch_qiling_pe_ordinal_fallback()
    if config.get("file_path"):
        _extract_file_iocs(config["file_path"], report)

    ql: Any = None
    try:
        if mode == "reverseeasy_pe":
            src = config["file_path"]
            arch_choice = config.get("arch", "auto")
            if arch_choice == "auto":
                from sandanalyze.inspector import inspect_binary

                meta = inspect_binary(src)
                arch_choice = "x86_64" if meta.get("bits") == 64 else "x86"
                print(f"[+] ReverseEasy detected PE arch: {arch_choice}", flush=True)

            ql_arch = QL_ARCH.X8664 if arch_choice == "x86_64" else QL_ARCH.X86
            rootfs = config.get("rootfs") or use_rootfs(
                rootfs_base, "x8664_windows" if arch_choice == "x86_64" else "x86_windows"
            )
            prepare_windows_rootfs(rootfs)
            bin_dir = os.path.join(rootfs, "bin")
            os.makedirs(bin_dir, exist_ok=True)
            target_bin = os.path.join(bin_dir, os.path.basename(src))
            shutil.copyfile(src, target_bin)

            ql = Qiling([target_bin, *extra_args], rootfs, archtype=ql_arch, ostype=QL_OS.WINDOWS, verbose=QL_VERBOSE.DEBUG)

        elif mode == "reverseeasy_shellcode":
            hex_str = (config.get("shellcode_hex") or "").replace(" ", "").replace("\\x", "").replace("0x", "").strip()
            if not hex_str:
                raise ValueError("Shellcode hex payload is empty.")
            raw = bytes.fromhex(hex_str)
            target_os = (config.get("target_os") or "windows").lower()
            arch_choice = (config.get("arch") or "x86").lower()

            os_map = {"windows": QL_OS.WINDOWS, "linux": QL_OS.LINUX}
            arch_map = {
                "x86": QL_ARCH.X86,
                "x86_64": QL_ARCH.X8664,
                "arm": QL_ARCH.ARM,
                "arm64": QL_ARCH.ARM64,
            }
            ql_os = os_map.get(target_os, QL_OS.WINDOWS)
            ql_arch = arch_map.get(arch_choice, QL_ARCH.X86)
            default_rtfs = f"{'x8664' if arch_choice == 'x86_64' else arch_choice}_{target_os}"
            rootfs = config.get("rootfs") or use_rootfs(rootfs_base, default_rtfs)
            if target_os == "windows" and arch_choice in ("x86", "x86_64"):
                prepare_windows_rootfs(rootfs, require_dlls=False)
            print(f"[*] ReverseEasy loading {len(raw)} bytes shellcode ({target_os}/{arch_choice})", flush=True)
            ql = Qiling(code=raw, rootfs=rootfs, archtype=ql_arch, ostype=ql_os, verbose=QL_VERBOSE.DEBUG)
        else:
            raise ValueError(f"Unsupported ReverseEasy mode: {mode}")

        # Basic block counter
        def _on_block(_ql: Any, _addr: int, _size: int) -> None:
            block_counter["count"] += 1

        try:
            ql.hook_block(_on_block)
        except Exception:
            pass

        # Wrap Qiling's stats.log_api_call to capture 100% of API invocations
        stats = getattr(ql.os, "stats", None)
        if stats is not None and hasattr(stats, "log_api_call"):
            orig_log = stats.log_api_call

            def _wrapped_log(address: Any, name: Any, params: Any, retval: Any = None, retaddr: Any = None, *a: Any, **kw: Any):
                try:
                    record_api(ql, str(name), params or {}, retval, address)
                except Exception:
                    pass
                return orig_log(address, name, params, retval, retaddr, *a, **kw)

            stats.log_api_call = _wrapped_log

        # Hook Qiling RegistryManager (captures all registry reads/writes/creates directly)
        reg_mgr = getattr(ql.os, "registry_manager", None)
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

        # Anti-analysis bypass hooks (Speakeasy-inspired)
        if anti_analysis_bypass and getattr(ql.os, "type", None) == QL_OS.WINDOWS:
            def _bypass_is_debugger(_ql: Any, address: int, params: dict[str, Any]):
                add_alert("anti_debug_bypass", "IsDebuggerPresent intercepted -> returning 0")
                return 0

            def _fast_sleep(_ql: Any, address: int, params: dict[str, Any]):
                ms = params.get("dwMilliseconds", 0)
                add_alert("sleep_skip", f"Sleep({ms}ms) fast-forwarded")
                return 0

            for api_name, fn in (("IsDebuggerPresent", _bypass_is_debugger), ("Sleep", _fast_sleep)):
                try:
                    ql.os.set_api(api_name, fn, QL_INTERCEPT.CALL)
                except Exception:
                    pass

        ql.run(timeout=timeout or 15000)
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
        print(f"[!] ReverseEasy stopped: {err}", flush=True)
        report["errors"].append(err)
        return 1
    finally:
        if ql is not None:
            # Capture memory maps
            try:
                for item in ql.mem.get_mapinfo():
                    lbound, ubound, perms, label = item[0], item[1], item[2], item[3]
                    report["memory_maps"].append(
                        {
                            "start": f"0x{lbound:08x}",
                            "end": f"0x{ubound:08x}",
                            "size": ubound - lbound,
                            "perms": str(perms),
                            "label": str(label),
                        }
                    )
            except Exception:
                pass

            # Harvest strings from Qiling stats + live heap/writable memory scan
            stat_strings: list[str] = []
            stats = getattr(ql.os, "stats", None)
            if stats is not None:
                raw_s = getattr(stats, "strings", None)
                if isinstance(raw_s, dict):
                    stat_strings = [str(s) for s in list(raw_s.keys())[:150]]
                elif isinstance(raw_s, (list, set)):
                    stat_strings = [str(s) for s in list(raw_s)[:150]]

            mem_strings = _scan_dynamic_strings(ql, limit=200)
            merged_strings = list(dict.fromkeys([*stat_strings, *mem_strings]))[:250]
            report["dynamic_strings"] = merged_strings

            # Extract IOCs from API arguments + dynamic strings
            ioc_corpus = list(merged_strings)
            for a in report["apis"]:
                ioc_corpus.append(str(a.get("args", "")))
            report["iocs"] = _extract_iocs(ioc_corpus)

        ioc_total = sum(len(v) for v in report["iocs"].values())
        report["summary"].update(
            {
                "api_count": len(report["apis"]),
                "file_events": len(report["file_access"]),
                "registry_events": len(report["registry_access"]),
                "network_events": len(report["network_events"]),
                "basic_blocks": block_counter["count"],
                "alerts": len(report["alerts"]),
                "iocs_found": ioc_total,
            }
        )
        print(
            f"[+] ReverseEasy summary | APIs={report['summary']['api_count']} "
            f"| Alerts={report['summary']['alerts']} | IOCs={ioc_total} "
            f"| Blocks={report['summary']['basic_blocks']}",
            flush=True,
        )
        write_report(config.get("report_path"), report)
