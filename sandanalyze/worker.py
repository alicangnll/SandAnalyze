"""Isolated Qiling worker executed as a subprocess by sandanalyze.engine.

Consolidates all emulation profiles previously spread across:
- classes/Windows_X86_64.py
- classes/Linux_X86_64.py
- classes/Linux_ARM.py
- classes/Android.py
- classes/iOS.py
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
from collections import defaultdict
from typing import Any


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


def _patch_imports_guard() -> None:
    """Make the PE loader tolerate DLLs with an unparseable import directory.

    Some PE files (e.g. recent wine-built system DLLs, and rare real Windows
    ones) declare an import directory whose contents pefile cannot turn into
    DIRECTORY_ENTRY_IMPORT. Qiling's init_imports crashes with AttributeError
    on those, aborting emulation. Wrap it so the import stage is skipped
    instead. The failure happens before the first import is processed, so no
    partial IAT state needs to be undone.
    """
    from qiling.loader import pe as ql_pe

    if getattr(ql_pe.Process.init_imports, "_imports_guard", False):
        return
    original = ql_pe.Process.init_imports

    def init_imports_safe(self, pe: Any, is_driver: bool) -> None:
        try:
            return original(self, pe, is_driver)
        except AttributeError as exc:
            if "DIRECTORY_ENTRY_IMPORT" not in str(exc):
                raise
            self.ql.log.debug("Import directory present but not parseable by pefile; skipping imports")

    init_imports_safe._imports_guard = True  # type: ignore[attr-defined]
    ql_pe.Process.init_imports = init_imports_safe  # type: ignore[method-assign]


def run_job(config: dict[str, Any]) -> int:
    try:
        from qiling import Qiling
        from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
        from qiling.os.mapper import QlFsMappedObject
    except ImportError as exc:
        print(
            f"[!] Qiling Framework is not installed in this Python environment ({sys.executable}).\n"
            f"    ImportError: {exc}\n"
            "    Install it with: pip install qiling pefile capstone\n"
            "    Note: Static inspection (PE/ELF/Mach-O headers, Capstone disassembly, strings, hex dump) "
            "works without Qiling.",
            flush=True,
        )
        return 2

    _patch_imports_guard()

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

    mode = config["mode"]
    debugger = config.get("debugger", "nodebug")
    verbose = _parse_verbosity(config.get("verbose", "debug"), QL_VERBOSE)
    timeout = int(config.get("timeout", 0) or 0)
    rootfs_base = config.get("rootfs_base", "examples/rootfs")

    print(f"[*] Starting SandAnalyze job | mode={mode} | debugger={debugger} | host={platform.system()}", flush=True)

    # 1. Windows PE Sandbox (x86 / x86_64)
    if mode == "windows_sandbox":
        src = config["file_path"]
        arch_choice = config.get("arch", "auto")
        if arch_choice == "auto":
            from sandanalyze.inspector import inspect_binary

            meta = inspect_binary(src)
            arch_choice = "x86_64" if meta.get("bits") == 64 else "x86"
            print(f"[+] Detected PE architecture: {arch_choice} ({meta.get('bits')}-bit)", flush=True)

        ql_arch = QL_ARCH.X8664 if arch_choice == "x86_64" else QL_ARCH.X86
        rootfs = config.get("rootfs") or os.path.join(
            rootfs_base, "x8664_windows" if arch_choice == "x86_64" else "x86_windows"
        )
        target_bin = _ensure_bin_copy(src, rootfs)
        print(f"[*] Rootfs: {rootfs}", flush=True)
        print(f"[*] Target: {target_bin}", flush=True)

        ql = Qiling([target_bin], rootfs, archtype=ql_arch, ostype=QL_OS.WINDOWS, verbose=verbose)
        if config.get("hook_getprocaddress"):
            def _hook_gpa(ql_inst: Qiling, addr: int, params: dict[str, Any]):
                print(f"[HOOK] GetProcAddress -> {params}", flush=True)
                return addr, params

            ql.os.set_api("GetProcAddress", _hook_gpa)
        _apply_debugger(ql, debugger)
        ql.run(timeout=timeout) if timeout > 0 else ql.run()
        return 0

    # 2. Windows Disk / Raw Binary Sandbox (PhysicalDrive mapper)
    if mode == "windows_disk":
        src = config["file_path"]
        drive_id = int(config.get("drive_id", 0))
        rootfs = config.get("rootfs") or os.path.join(rootfs_base, "x86_windows")
        target_bin = _ensure_bin_copy(src, rootfs)
        print(f"[*] Rootfs: {rootfs} | FakeDrive: \\\\.\\PHYSICALDRIVE{drive_id}", flush=True)

        ql = Qiling([target_bin], rootfs, archtype=QL_ARCH.X86, ostype=QL_OS.WINDOWS, verbose=verbose)
        ql.add_fs_mapper(rf"\\.\PHYSICALDRIVE{drive_id}", FakeDrive())
        _apply_debugger(ql, debugger)
        ql.run(timeout=timeout or 5000)
        return 0

    # 3. Android (ARM / ARM64)
    if mode in ("android_arm64", "android_arm"):
        from qiling.os.posix import syscall

        src = config["file_path"]
        is_64 = mode == "android_arm64"
        rootfs = config.get("rootfs") or os.path.join(rootfs_base, "arm64_android6")
        target_bin = _ensure_bin_copy(src, rootfs)

        def my_syscall_close(ql_inst: Qiling, fd: int) -> int:
            if fd in (0, 1, 2):
                return 0
            return syscall.ql_syscall_close(ql_inst, fd)

        env = {"ANDROID_DATA": "/data", "ANDROID_ROOT": "/system"}
        profile_key = "OS64" if is_64 else "OS32"
        ql = Qiling(
            [target_bin],
            rootfs,
            env=env,
            profile={profile_key: {"mmap_address": 0x68000000}},
            multithread=True,
            verbose=verbose,
        )
        ql.os.set_syscall("close", my_syscall_close)
        ql.add_fs_mapper("/proc/self/task/2000/maps", FakeMaps(ql))
        _apply_debugger(ql, debugger)
        ql.run(timeout=timeout) if timeout > 0 else ql.run()
        return 0

    # 4. iOS (ARM64)
    if mode == "ios_arm64":
        from qiling.os.posix import syscall

        src = config["file_path"]
        rootfs = config.get("rootfs") or os.path.join(rootfs_base, "arm64_ios")
        target_bin = _ensure_bin_copy(src, rootfs)

        def my_syscall_close(ql_inst: Qiling, fd: int) -> int:
            if fd in (0, 1, 2):
                return 0
            return syscall.ql_syscall_close(ql_inst, fd)

        env = {"ANDROID_DATA": "/data", "ANDROID_ROOT": "/system"}
        ql = Qiling(
            [target_bin],
            rootfs,
            env=env,
            profile={"OS64": {"mmap_address": 0x68000000}},
            multithread=True,
            verbose=verbose,
        )
        ql.os.set_syscall("close", my_syscall_close)
        ql.add_fs_mapper("/proc/self/task/2000/maps", FakeMaps(ql))
        _apply_debugger(ql, debugger)
        ql.run(timeout=timeout) if timeout > 0 else ql.run()
        return 0

    # 5. Linux x86 / x86_64 / ARM / FreeBSD
    if mode in ("linux_x86_64", "linux_x86", "linux_arm", "freebsd_x86_64"):
        src = config["file_path"]
        default_rootfs = {
            "linux_x86_64": "x8664_linux",
            "linux_x86": "x86_linux",
            "linux_arm": "arm_linux",
            "freebsd_x86_64": "x8664_freebsd",
        }[mode]
        rootfs = config.get("rootfs") or os.path.join(rootfs_base, default_rootfs)
        target_bin = _ensure_bin_copy(src, rootfs)

        kwargs: dict[str, Any] = {"verbose": verbose}
        if mode == "linux_x86":
            kwargs["ostype"] = QL_OS.LINUX
            kwargs["archtype"] = QL_ARCH.X86

        ql = Qiling([target_bin], rootfs, **kwargs)

        # Optional binary/library patching (from original Linux_X86_64.py)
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

        # Optional memory snapshot save/restore test (from original Linux_ARM.py)
        if config.get("mem_snapshot"):
            print("[*] Taking and restoring memory snapshot...", flush=True)
            snap = ql.mem.save()
            ql.mem.restore(snap)

        _apply_debugger(ql, debugger)
        ql.run(timeout=timeout) if timeout > 0 else ql.run()
        return 0

    # 6. Shellcode Runner (Windows / Linux)
    if mode == "shellcode":
        hex_str = (config.get("shellcode_hex") or "").replace(" ", "").replace("\\x", "").replace("0x", "").strip()
        if not hex_str:
            print("[!] Shellcode hex payload is empty.", flush=True)
            return 1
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
        _apply_debugger(ql, debugger)
        ql.run(timeout=timeout or 5000)
        return 0

    print(f"[!] Unsupported analysis mode: {mode}", flush=True)
    return 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 -m sandanalyze.worker <json_config>", file=sys.stderr)
        sys.exit(1)
    try:
        cfg = json.loads(sys.argv[1])
        code = run_job(cfg)
        sys.exit(code)
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", flush=True)
        sys.exit(1)
