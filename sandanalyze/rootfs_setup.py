"""Windows emulation rootfs preparation for Qiling.

Qiling's Windows backend needs, inside the rootfs profile it emulates in, the DLLs collected by
``dllscollector.bat`` (``Windows/System32``) and six registry hive files in ``Windows/registry``.
The DLLs are Microsoft binaries and are never part of the repository, so on a fresh clone (or a
new Docker host) a Windows job has nothing to load and must stop with instructions instead of a
raw loader error. The hives can be synthesised: a missing one is generated on demand and an
existing hive is never touched.
"""

from __future__ import annotations

import os
import struct
from typing import Any

HIVE_FILETIME = 132679680000000000  # fixed timestamp (2020-01-01, FILETIME)

WINDOWS_HIVES = ("SECURITY", "SAM", "SOFTWARE", "SYSTEM", "HARDWARE", "NTUSER.DAT")

# Without these two Qiling cannot even start loading a PE.
CORE_DLLS = ("ntdll.dll", "kernel32.dll")

BASE_BLOCK_SIZE = 0x1000
HBIN_SIZE = 0x1000

# Directory skeleton Qiling expects to find in a Windows rootfs.
_SKELETON = (
    "Windows/System32",
    "Windows/System32/drivers",
    "Windows/SysWOW64",
    "Windows/Temp",
    "Windows/registry",
    "registry",  # Qiling writes <rootfs>/registry/<target>_diff.json here
    "bin",
)

_FIX_OWNER = (
    "docker run --rm --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE -v <project>_rootfs:/rootfs "
    "alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc chown -R 10001:10001 /rootfs"
)
_MISSING_DLLS = (
    "Windows emulation rootfs is not installed: {rootfs}/Windows/System32 has no Windows DLLs "
    "(ntdll.dll, kernel32.dll).\n"
    "Qiling needs the DLLs collected with dllscollector.bat; they are not part of the repository.\n"
    "Import them from the Docker host (README: Docker > Windows emulation rootfs):\n"
    "  docker compose cp ./examples/rootfs/x8664_windows/. sandanalyze:/app/examples/rootfs/x8664_windows/\n"
    "  docker compose cp ./examples/rootfs/x86_windows/.    sandanalyze:/app/examples/rootfs/x86_windows/\n"
    f"  {_FIX_OWNER}\n"
    "  (volume name: docker volume ls --filter name=rootfs)"
)
_NOT_WRITABLE = (
    "Windows emulation rootfs {rootfs} is not writable by the user running SandAnalyze ({reason}).\n"
    "Fix its ownership from the Docker host:\n"
    f"  {_FIX_OWNER}\n"
    "  (volume name: docker volume ls --filter name=rootfs)"
)


class RootfsNotReadyError(RuntimeError):
    """The emulation rootfs lacks the Windows DLLs or cannot be written to."""


def _align_up(value: int, boundary: int) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def _build_hive(hive_name: str) -> bytes:
    """Build a minimal regf hive containing a single empty root key."""
    name_utf16 = hive_name.encode("utf-16-le")

    # --- base block (4K) ---------------------------------------------------
    base = bytearray(BASE_BLOCK_SIZE)
    base[0:4] = b"regf"
    struct.pack_into("<I", base, 0x04, 1)            # hive sequence 1
    struct.pack_into("<I", base, 0x08, 1)            # hive sequence 2 (equal: clean)
    struct.pack_into("<Q", base, 0x0C, HIVE_FILETIME)
    struct.pack_into("<I", base, 0x14, 1)            # format major version
    struct.pack_into("<I", base, 0x18, 5)            # format minor version
    struct.pack_into("<I", base, 0x1C, 0)            # file type: primary
    struct.pack_into("<I", base, 0x20, 1)            # file format: direct
    struct.pack_into("<I", base, 0x24, 0x20)         # root cell offset (hbin-relative)
    struct.pack_into("<I", base, 0x28, HBIN_SIZE)    # hive bins size
    struct.pack_into("<I", base, 0x2C, 0x1000)       # clustering factor
    base[0x30:0x30 + len(name_utf16)] = name_utf16   # hive file name (64 bytes)

    checksum = 0
    for offset in range(0, 0x1FC, 4):
        checksum ^= struct.unpack_from("<I", base, offset)[0]
    struct.pack_into("<I", base, 0x1FC, checksum)

    # --- single hbin holding the root key ----------------------------------
    hbin = bytearray(HBIN_SIZE)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 0x04, 0)            # relative offset of first hbin
    struct.pack_into("<I", hbin, 0x08, HBIN_SIZE)    # relative offset of next hbin

    # Root NK cell: offset 0x20 inside the hbin (cell header) / 0x24 (data).
    nk_size = 0x50 + len(name_utf16)
    cell_size = _align_up(nk_size + 4, 8)
    nk = bytearray(cell_size - 4)
    nk[0:2] = b"nk"
    struct.pack_into("<H", nk, 0x02, 0x0004)         # flags: root key
    struct.pack_into("<Q", nk, 0x04, HIVE_FILETIME)
    struct.pack_into("<I", nk, 0x10, 0x20)           # parent: self (root)
    struct.pack_into("<I", nk, 0x14, 0xFFFFFFFF)     # subkey count: 0
    struct.pack_into("<I", nk, 0x1C, 0xFFFFFFFF)     # subkey list: none
    struct.pack_into("<I", nk, 0x24, 0xFFFFFFFF)     # value count: 0
    struct.pack_into("<I", nk, 0x28, 0xFFFFFFFF)     # value list: none
    struct.pack_into("<H", nk, 0x48, len(name_utf16))
    nk[0x4C:0x4C + len(name_utf16)] = name_utf16

    hbin[0x20:0x24] = struct.pack("<i", -cell_size)  # negative size: allocated
    hbin[0x24:0x24 + len(nk)] = nk

    return bytes(base) + bytes(hbin)


def _dlls_present(rootfs: str) -> bool:
    try:
        names = {name.lower() for name in os.listdir(os.path.join(rootfs, "Windows", "System32"))}
    except OSError:
        return False
    return all(dll in names for dll in CORE_DLLS)


def _emulation_writable(rootfs: str) -> bool:
    """Emulation copies the sample into bin/ and stores registry changes in registry/.

    Each directory either exists and must be writable itself (a copy that merged into an
    existing profile leaves these owned by the copying account), or can still be created.
    """
    return all(
        os.access(path if os.path.isdir(path) else rootfs, os.W_OK)
        for path in (os.path.join(rootfs, "bin"), os.path.join(rootfs, "registry"))
    )


def windows_rootfs_state(rootfs: str) -> dict[str, Any]:
    """Readiness of one Windows rootfs profile (never modifies anything)."""
    dlls = _dlls_present(rootfs)
    writable = _emulation_writable(rootfs)
    return {"dlls_present": dlls, "writable": writable, "ready": dlls and writable}


def ensure_windows_registry(rootfs: str, overwrite: bool = False) -> list[str]:
    """Create the directory skeleton and any missing registry hive; returns the hives written."""
    for sub in _SKELETON:
        os.makedirs(os.path.join(rootfs, *sub.split("/")), exist_ok=True)
    registry = os.path.join(rootfs, "Windows", "registry")
    written: list[str] = []
    for hive in WINDOWS_HIVES:
        hive_path = os.path.join(registry, hive)
        if overwrite or not os.path.exists(hive_path):
            # A concurrent job may be opening the same hive: swap the finished file into place.
            temp_path = f"{hive_path}.{os.getpid()}.tmp"
            with open(temp_path, "wb") as f:
                f.write(_build_hive(hive))
            os.replace(temp_path, hive_path)
            written.append(hive)
    return written


def prepare_windows_rootfs(rootfs: str, require_dlls: bool = True) -> None:
    """Make `rootfs` usable for Qiling Windows emulation, or raise an error that says what to do."""
    if require_dlls and not _dlls_present(rootfs):
        raise RootfsNotReadyError(_MISSING_DLLS.format(rootfs=rootfs))
    try:
        ensure_windows_registry(rootfs)
    except OSError as exc:
        raise RootfsNotReadyError(_NOT_WRITABLE.format(rootfs=rootfs, reason=exc)) from exc
    if not _emulation_writable(rootfs):
        raise RootfsNotReadyError(_NOT_WRITABLE.format(rootfs=rootfs, reason="bin/ and registry/ are read-only"))
