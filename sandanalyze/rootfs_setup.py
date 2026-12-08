"""Windows emulation rootfs preparation for Qiling.

Qiling's Windows backend needs, inside the rootfs profile it emulates in, PE-format system DLLs
(``Windows/System32``) and six registry hive files in ``Windows/registry``. Neither is part of the
repository: the DLLs because they are Microsoft's to distribute, the hives because real ones hold
password hashes. So they are provided in two ways. The Docker image ships the Wine project's build
of the DLLs for both profiles and installs it into the rootfs volume on first start, which needs
no step from whoever runs ``docker compose up``. Outside Docker a rootfs has to be collected
(``dllscollector.bat``) or built (``examples/scripts/setup_windows_rootfs.sh``); a Windows job
then stops with instructions instead of a raw loader error if it is missing. The hives are always
synthesised: a missing one is generated on demand and an existing hive is never touched.
"""

from __future__ import annotations

import os
import shutil
import struct
import sys
import time
from typing import Any

from sandanalyze.rootfs_overlay import shared_path

HIVE_FILETIME = 132679680000000000  # fixed timestamp (2020-01-01, FILETIME)

WINDOWS_HIVES = ("SECURITY", "SAM", "SOFTWARE", "SYSTEM", "HARDWARE", "NTUSER.DAT")

# Qiling rootfs profile directory of each Windows architecture.
WINDOWS_PROFILES = {"x86_64": "x8664_windows", "x86": "x86_windows"}

# Windows DLLs shipped inside the Docker image (see the windows-rootfs stage of the Dockerfile).
BUNDLED_ROOTFS = "/opt/sandanalyze/windows-rootfs"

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
_BUNDLED_NOT_INSTALLED = (
    "The Windows DLLs bundled with the image are not installed in the rootfs volume: "
    "{rootfs}/Windows/System32 has no Windows DLLs (ntdll.dll, kernel32.dll).\n"
    "Recreate the application container so they are installed on start, and read its log:\n"
    "  docker compose up -d --force-recreate sandanalyze\n"
    "  docker compose logs sandanalyze"
)
_COLLECTED_NOT_INSTALLED = (
    "Windows emulation rootfs is not installed: {rootfs}/Windows/System32 has no Windows DLLs "
    "(ntdll.dll, kernel32.dll).\n"
    "Build it from the Wine project's DLLs, or collect it with dllscollector.bat on a Windows machine:\n"
    "  bash examples/scripts/setup_windows_rootfs.sh\n"
    "  (README: Optional Rootfs Setup)"
)
_BUNDLED_NOT_WRITABLE = (
    "Emulation rootfs {rootfs} is not writable by the user running SandAnalyze ({reason}).\n"
    "Every job emulates in a private copy of the rootfs, created under this directory and deleted\n"
    "when the job ends, so the directory has to be writable. Fix its ownership from the Docker host:\n"
    f"  {_FIX_OWNER}\n"
    "  (volume name: docker volume ls --filter name=rootfs)"
)
_COLLECTED_NOT_WRITABLE = (
    "Emulation rootfs {rootfs} is not writable by the user running SandAnalyze ({reason}).\n"
    "Every job emulates in a private copy of the rootfs, created under this directory and deleted\n"
    "when the job ends, so the directory has to be writable.\n"
    "  chmod -R u+w examples/rootfs"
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


def windows_rootfs_state(rootfs: str) -> dict[str, Any]:
    """Readiness of one Windows rootfs profile (never modifies anything)."""
    dlls = _dlls_present(rootfs)
    # A job emulates in a private copy of the profile made next to it, so only that place must be
    # writable; the profile itself may be read-only.
    writable = os.access(os.path.dirname(rootfs) or os.curdir, os.W_OK)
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


def bundled_rootfs_available() -> bool:
    """True in the Docker image, which ships the Windows DLLs for both profiles."""
    return os.path.isdir(BUNDLED_ROOTFS)


def prepare_windows_rootfs(rootfs: str, require_dlls: bool = True) -> None:
    """Make `rootfs` usable for Qiling Windows emulation, or raise an error that says what to do."""
    bundled = bundled_rootfs_available()
    # A job passes the private copy it emulates in; instructions name the shared directory instead.
    shown = shared_path(rootfs)
    if require_dlls and not _dlls_present(rootfs):
        template = _BUNDLED_NOT_INSTALLED if bundled else _COLLECTED_NOT_INSTALLED
        raise RootfsNotReadyError(template.format(rootfs=shown))
    try:
        ensure_windows_registry(rootfs)
    except OSError as exc:
        raise RootfsNotReadyError(rootfs_not_writable_error(bundled, shown, str(exc))) from exc


def rootfs_not_writable_error(bundled: bool, rootfs: str, reason: str) -> str:
    """Instructions for a rootfs directory SandAnalyze cannot write, fitting the deployment."""
    template = _BUNDLED_NOT_WRITABLE if bundled else _COLLECTED_NOT_WRITABLE
    return template.format(rootfs=rootfs, reason=reason)


def default_rootfs_dir() -> str:
    """The emulation rootfs directory of this SandAnalyze checkout (``examples/rootfs``)."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "rootfs")


def install_bundled_rootfs(seed_dir: str | None = None, rootfs_dir: str | None = None) -> dict[str, str]:
    """Install the DLL tree shipped with the image into every Windows profile that has none.

    A rootfs volume is created empty on a new machine and is never updated by a rebuild, so the
    container entrypoint runs this on every start; it only copies where DLLs are missing and
    leaves a rootfs collected with ``dllscollector.bat`` alone. Returns a status per profile:
    ``installed``, ``present``, ``not bundled`` or ``failed: <reason>``.
    """
    seed_dir = seed_dir or BUNDLED_ROOTFS
    rootfs_dir = rootfs_dir or default_rootfs_dir()
    results: dict[str, str] = {}
    for profile in WINDOWS_PROFILES.values():
        source = os.path.join(seed_dir, profile)
        target = os.path.join(rootfs_dir, profile)
        # Removed only after a complete copy: a leftover means an earlier attempt was cut short,
        # so the copy is repeated over whatever half of it arrived.
        marker = os.path.join(rootfs_dir, f".installing-{profile}")
        try:
            if not os.path.isdir(source):
                results[profile] = "not bundled"
            elif _dlls_present(target) and not os.path.exists(marker):
                results[profile] = "present"
            else:
                os.makedirs(marker, exist_ok=True)
                started = time.monotonic()
                shutil.copytree(source, target, dirs_exist_ok=True)
                prepare_windows_rootfs(target)
                os.rmdir(marker)
                dlls = sum(len(names) for _, _, names in os.walk(os.path.join(target, "Windows", "System32")))
                results[profile] = f"installed {dlls} files in {time.monotonic() - started:.1f} s"
        except (OSError, RootfsNotReadyError) as exc:
            results[profile] = f"failed: {exc}"
    return results


def _main(argv: list[str]) -> int:
    """Entry point of the container: ``python3 -m sandanalyze.rootfs_setup --install-bundled``."""
    if argv != ["--install-bundled"]:
        print("usage: python3 -m sandanalyze.rootfs_setup --install-bundled", file=sys.stderr)
        return 2
    if not bundled_rootfs_available():
        return 0  # not the Docker image: there is nothing to install from
    failed = False
    for profile, status in install_bundled_rootfs().items():
        ok = not status.startswith("failed")
        failed |= not ok
        if status != "present":
            print(f"[{'+' if ok else '!'}] {profile}: {status}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
