#!/usr/bin/env python3
"""Generate minimal Windows registry hive files for the Qiling rootfs.

Qiling's Windows emulation requires the six registry hive files collected by
``dllscollector.bat`` (SECURITY, SAM, SOFTWARE, SYSTEM, HARDWARE and
NTUSER.DAT) inside ``<rootfs>/Windows/registry``. This script produces valid,
minimal regf hives with empty root keys so emulation can start on a machine
without access to a real Windows installation. Values read by an emulated
program resolve to "key not found" unless they are provided via the registry
diff file (``<rootfs>/registry/<target>_diff.json``) or by hive files gathered
with ``dllscollector.bat``.

Usage:
    python3 generate_windows_registry.py <rootfs-dir> [<rootfs-dir> ...]
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

HIVE_FILETIME = 132679680000000000  # fixed timestamp (2020-01-01, FILETIME)
HKLM_HIVES = ("SECURITY", "SAM", "SOFTWARE", "SYSTEM", "HARDWARE")
HKCU_HIVE = "NTUSER.DAT"

BASE_BLOCK_SIZE = 0x1000
HBIN_SIZE = 0x1000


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


def populate(rootfs: Path) -> None:
    reghive_dir = rootfs / "Windows" / "registry"
    reghive_dir.mkdir(parents=True, exist_ok=True)

    # Directory skeleton Qiling expects to find in a Windows rootfs.
    for sub in (
        "Windows/System32",
        "Windows/System32/drivers",
        "Windows/SysWOW64",
        "Windows/Temp",
        "Windows/registry",
        "registry",  # Qiling writes <rootfs>/registry/<target>_diff.json here
        "bin",
    ):
        (rootfs / sub).mkdir(parents=True, exist_ok=True)

    for hive_name in (*HKLM_HIVES, HKCU_HIVE):
        hive_path = reghive_dir / hive_name
        hive_path.write_bytes(_build_hive(hive_name))
        print(f"[+] {hive_path.relative_to(rootfs.parent)} ({hive_path.stat().st_size} bytes)")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 1

    for raw_path in argv[1:]:
        populate(Path(raw_path).expanduser().resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
