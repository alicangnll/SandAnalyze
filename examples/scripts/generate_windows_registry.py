#!/usr/bin/env python3
"""Generate minimal Windows registry hive files for the Qiling rootfs.

Qiling's Windows emulation requires the six registry hive files collected by
``dllscollector.bat`` (SECURITY, SAM, SOFTWARE, SYSTEM, HARDWARE and NTUSER.DAT)
inside ``<rootfs>/Windows/registry``. SandAnalyze creates any hive that is missing
by itself before an emulation starts, so this script is only needed to create or
inspect them ahead of time. It produces valid, minimal regf hives with empty root
keys so emulation can start on a machine without access to a real Windows
installation. Values read by an emulated program resolve to "key not found" unless
they are provided via the registry diff file (``<rootfs>/registry/<target>_diff.json``)
or by hive files gathered with ``dllscollector.bat``.

Usage:
    python3 examples/scripts/generate_windows_registry.py <rootfs-dir> [<rootfs-dir> ...]
    python3 examples/scripts/generate_windows_registry.py --overwrite <rootfs-dir> ...

Existing hives are kept; pass ``--overwrite`` to replace them with empty ones.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from sandanalyze.rootfs_setup import ensure_windows_registry  # noqa: E402


def main(argv: list[str]) -> int:
    args = argv[1:]
    overwrite = "--overwrite" in args
    paths = [arg for arg in args if arg != "--overwrite"]
    if not paths:
        print(__doc__)
        return 1

    for raw_path in paths:
        rootfs = os.path.abspath(os.path.expanduser(raw_path))
        written = ensure_windows_registry(rootfs, overwrite=overwrite)
        if not written:
            print(f"[=] {rootfs}: all registry hives already exist (use --overwrite to replace them)")
        for hive in written:
            hive_path = os.path.join(rootfs, "Windows", "registry", hive)
            print(f"[+] {hive_path} ({os.path.getsize(hive_path)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
