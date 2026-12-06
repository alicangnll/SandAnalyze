#!/usr/bin/env bash
# Populate the Windows rootfs environments for SandAnalyze / Qiling.
#
# Qiling does not distribute Microsoft DLLs or registry hives. This script
# builds a working rootfs without access to a real Windows machine by:
#   1. generating minimal registry hives (generate_windows_registry.py)
#   2. installing PE-format system DLLs released by the Wine project (LGPLv2)
#      into Windows/System32 of both rootfs environments
#
# Emulated programs run against Qiling's Python API implementations, so the
# Wine DLLs are only mapped for their export tables. For full-fidelity system
# hives instead, run dllscollector.bat on a real Windows machine (as
# Administrator) and copy the generated rootfs folders over this setup.
#
# Requirements: python3, curl, 7z (p7zip)
#
# Environment overrides:
#   WINE_VER   WineHQ package version (default: 11.0.0.0~noble-1)
#   WINE_BASE  WineHQ pool base URL

set -euo pipefail

cd "$(dirname "$0")/../.."

WINE_VER="${WINE_VER:-11.0.0.0~noble-1}"
WINE_BASE="${WINE_BASE:-https://dl.winehq.org/wine-builds/ubuntu/pool/main/w/wine}"
ROOTFS_DIR="examples/rootfs"

# The DLL copy below overwrites same-named files: never run it over a rootfs that
# already holds DLLs collected from a real Windows installation.
for profile in x8664_windows x86_windows; do
    if [ -e "$ROOTFS_DIR/$profile/Windows/System32/ntdll.dll" ]; then
        echo "[!] $ROOTFS_DIR/$profile already has Windows DLLs; this script only prepares an empty rootfs." >&2
        exit 1
    fi
done

fetch_and_install() {
    local deb_url="$1" wine_dll_dir="$2" dest="$3"
    local tmp src

    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN

    echo "[*] Downloading $(basename "$deb_url") ..."
    curl -fsSL -o "$tmp/pkg.deb" "$deb_url"

    7z x -y -o"$tmp/x" "$tmp/pkg.deb" >/dev/null
    # the deb payload is data.tar, possibly zstd-compressed depending on 7z build
    if [ -f "$tmp/x/data.tar.zst" ]; then
        7z x -y -o"$tmp/x" "$tmp/x/data.tar.zst" >/dev/null
    fi
    7z x -y -o"$tmp/x" "$tmp/x/data.tar" >/dev/null

    src="$(find "$tmp/x" -type d -name "$wine_dll_dir" -print -quit)"
    if [ -z "$src" ]; then
        echo "[!] Could not locate $wine_dll_dir inside the package" >&2
        exit 1
    fi

    mkdir -p "$dest"
    echo "[*] Installing $(find "$src" -name '*.dll' | wc -l | tr -d ' ') DLLs into $dest ..."
    cp "$src"/*.dll "$dest"/
}

echo "[*] Generating minimal registry hives ..."
python3 examples/scripts/generate_windows_registry.py \
    "$ROOTFS_DIR/x8664_windows" "$ROOTFS_DIR/x86_windows"

fetch_and_install "$WINE_BASE/wine-stable-amd64_${WINE_VER}_amd64.deb" \
    x86_64-windows "$ROOTFS_DIR/x8664_windows/Windows/System32"

fetch_and_install "$WINE_BASE/wine-stable-i386_${WINE_VER}_i386.deb" \
    i386-windows "$ROOTFS_DIR/x86_windows/Windows/System32"

echo "[+] Windows rootfs setup complete."
