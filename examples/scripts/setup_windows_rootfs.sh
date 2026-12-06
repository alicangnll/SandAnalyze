#!/usr/bin/env bash
# Populate the Windows rootfs environments for SandAnalyze / Qiling.
#
# Qiling does not distribute Microsoft DLLs or registry hives. This script
# builds a working rootfs without access to a real Windows machine by:
#   1. generating minimal registry hives (generate_windows_registry.py)
#   2. installing PE-format system DLLs released by the Wine project (LGPLv2)
#      into Windows/System32 of both rootfs environments
#
# Under Docker none of this is needed: the image ships these DLLs and installs
# them into the rootfs volume on first start.
#
# Emulated programs run against Qiling's Python API implementations, so the
# Wine DLLs are only mapped for their export tables. For full-fidelity system
# hives instead, run dllscollector.bat on a real Windows machine (as
# Administrator) and copy the generated rootfs folders over this setup.
#
# Requirements: python3, curl, gzip, 7z (p7zip)
#
# The packages are the current wine-stable build of WineHQ's Debian repository,
# the same source the Dockerfile uses, so there is no version to keep in step
# with WineHQ releases. Each download is checked against the SHA256 published in
# the repository index.
#
# Environment overrides:
#   WINE_REPO   WineHQ apt repository (default: https://dl.winehq.org/wine-builds/debian)
#   WINE_SUITE  repository suite to take the packages from (default: trixie)

set -euo pipefail

cd "$(dirname "$0")/../.."

WINE_REPO="${WINE_REPO:-https://dl.winehq.org/wine-builds/debian}"
WINE_SUITE="${WINE_SUITE:-trixie}"
ROOTFS_DIR="examples/rootfs"

# The DLL copy below overwrites same-named files: never run it over a rootfs that
# already holds DLLs collected from a real Windows installation.
for profile in x8664_windows x86_windows; do
    if [ -e "$ROOTFS_DIR/$profile/Windows/System32/ntdll.dll" ]; then
        echo "[!] $ROOTFS_DIR/$profile already has Windows DLLs; this script only prepares an empty rootfs." >&2
        exit 1
    fi
done

# package_field <index> <package> <field>: one value of a package stanza
package_field() {
    printf '%s\n' "$1" | awk -v pkg="$2" -v field="$3" '
        $0 == "Package: " pkg { found = 1 }
        found && !printed && index($0, field ": ") == 1 { print substr($0, length(field) + 3); printed = 1 }'
}

fetch_and_install() {   # <index> <package> <DLL directory inside the package> <destination>
    local index="$1" package="$2" wine_dll_dir="$3" dest="$4"
    local filename sha256 deb_url tmp src tarball

    filename="$(package_field "$index" "$package" Filename)"
    sha256="$(package_field "$index" "$package" SHA256)"
    if [ -z "$filename" ] || [ -z "$sha256" ]; then
        echo "[!] $package was not found in the $WINE_SUITE index of $WINE_REPO" >&2
        exit 1
    fi
    deb_url="$WINE_REPO/$filename"

    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN

    echo "[*] Downloading $(basename "$deb_url") ..."
    # --speed-* aborts a download that stalls instead of waiting forever.
    curl -fsSL --retry 3 --retry-all-errors --speed-time 60 --speed-limit 1024 -o "$tmp/pkg.deb" "$deb_url"
    if ! echo "$sha256  $tmp/pkg.deb" | shasum -a 256 -c - >/dev/null 2>&1 \
        && ! echo "$sha256  $tmp/pkg.deb" | sha256sum -c - >/dev/null 2>&1; then
        echo "[!] $(basename "$deb_url") does not match the SHA256 published in the repository index" >&2
        exit 1
    fi

    7z x -y -o"$tmp/x" "$tmp/pkg.deb" >/dev/null
    # the payload is data.tar, optionally compressed (zstd, xz, ...)
    for tarball in "$tmp"/x/data.tar*; do
        7z x -y -o"$tmp/x" "$tarball" >/dev/null
    done

    src="$(find "$tmp/x" -type d -name "$wine_dll_dir" -print -quit)"
    if [ -z "$src" ]; then
        echo "[!] Could not locate $wine_dll_dir inside the package" >&2
        exit 1
    fi

    mkdir -p "$dest"
    echo "[*] Installing $(find "$src" -name '*.dll' | wc -l | tr -d ' ') DLLs into $dest ..."
    cp "$src"/*.dll "$dest"/
}

echo "[*] Reading the package index of $WINE_REPO ($WINE_SUITE) ..."
index_amd64="$(curl -fsSL "$WINE_REPO/dists/$WINE_SUITE/main/binary-amd64/Packages.gz" | gzip -dc)"
index_i386="$(curl -fsSL "$WINE_REPO/dists/$WINE_SUITE/main/binary-i386/Packages.gz" | gzip -dc)"

echo "[*] Generating minimal registry hives ..."
python3 examples/scripts/generate_windows_registry.py \
    "$ROOTFS_DIR/x8664_windows" "$ROOTFS_DIR/x86_windows"

fetch_and_install "$index_amd64" wine-stable-amd64 x86_64-windows "$ROOTFS_DIR/x8664_windows/Windows/System32"
fetch_and_install "$index_i386" wine-stable-i386 i386-windows "$ROOTFS_DIR/x86_windows/Windows/System32"

echo "[+] Windows rootfs setup complete."
