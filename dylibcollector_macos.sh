#!/bin/bash
set -euo pipefail

DEST="examples/rootfs/x8664_macos/usr/lib"
mkdir -p "$DEST"

if [ -f /usr/lib/dyld ]; then
  cp /usr/lib/dyld "$DEST/"
fi

if [ -d /usr/lib/system ]; then
  cp -r /usr/lib/system "$DEST/"
fi

if [ -d /usr/lib/closure ]; then
  cp -r /usr/lib/closure "$DEST/"
fi

DYLIBS=(
  "/usr/lib/libSystem.B.dylib"
  "/usr/lib/libc++.1.dylib"
  "/usr/lib/libc++abi.dylib"
  "/usr/lib/libobjc.A.dylib"
)

# Find x86_64 dyld_shared_cache on modern macOS (11+ / Apple Silicon Rosetta)
DSC=""
for candidate in \
  "/System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld/dyld_shared_cache_x86_64" \
  "/System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld/dyld_shared_cache_x86_64h" \
  "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64h" \
  "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64" \
  "/System/Library/dyld/dyld_shared_cache_x86_64h" \
  "/System/Library/dyld/dyld_shared_cache_x86_64"; do
  if [ -f "$candidate" ]; then
    DSC="$candidate"
    break
  fi
done

for lib in "${DYLIBS[@]}"; do
  base="$(basename "$lib")"
  if [ -f "$DEST/$base" ]; then
    echo "[=] Already present: $DEST/$base (skipping)"
  elif [ -f "$lib" ]; then
    echo "[+] Copying $lib -> $DEST/$base"
    cp "$lib" "$DEST/"
  elif [ -n "$DSC" ] && command -v ipsw >/dev/null 2>&1; then
    echo "[+] Extracting $lib from $DSC"
    ipsw dyld extract --force "$DSC" "$lib" -o "$DEST"
  else
    echo "[!] Missing $lib (install 'ipsw' via 'brew install blacktop/tap/ipsw' and ensure Rosetta/x86_64 dyld_shared_cache is present)" >&2
  fi
done

echo "[+] Done. Contents of $DEST:"
ls -lh "$DEST"
