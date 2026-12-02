#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p dist
LDFLAGS="-s -w"

echo "[*] Building Windows (amd64 & arm64)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS" -o dist/sandacquire-windows-amd64.exe .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="$LDFLAGS" -o dist/sandacquire-windows-arm64.exe .

echo "[*] Building Android (arm64 & armv7 static ELF)..."
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$LDFLAGS" -o dist/sandacquire-android-arm64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$LDFLAGS" -o dist/sandacquire-android-armv7 .

echo "[*] Building macOS (arm64 Apple Silicon & amd64 Intel)..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$LDFLAGS" -o dist/sandacquire-darwin-arm64 .
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS" -o dist/sandacquire-darwin-amd64 .

echo "[+] Generating SHA-256 checksums..."
(cd dist && shasum -a 256 sandacquire-* > SHA256SUMS.txt)
ls -lh dist/
