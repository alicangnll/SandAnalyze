# SandAcquire — Cross-Platform Forensic Disk & Memory Imager (Go)

Zero-dependency Go forensic acquisition tool built for **Windows**, **Android**, and **macOS**.
Generates raw disk/memory images (`.raw` / `.dmp`) alongside a chain-of-custody `.manifest.json` (on-the-fly **MD5, SHA-1, SHA-256**, UTC timestamps, bad-block count) ready to upload directly into **SandAnalyze**.

## Prebuilt Binaries (`dist/`)
- **Windows (x64)**: `dist/sandacquire-windows-amd64.exe`
- **Windows (ARM64)**: `dist/sandacquire-windows-arm64.exe`
- **Android (ARM64, static ELF)**: `dist/sandacquire-android-arm64`
- **Android (ARMv7, static ELF)**: `dist/sandacquire-android-armv7`
- **macOS (Apple Silicon arm64)**: `dist/sandacquire-darwin-arm64`
- **macOS (Intel x86_64)**: `dist/sandacquire-darwin-amd64`

## Usage Examples

### Desktop GUI Mode (Default on Double-Click)
Launching the binary with **no arguments** or `-gui` opens the embedded matte-dark **SandAcquire Desktop UI** (matching the SandAnalyze theme) with live device discovery, real-time MB/s progress bar, chain-of-custody hash manifest, and **GitHub Update Manager** (`alicangnll/SandAnalyze`):
```bash
./dist/sandacquire-darwin-arm64 -gui
# Headless / Android (open from host via adb forward tcp:8765 tcp:8765):
./dist/sandacquire-android-arm64 -gui -no-browser -listen 127.0.0.1:8765
```
The UI listens on loopback only and prints a per-run address ending in `#token=...` in the terminal. Open exactly that address (or paste the token when the page asks for it): every API call must carry it, so a web page or another local user cannot trigger an acquisition, pairing or shutdown.

Enrollment needs an `https://` server URL (for example through the Cloudflare Tunnel). A server certificate signed by a trusted CA is verified normally; a self-signed one is pinned on first use and its SHA-256 is printed — confirm it out-of-band.
```bash
# Check GitHub updates from CLI:
./dist/sandacquire-darwin-arm64 -check-update
```

Disk and memory acquisition accept **device sources only** (block devices, `\\.\PhysicalDrive*`, volumes): the agent runs with elevated rights and refuses regular files.

### Windows (Run as Administrator)
```powershell
.\sandacquire-windows-amd64.exe -list
# Raw physical disk image (MBR/GPT + FAT/NTFS)
.\sandacquire-windows-amd64.exe -mode disk -source \\.\PhysicalDrive0 -out C:\evidence\disk0.raw
# Process memory dump (raw virtual memory or full MiniDump .dmp)
.\sandacquire-windows-amd64.exe -mode mem -source pid:1234 -out C:\evidence\proc_1234.raw
.\sandacquire-windows-amd64.exe -mode mem -source pid:1234 -out C:\evidence\proc_1234.dmp
# Physical RAM (when WinPmem driver is loaded)
.\sandacquire-windows-amd64.exe -mode mem -source auto -out C:\evidence\ram.raw
```

### Android (`adb push` + root `su`)
```bash
adb push dist/sandacquire-android-arm64 /data/local/tmp/sandacquire
adb shell "chmod +x /data/local/tmp/sandacquire && su -c '/data/local/tmp/sandacquire -list'"
# Acquire Android userdata partition
adb shell "su -c '/data/local/tmp/sandacquire -mode disk -source /dev/block/by-name/userdata -out /sdcard/userdata.raw -compress'"
# Acquire Android process memory (/proc/<pid>/maps + /proc/<pid>/mem)
adb shell "su -c '/data/local/tmp/sandacquire -mode mem -source pid:4321 -out /sdcard/app_4321.raw'"
```

### macOS (`sudo`)
```bash
sudo ./dist/sandacquire-darwin-arm64 -list
# Raw unbuffered disk/partition acquisition
sudo ./dist/sandacquire-darwin-arm64 -mode disk -source /dev/rdisk2 -out ./disk2.raw
# Live process Mach-O core memory capture
sudo ./dist/sandacquire-darwin-arm64 -mode mem -source pid:1234 -out ./proc_1234.raw
```

## Rebuild All Targets
```bash
./build.sh
```
