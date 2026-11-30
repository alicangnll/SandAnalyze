# 🚀 SandAnalyze — Multi-Platform Malware Analysis & Qiling Sandbox WebUI

SandAnalyze is a unified web-based binary inspection and dynamic sandbox emulation application powered by **Flask**, **Capstone**, **pefile**, and the **Qiling Framework**.

## ✨ Features

- **Static Binary Inspector**: Inspect Windows PE, Linux/Android/FreeBSD ELF, iOS/macOS Mach-O, and raw `.bin` files with cryptographic hashes (MD5/SHA1/SHA256), Shannon entropy, section tables, PE imports, Capstone disassembly, searchable strings, and hex dump.
- **Unified Multi-Platform Sandbox**:
  - **Windows PE Sandbox** (`x86` / `x86_64`) with auto architecture detection, optional `GetProcAddress` hooking, and `GDB` / `QDB` debugger support.
  - **Windows Disk / Raw Analyzer** with virtualized `\\.\PHYSICALDRIVE{id}` (`FakeDrive`) mapping.
  - **Android (`ARM` / `ARM64`)** and **iOS (`ARM64`)** emulation with `FakeMaps` (`/proc/self/task/2000/maps`) and `close()` syscall protection.
  - **Linux (`x86`, `x86_64`, `ARM`) & FreeBSD (`x86_64`)** with runtime memory/library patching (`ql.patch`) and memory snapshot save/restore.
- **Shellcode Lab**: Instant Capstone disassembly preview and Qiling shellcode emulation for Linux and Windows targets.
- **Live Job Console**: Isolated subprocess execution with live streaming logs and one-click job termination.
- **Sample Manager**: Drag-and-drop upload and management of binaries inside `exefiles/`.

## 📦 Installation & Usage

1. *(Optional, for Windows PE emulation)* Run `dllscollector.bat` as Administrator on a Windows machine to populate `examples/rootfs/x8664_windows` and `examples/rootfs/x86_windows`.
2. *(Optional, for macOS emulation)* Run `./dylibcollector_macos.sh` on macOS.
3. Install Python dependencies:
   ```bash
   pip3 install -r requirements.txt
   ```
   *(Note: Static binary inspection and Capstone disassembly work out-of-the-box even if `qiling` or `pefile` are not installed.)*
4. Launch the WebUI:
   ```bash
   python3 app.py
   ```
   Then open **http://127.0.0.1:5050** in your browser. You can customize the host/port with `--host` and `--port`.

## 🗂 Project Structure

- `app.py` — Flask WebUI server and REST API
- `sandanalyze/inspector.py` — Static binary parser (PE/ELF/Mach-O), entropy, strings, hex dump, Capstone disassembly
- `sandanalyze/engine.py` — Background job manager & environment diagnostics
- `sandanalyze/worker.py` — Isolated Qiling emulation worker covering Windows, Android, iOS, Linux, FreeBSD, and shellcode
- `templates/index.html`, `static/style.css`, `static/app.js` — WebUI frontend
- `exefiles/` — Sample binaries directory
- `examples/rootfs/` — Qiling rootfs environments

---

**Powered by [Qiling Framework](https://docs.qiling.io/en/latest)**
