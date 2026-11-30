# SandAnalyze — Multi-Platform Reverse-Engineering & Malware Analysis Workbench

## What is This? / Bu Nedir?

### ENGLISH
**SandAnalyze** is a web-based reverse-engineering and dynamic malware analysis workbench powered by **Flask**, **Capstone**, **pefile**, **Qiling Framework**, and **ReverseEasy** (native Qiling+ behavioral engine). It combines a **Detect It Easy (DIE)-style** static binary inspector, an **IDA-style** Control Flow Graph (**CFG**) and **Multi-CPU Pseudo-Code Decompiler**, **YARA** rule management & scanning, multi-OS sandbox emulation with structured JSON behavioral reports, an interactive PTY **QDB** debugger with asciinema recording, an **MCP (Model Context Protocol)** server, and an MCP-connected **AI Assistant** inside a matte dark multi-window desktop UI.

### TURKISH
**SandAnalyze**, **Flask**, **Capstone**, **pefile**, **Qiling Framework** ve yerel davranışsal motor **ReverseEasy** tabanlı bir web tersine mühendislik ve dinamik zararlı yazılım analiz platformudur. **Detect It Easy (DIE)** tarzı statik binary inceleyici, **IDA** tarzı Control Flow Graph (**CFG**) ve **çoklu CPU Pseudo-Code Decompiler**, **YARA** kural yöneticisi ve tarayıcısı, yapılandırılmış JSON raporlu çoklu işletim sistemi sandbox emülasyonu, asciinema kayıtlı interaktif **QDB** hata ayıklayıcı, **MCP (Model Context Protocol)** sunucusu ve MCP bağlantılı **AI Assistant** modüllerini mat koyu çoklu pencere arayüzünde birleştirir.

---

## Pictures

<img width="2896" height="1510" alt="image" src="https://github.com/user-attachments/assets/5c8c22c1-f6ee-4745-9cfa-3164e4d6d3dc" />

---

<img width="2940" height="1546" alt="image" src="https://github.com/user-attachments/assets/4e080d8c-e6ac-4a15-b639-e18b0b2c3671" />

---

## Features / Özellikler

- **Multi-Window Workbench / Çoklu Pencere Arayüzü**:
  - Every module (`Inspector`, `Graph`, `Pseudo-Code`, `YARA`, `Sandbox`, `QDB`, `Shellcode`, `AI Assistant`, `Env`) runs as a movable, resizable, snappable window (`TL`, `TR`, `BL`, `BR`, `L`, `R`, `Max`) with `Split`, `2x2`, and `Cascade` layout presets persisted in `localStorage`.
  - Selecting a binary once in the left sidebar automatically syncs it across all windows. All sidebars and inner panes have `Hide/Show` toggles, and command/filter inputs support Bash-style `Tab` autocomplete.
- **DIE-Style Static Binary Inspector (`Inspector`)**:
  - Collapsible left PE/binary structure tree: **Hex** (interactive offset jump & paging), **Disasm**, **Summary** (`CRC32`, `MD5`, `SHA1`, `SHA256`, `SHA512`, `Imphash`, security mitigations, `VS_VERSIONINFO`), **Strings** (ASCII + UTF-16LE with live filter), **Signatures** (packer/compiler/linker heuristics, Rich Header parser, and **Authenticode** X.509 certificate chain), **Memory Map**, **Entropy**, **Extractor**, **Search**, **Tools**, **`IMAGE_DOS_HEADER`**, **DOS Stub** (hex + 16-bit disassembly), **`IMAGE_NT_HEADERS`** (`IMAGE_FILE_HEADER`, `IMAGE_OPTIONAL_HEADER`, all 16 `IMAGE_DIRECTORY_ENTRIES`), **Sections** + Info, **Imports** + Info, **Exports**, **Exceptions** (`.pdata`), and **TLS / TLS Callbacks**.
  - **Interactive Entropy Charts**: 128-block Shannon entropy curve with PE section bands, `7.0` packed threshold, hover crosshair + click-to-Hex, 256-byte log-scale frequency histogram (`NULL` / `ASCII` / `Control` / `High`), and per-section entropy bars.
  - **Interactive Memory Map Charts**: Proportional virtual address space map colored by permissions (`r-x`, `rw-`, `r--`, `rwx`) with Entry Point (`EP`) marker, click-to-Hex navigation, and Virtual vs. Raw (Disk) size comparison bars.
  - **Extractor, Binary Search & Tools**: Download or one-click load embedded PE resources & overlays directly into `uploads/` for recursive analysis; search `ASCII`, `UTF-16LE`, or `Hex` byte patterns with jump-to-Hex hits; convert `File Offset ↔ RVA ↔ VA` and decode `Base64 / Hex / XOR`.
- **IDA-Style Control Flow Graph (`Graph`) & Multi-CPU Pseudo-Code Decompiler (`Pseudo-Code`)**:
  - Supports **x86, x86_64, ARM (ARM/Thumb), ARM64 (AArch64), MIPS (32/64), RISC-V (32/64), PowerPC (32/64), and SPARC**.
  - **Graph (CFG)**: Automatic function discovery (`entry_point`, `sub_*`), smooth pan & zoom without text selection, color-coded edges (`True`, `False`, `Jump`, loop back-edges), clickable `call` links, and one-click jump to `Pseudo-C`.
  - **Pseudo-Code Decompiler**: Left function list (click any function to decompile), ABI/calling-convention awareness (`__cdecl`, `__fastcall`, `__sysv_abi`, `__aapcs`, `__aapcs64`, `__mips_o32`, `__riscv`, `__ppc_sysv`), stack variable recovery (`var_*`, `arg_*`), PE IAT & inline ASCII/UTF-16LE string resolution, loop back-edge annotations, SIMD/FP & syscall lifting, optional side-by-side **Split ASM**, and theme-matched multi-arch Assembly & Pseudo-C syntax highlighting.
- **YARA Rule Manager & Scanner (`YARA`)**:
  - Import `.yar`/`.yara` files or `.zip`, `.rar`, `.tar.gz`, `.tar.bz2`, `.7z` archives via upload or remote URL into `yara/`, and scan the selected binary with `yara-python` (or pure-Python fallback).
- **Sandbox Emulation & ReverseEasy Mode (`Sandbox`)**:
  - **ReverseEasy (`reverseeasy_pe` / `reverseeasy_shellcode`)**: Native Qiling-powered behavioral mode combining emulation with anti-analysis bypasses (`IsDebuggerPresent` / `Sleep` skip), API hammering protection, RWX/process-injection alerts, live heap/memory string scanning, and automatic IOC extraction (URLs, IPs, domains, registry keys, file paths).
  - **Qiling Framework (Multi-OS)**: Windows PE (`x86`/`x86_64`), Windows Disk (`\\.\PHYSICALDRIVE` + `FakeDrive`), Android (`ARM`/`ARM64`), iOS (`ARM64`), macOS (`x86_64`), Linux (`x86`/`x86_64`/`ARM` with `ql.patch` & `ql.save()`/`restore()`), FreeBSD (`x86_64`), and multi-OS shellcode.
  - **Structured JSON Reports**: Every run produces a normalized report (`reports/<job_id>.json`) with API calls, behavioral alerts, IOCs, file/registry/network activity, dynamic strings, and memory maps.
- **Interactive QDB & Dual Session Recording (`QDB`)**:
  - PTY-backed live QDB terminal with quick command buttons (`r`, `s`, `n`, `c`, `m`, `d`, `q`, `Ctrl+C`), Tab autocomplete, and command history.
  - Every session is automatically saved under `sessions/<id>/` in both **asciinema v2 (`.cast`)** (with a built-in WebUI player + download) and plain-text **`.log`** format.
- **MCP Server & AI Assistant (`AI Assistant`)**:
  - Built-in **MCP JSON-RPC 2.0** server (`POST /mcp` and stdio `python3 -m sandanalyze.mcp_server`) exposing 13 tools (`list_binaries`, `inspect_binary`, `get_cfg`, `disassemble_shellcode`, `run_sandbox`, `get_job_report`, `list_jobs`, `qdb_start_session`, `qdb_send_command`, `qdb_get_output`, `qdb_list_sessions`, `qdb_stop_session`, `yara_scan`).
  - Supports **ChatGPT (OpenAI)**, **Claude (Anthropic)**, **GLM (Z.AI)**, **DeepSeek**, **Gemini (Google)**, **OpenRouter**, **Ollama (Local)**, and unlimited custom providers (`AI_PROVIDER_<NAME>_*`) configured strictly via `.env` (hot-reloaded on every request; zero tokens are ever sent to the browser), with live model discovery and reasoning/thinking step display.

---

## Installation & Usage / Kurulum ve Kullanım

### 1. Dependencies / Bağımlılıklar
```bash
pip3 install -r requirements.txt
```
*(Static inspection, Capstone disassembly, CFG graph, Pseudo-Code decompiler, YARA, and MCP work even if `qiling` is not installed.)*

### 2. Optional Rootfs Setup / İsteğe Bağlı Rootfs Kurulumu
- **Windows DLLs (for Qiling Windows PE emulation)**: Run `dllscollector.bat` as Administrator on a Windows machine and copy `examples/rootfs/x8664_windows` and `examples/rootfs/x86_windows` into this repository.
- **macOS Dylibs**: Run `./dylibcollector_macos.sh` on macOS. On macOS 11+ (including Apple Silicon), the script automatically extracts `libSystem.B.dylib`, `libc++.1.dylib`, `libc++abi.dylib`, and `libobjc.A.dylib` from the Rosetta/x86_64 `dyld_shared_cache` using `ipsw` (`brew install blacktop/tap/ipsw`).

### 3. AI Provider Configuration (`.env`)
Copy `.env.example` to `.env` and fill in only the providers you want to use:
```bash
cp .env.example .env
```
All keys, models, and custom base URLs live strictly in `.env` (gitignored). You can also add arbitrary OpenAI/Anthropic/Gemini-compatible gateways using:
```env
AI_PROVIDER_CUSTOM_LABEL=My Gateway
AI_PROVIDER_CUSTOM_BASE_URL=https://your-endpoint/v1
AI_PROVIDER_CUSTOM_API_KEY=your-key
AI_PROVIDER_CUSTOM_MODEL=your-model
AI_PROVIDER_CUSTOM_PROTOCOL=openai
```

### 4. Start the WebUI / Uygulamayı Başlatma
```bash
python3 app.py
```
Open **http://127.0.0.1:5050** in your browser. Use `--host` and `--port` (or `HOST` / `PORT` env vars) to customize the bind address.

### 5. Docker / Docker Compose
```bash
cp .env.example .env   # optional, for AI Assistant providers
docker compose up --build -d
```
Then open **http://127.0.0.1:5050**. Local `uploads/`, `reports/`, `sessions/`, `yara/`, `examples/rootfs/`, and `.env` are mounted as volumes (`docker-compose.yml` uses `platform: linux/amd64` for full Unicorn/Qiling stability on Apple Silicon hosts). To reach a local Ollama instance on your host from inside Docker, set `OLLAMA_BASE_URL=http://host.docker.internal:11434/v1` in `.env`.

### 6. External MCP Clients (Optional)
Connect external MCP clients (Claude Desktop, Cursor, etc.) either via HTTP `POST http://127.0.0.1:5050/mcp` or stdio:
```bash
python3 -m sandanalyze.mcp_server
```

---

## Project Structure / Proje Yapısı

- `app.py` — Flask WebUI server, REST API, and `/mcp` JSON-RPC 2.0 endpoint
- `sandanalyze/inspector.py` — DIE-style static binary parser (PE/ELF/Mach-O), hashes, entropy/histogram profiles, memory map, signatures/Authenticode, resource/overlay extractor, binary search, hex slicer, Capstone disassembly
- `sandanalyze/cfg.py` — Multi-architecture function discovery and layered Control Flow Graph builder
- `sandanalyze/decompiler.py` — Multi-CPU Capstone-based Pseudo-C decompiler (`x86`, `x86_64`, `ARM`, `ARM64`, `MIPS`, `RISC-V`, `PowerPC`, `SPARC`)
- `sandanalyze/yara_engine.py` — YARA archive/URL rule importer (`yara/`) and scanner
- `sandanalyze/engine.py` — Sandbox job manager & environment diagnostics
- `sandanalyze/worker.py` — Isolated Qiling & ReverseEasy worker with runtime compatibility patches and unified JSON behavioral reporting
- `sandanalyze/reverseeasy.py` — Native Qiling+ behavioral engine (anti-analysis bypass, API hammering guard, live memory string scan, IOC extractor)
- `sandanalyze/qdb_manager.py` — PTY-backed interactive QDB manager with `.cast` (asciinema v2) and `.log` recording
- `sandanalyze/mcp_server.py` — MCP JSON-RPC 2.0 server (HTTP + stdio)
- `sandanalyze/ai_agent.py` — Multi-provider MCP tool-calling agent (`.env`-only credentials, live model discovery)
- `templates/index.html`, `static/style.css`, `static/app.js` — Matte dark multi-window workbench frontend
- `dylibcollector_macos.sh`, `dllscollector.bat` — Host rootfs library collectors (with `ipsw` dyld shared cache extraction on macOS 11+)
- `Dockerfile`, `docker-compose.yml`, `.env.example` — Container & environment configuration
- `uploads/`, `reports/`, `sessions/`, `yara/` — Runtime directories (gitignored)
- `examples/rootfs/` — Qiling rootfs environments

---

## Troubleshooting / Notlar

**`UC_ERR_FETCH_UNMAPPED`, `UC_ERR_WRITE_UNMAPPED` and related Qiling errors**

These are typically expected emulation limitations rather than bugs:
1. **Unimplemented Windows API or syscall**: Try the **ReverseEasy** profile for Windows binaries or launch **QDB** to pinpoint the exact instruction/API.
2. **Environment-specific requirements**: Use the **Linux Patch** option (`ql.patch`) or custom `argv` arguments in the Sandbox window.
3. **Missing DLLs / libraries**: Ensure `dllscollector.bat` (Windows) or `./dylibcollector_macos.sh` (macOS) has been run.
4. **Apple Silicon ARM32 Unicorn crashes**: Run via `docker compose up --build -d` (which runs under `linux/amd64`) if 32-bit ARM NEON emulation hits upstream macOS Unicorn JIT issues.

---

**Powered by [Qiling Framework](https://docs.qiling.io/en/latest), [Capstone](https://www.capstone-engine.org/), & [pefile](https://github.com/erocarrera/pefile)**
