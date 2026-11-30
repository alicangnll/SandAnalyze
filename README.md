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

<img width="2048" height="1076" alt="image" src="https://github.com/user-attachments/assets/7218b356-9b15-4828-8b3e-fd41b0536ba1" />

---

## Features / Özellikler

- **Multi-Window Workbench, 6 Languages & Experience Levels / Çoklu Pencere, 6 Dil ve Seviye Modu**:
  - Every module (`Inspector`, `Graph`, `Pseudo-Code`, `YARA`, `Sandbox`, `QDB`, `Shellcode`, `AI Assistant`, `Env`) runs as a movable, **8-direction resizable** (all 4 edges & 4 corners), snappable window (`TL`, `TR`, `BL`, `BR`, `L`, `R`, `Max`, or double-click titlebar) with `Split`, `2x2`, and `Cascade` layout presets persisted in `localStorage`.
  - **6-Language Internationalization (i18n)**: Full UI localization in **English (`en`, default)**, **Turkish (`tr`)**, **Arabic (`ar`, RTL layout with strict LTR protection for hex/code/tables/graphs)**, **Russian (`ru`)**, **Spanish (`es`)**, and **Portuguese (`pt`)** via `static/locales/*.json` (577 keys), persisted in secure cookies (`SameSite=Lax`).
  - **Experience Level Mode (`Expert` / `Beginner`)**: Top-bar `Level` selector (defaults to `Expert`, persisted in secure cookies). Switching to `Beginner` enables dismissible educational guides across every window and all **36 Inspector sub-menus** (Entropy, Hex, Disasm, Memory Map, Xrefs, PE/ELF/Mach-O/APK headers, etc.).
  - **Interactive Code Reference Popover (Simple C Equivalents)**: Hovering (`1.5s`) or **double-clicking** any Assembly, Dalvik/Smali, register, or Pseudo-Code token opens a localized reference card explaining what it does with a beginner-friendly **C code snippet**.
  - Selecting a binary once in the left sidebar automatically syncs it across all windows, with custom matte dark modals (`Confirm`/`Prompt`/`Alert`), loading overlays, `Hide/Show` pane toggles, and Bash-style `Tab` autocomplete.
- **DIE-Style Static Binary Inspector (`Inspector`)**:
  - Supports **PE (EXE/DLL)**, **ELF (32/64)**, **Mach-O**, **Android APK / Multi-DEX**, and raw binaries.
  - Collapsible left structure tree: **Hex** (interactive offset jump & paging), **Disasm**, **Summary** (`CRC32`, `MD5`, `SHA1`, `SHA256`, `SHA512`, `Imphash`, security mitigations, `VS_VERSIONINFO`), **Strings** (ASCII + UTF-16LE with live filter), **Signatures** (packer/compiler/linker heuristics, Rich Header parser, and **Authenticode** X.509 certificate chain), **Memory Map**, **Entropy**, **Extractor / Unpack**, **Xrefs**, **Search**, **Patcher**, **Binary Diff**, **Notes & Bookmarks**, **Tools**, PE headers (`IMAGE_DOS_HEADER`, DOS Stub, `IMAGE_NT_HEADERS`, `IMAGE_FILE_HEADER`, `IMAGE_OPTIONAL_HEADER`, 16 `IMAGE_DIRECTORY_ENTRIES`, Sections, Imports, Exports, `.pdata` Exceptions, TLS Callbacks), **ELF** (`ELF Header`, `Program Headers`, `Dynamic`, `Symbols`), **Mach-O** (`Mach-O Header`, `Load Commands`, `Segments`, `Linked Dylibs`), and **APK → Java Project**.
  - **Built-in Pure-Python UPX Unpacker & Payload Carver**: Zero external CLI dependencies (`brew`/`apt` not required) — pure-Python **NRV2B / NRV2D / NRV2E** (8/16/32-bit) + **UPX LZMA** decompressor, x86 Call-Trick unfilter, and **Unicorn OEP memory dumper** fallback, plus embedded PE/ZIP payload carving and resource/overlay extraction.
  - **Interactive Entropy & Memory Map Charts**: 128-block Shannon entropy curve with section bands, `7.0` packed threshold, hover crosshair + click-to-Hex, 256-byte log-scale frequency histogram, proportional virtual address space map (`r-x`, `rw-`, `r--`, `rwx` + `EP` marker), and Virtual vs. Raw size bars.
  - **Xrefs, Patcher, Binary Diff, Persistent Annotations & Tools**: Cross-reference scanner (APIs, strings, calls), Hex/NOP binary patcher saving patched copies to `uploads/`, side-by-side Binary Diff, disk-persisted analyst notes/function renames/bookmarks (`annotations/`), `File Offset ↔ RVA ↔ VA` converter, and `Base64 / Hex / XOR` decoder.
- **Android APK / Multi-DEX Reverse Engineering**:
  - Full **Multi-DEX** (`classes.dex`, `classes2.dex`, ...) parser, Smali disassembler, Dalvik Control Flow Graph, Java-like Pseudo-Code, pure-Python **APK → Java Project** decompiler with binary `AndroidManifest.xml` (AXML) decoding and `.zip` project export, plus an interactive **`QDB[dalvik]>`** debugger shell for pure-Dalvik APKs.
- **IDA-Style Control Flow Graph (`Graph`), Global Call Graph & Multi-CPU Decompiler (`Pseudo-Code`)**:
  - Supports **x86, x86_64, ARM (ARM/Thumb), ARM64 (AArch64), MIPS (32/64 BE/LE), RISC-V (32/64), PowerPC (32/64 BE/LE), SPARC, and Android Dalvik/Smali**.
  - **Graph (CFG & Call Graph)**: Automatic function discovery (`entry_point`, `sub_*`), smooth pan & zoom, color-coded edges (`True`, `False`, `Jump`, loop back-edges), one-click toggle to **Global Call Graph**, inline function renaming, and one-click jump to `Pseudo-C`.
  - **Pseudo-Code Decompiler**: ABI/calling-convention awareness (`__cdecl`, `__fastcall`, `__sysv_abi`, `__aapcs`, `__aapcs64`, `__mips_o32`, `__riscv`, `__ppc_sysv`), stack variable recovery (`var_*`, `arg_*`), PE IAT & inline string resolution, loop back-edge annotations, SIMD/FP & syscall lifting, optional side-by-side **Split ASM**, and multi-arch syntax highlighting.
- **YARA Rule Manager & Scanner (`YARA`)**:
  - Import `.yar`/`.yara` files or `.zip`, `.rar`, `.tar.gz`, `.tar.bz2`, `.7z` archives via upload or remote URL into `yara/`, and scan the selected binary with `yara-python` (or pure-Python fallback).
- **Multi-CPU Sandbox Emulation & ReverseEasy Mode (`Sandbox`)**:
  - **ReverseEasy (`reverseeasy_pe` / `reverseeasy_shellcode`)**: Native Qiling-powered behavioral mode combining emulation with anti-analysis bypasses (`IsDebuggerPresent` / `Sleep` skip), API hammering protection, RWX/process-injection alerts, live heap/memory string scanning, and automatic IOC extraction (URLs, IPs, domains, registry keys, file paths).
  - **Qiling Framework (19 Profiles, Multi-OS & Multi-CPU)**: Windows PE (`x86`/`x86_64`), Windows Disk (`\\.\PHYSICALDRIVE` + `FakeDrive`), Linux (`x86`, `x86_64`, `ARM`, `ARM64`, `MIPS`, `MIPSEL`, `PowerPC`, `RISC-V 64`, `RISC-V 32` with `ql.patch` & `ql.save()`/`restore()`), Android (`ARM`/`ARM64` + Multi-DEX analysis), iOS (`ARM64`), macOS (`x86_64`), FreeBSD (`x86_64`), and multi-CPU shellcode.
  - **Structured JSON Reports**: Every run produces a normalized report (`reports/<job_id>.json`) with API calls, behavioral alerts, IOCs, file/registry/network activity, dynamic strings, and memory maps.
- **Interactive QDB & Dual Session Recording (`QDB`)**:
  - PTY-backed live QDB terminal for native binaries and **`QDB[dalvik]>`** interactive debugger for pure-Dalvik APKs, with quick command buttons, Tab autocomplete, and command history.
  - Every session is automatically saved under `sessions/<id>/` in both **asciinema v2 (`.cast`)** (with a built-in WebUI player + download) and plain-text **`.log`** format.
- **Deep MCP Server (32 Tools) & AI Assistant (`AI Assistant`)**:
  - Built-in **MCP JSON-RPC 2.0** server (`POST /mcp` and stdio `python3 -m sandanalyze.mcp_server`) exposing **32 deep reverse-engineering tools**: `list_binaries`, `get_environment`, `inspect_binary` (with 16 drill-down `detail` modes), `read_hex`, `search_binary`, `search_strings`, `disassemble_range`, `disassemble_shellcode`, `get_cfg`, `get_call_graph`, `decompile_function`, `get_xrefs`, `convert_address`, `get_entropy_profile`, `get_memory_map`, `diff_binaries`, `patch_binary`, `unpack_or_carve`, `extract_artifact`, `decompile_apk_java`, `get_annotations`, `set_annotations`, `yara_list_rules`, `yara_scan`, `run_sandbox`, `get_job_report`, `list_jobs`, `qdb_start_session`, `qdb_send_command`, `qdb_get_output`, `qdb_list_sessions`, `qdb_stop_session`.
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
- `sandanalyze/inspector.py` — DIE-style static binary parser (PE/ELF/Mach-O/APK), hashes, entropy/histogram profiles, memory map, signatures/Authenticode, resource/overlay extractor, binary search, hex slicer, multi-arch Capstone disassembly
- `sandanalyze/cfg.py` — Multi-architecture & Dalvik function discovery and layered Control Flow Graph builder
- `sandanalyze/decompiler.py` — Multi-CPU Pseudo-C & Dalvik Pseudo-Java decompiler (`x86`, `x86_64`, `ARM`, `ARM64`, `MIPS`, `RISC-V`, `PowerPC`, `SPARC`, `Dalvik/Smali`)
- `sandanalyze/dex_analyzer.py` — Pure-Python Android APK / Multi-DEX parser & Smali disassembler
- `sandanalyze/apk_decompiler.py` — Pure-Python APK → Java project decompiler, binary AXML `AndroidManifest.xml` decoder, and `.zip` exporter
- `sandanalyze/re_tools.py` — Xrefs scanner, Global Call Graph builder, Hex/NOP patcher, Binary Diff, payload carver, and persistent `AnnotationsStore`
- `sandanalyze/upx_unpacker.py` — Pure-Python built-in UPX unpacker (`NRV2B`/`2D`/`2E` + `LZMA` + x86 Call-Trick unfilter + Unicorn OEP dumper, zero external CLI dependencies)
- `sandanalyze/yara_engine.py` — YARA archive/URL rule importer (`yara/`) and scanner
- `sandanalyze/engine.py` — Multi-CPU Sandbox job manager (19 profiles) & environment diagnostics
- `sandanalyze/worker.py` — Isolated Qiling, ReverseEasy, and `QDB[dalvik]>` worker with unified JSON behavioral reporting
- `sandanalyze/reverseeasy.py` — Native Qiling+ behavioral engine (anti-analysis bypass, API hammering guard, live memory string scan, IOC extractor)
- `sandanalyze/qdb_manager.py` — PTY-backed interactive QDB manager with `.cast` (asciinema v2) and `.log` recording
- `sandanalyze/mcp_server.py` — Deep MCP JSON-RPC 2.0 server with 32 reverse-engineering tools (HTTP + stdio)
- `sandanalyze/ai_agent.py` — Multi-provider MCP tool-calling agent (`.env`-only credentials, live model discovery)
- `templates/index.html`, `static/style.css`, `static/app.js` — Matte dark multi-window workbench frontend (8-direction resize, Beginner/Expert guides, 1.5s hover/dblclick C reference cards)
- `static/locales/{en,tr,ar,ru,es,pt}.json` — 6-language localization packs (577 keys each, with Arabic RTL support)
- `dylibcollector_macos.sh`, `dllscollector.bat` — Host rootfs library collectors (with `ipsw` dyld shared cache extraction on macOS 11+)
- `Dockerfile`, `docker-compose.yml`, `.env.example` — Container & environment configuration
- `uploads/`, `reports/`, `sessions/`, `yara/`, `annotations/` — Runtime directories (gitignored)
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
