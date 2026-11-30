# SandAnalyze — Multi-Platform Malware Analysis Workbench

## What is This? / Bu Nedir?

### ENGLISH
**SandAnalyze** is a web-based reverse-engineering and dynamic malware analysis workbench powered by **Flask**, **Capstone**, **pefile**, **Qiling Framework**, and **Mandiant Speakeasy**. It combines static binary inspection, an IDA-style interactive Control Flow Graph (CFG), multi-OS sandbox emulation with structured JSON behavioral reports, an interactive PTY **QDB** debugger with asciinema recording, an **MCP (Model Context Protocol)** server, and an MCP-connected **AI Assistant** inside a draggable multi-window desktop UI.

### TURKISH
**SandAnalyze**, **Flask**, **Capstone**, **pefile**, **Qiling Framework** ve **Mandiant Speakeasy** tabanlı bir web tersine mühendislik ve dinamik zararlı yazılım analiz platformudur. Statik binary inceleme, IDA tarzı interaktif Control Flow Graph (CFG), yapılandırılmış JSON raporlu çoklu işletim sistemi sandbox emülasyonu, asciinema kayıtlı interaktif **QDB** hata ayıklayıcı, **MCP (Model Context Protocol)** sunucusu ve MCP bağlantılı **AI Assistant** modüllerini sürüklenebilir çoklu pencere arayüzünde birleştirir.

---

## Pictures

<img width="2896" height="1510" alt="image" src="https://github.com/user-attachments/assets/5c8c22c1-f6ee-4745-9cfa-3164e4d6d3dc" />

---

<img width="2940" height="1546" alt="image" src="https://github.com/user-attachments/assets/4e40c0b5-ad47-430c-80b7-a0a43d4459cf" />

## Features / Özellikler

- **Multi-Window Workbench / Çoklu Pencere Arayüzü**: Every module (`Inspector`, `Graph`, `Sandbox`, `QDB`, `Shellcode`, `AI Assistant`, `Env`) runs as a movable, resizable, snappable window (`TL`, `TR`, `BL`, `BR`, `L`, `R`, `Max`) with `Split`, `2x2`, and `Cascade` layout presets saved in `localStorage`. Selecting a binary once in the left sidebar automatically syncs it across all windows.
- **Static Binary Inspector / Statik İnceleyici**: PE, ELF, Mach-O, and raw `.bin` analysis with MD5/SHA1/SHA256 hashes, Shannon entropy, section tables, PE imports, Capstone disassembly, searchable strings, and hex dump.
- **Control Flow Graph (`Graph`)**: IDA-style interactive CFG with automatic function discovery (`entry_point`, `sub_*`), pan & zoom, color-coded edges (`True` green, `False` red, `Jump` blue, loop back-edges), and clickable `call` navigation.
- **Sandbox Emulation & ReverseEasy Mode**:
  - **ReverseEasy (`reverseeasy_pe` / `reverseeasy_shellcode`)**: Native Qiling-powered behavioral mode combining Qiling emulation with anti-analysis bypasses (`IsDebuggerPresent` / `Sleep` skip), API hammering protection, RWX/process-injection alerts, live heap/memory string scanning, and automatic IOC extraction (URLs, IPs, domains, registry keys, file paths) — without requiring any external Speakeasy package.
  - **Qiling Framework (Multi-OS)**: Windows PE (`x86`/`x86_64`), Windows Disk (`\\.\PHYSICALDRIVE` + `FakeDrive`), Android (`ARM`/`ARM64`), iOS (`ARM64`), macOS (`x86_64`), Linux (`x86`/`x86_64`/`ARM` with `ql.patch` & `ql.save()`/`restore()`), FreeBSD (`x86_64`), and multi-OS shellcode.
  - **Structured JSON Reports**: Every run produces a normalized report (`reports/<job_id>.json`) with API calls, behavioral alerts, IOCs, file/registry/network activity, dynamic strings, and memory maps.
- **Interactive QDB & Dual Session Recording / İnteraktif QDB & Oturum Kaydı**:
  - PTY-backed live QDB terminal with quick command buttons (`r`, `s`, `n`, `c`, `m`, `d`, `q`, `Ctrl+C`) and command history.
  - Every session is automatically saved under `sessions/<id>/` in both **asciinema v2 (`.cast`)** (with a built-in WebUI player + download) and plain-text **`.log`** format.
- **MCP Server & AI Assistant / MCP Sunucusu ve AI Asistan**:
  - Built-in **MCP JSON-RPC 2.0** server (`POST /mcp` and stdio `python3 -m sandanalyze.mcp_server`) exposing 12 tools (`list_binaries`, `inspect_binary`, `get_cfg`, `disassemble_shellcode`, `run_sandbox`, `get_job_report`, `list_jobs`, `qdb_start_session`, `qdb_send_command`, `qdb_get_output`, `qdb_list_sessions`, `qdb_stop_session`).
  - Supports **ChatGPT (OpenAI)**, **Claude (Anthropic)**, **GLM (Z.AI)**, **DeepSeek**, **Gemini (Google)**, **OpenRouter**, **Ollama (Local)**, and unlimited custom providers (`AI_PROVIDER_<NAME>_*`) configured strictly via `.env` (no tokens are ever sent to or shown in the browser).

---

## Installation & Usage / Kurulum ve Kullanım

### 1. Dependencies / Bağımlılıklar
```bash
pip3 install -r requirements.txt
```
*(Static inspection, Capstone disassembly, CFG graph, and MCP work even if `qiling` or `speakeasy` are not installed.)*

### 2. Optional Rootfs Setup / İsteğe Bağlı Rootfs Kurulumu
- **Windows DLLs (for Qiling Windows PE emulation)**: Run `dllscollector.bat` as Administrator on a Windows machine and copy `examples/rootfs/x8664_windows` and `examples/rootfs/x86_windows` into this repository. *(Not required when using Mandiant Speakeasy.)*
- **macOS Dylibs**: Run `./dylibcollector_macos.sh` on macOS.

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
Then open **http://127.0.0.1:5050**. Local `uploads/`, `reports/`, `sessions/`, `examples/rootfs/`, and `.env` are mounted as volumes. To reach a local Ollama instance on your host from inside Docker, set `OLLAMA_BASE_URL=http://host.docker.internal:11434/v1` in `.env`.

### 6. External MCP Clients (Optional)
Connect external MCP clients (Claude Desktop, Cursor, etc.) either via HTTP `POST http://127.0.0.1:5050/mcp` or stdio:
```bash
python3 -m sandanalyze.mcp_server
```

---

## Project Structure / Proje Yapısı

- `app.py` — Flask WebUI server, REST API, and `/mcp` JSON-RPC 2.0 endpoint
- `sandanalyze/inspector.py` — Static binary parser (PE/ELF/Mach-O), hashes, entropy, strings, hex dump, Capstone disassembly
- `sandanalyze/cfg.py` — Function discovery and layered Control Flow Graph builder
- `sandanalyze/engine.py` — Dual-engine sandbox job manager & environment diagnostics
- `sandanalyze/worker.py` — Isolated Qiling & Speakeasy worker with unified behavioral JSON reporting
- `sandanalyze/qdb_manager.py` — PTY-backed interactive QDB manager with `.cast` (asciinema v2) and `.log` recording
- `sandanalyze/mcp_server.py` — MCP JSON-RPC 2.0 server (HTTP + stdio)
- `sandanalyze/ai_agent.py` — Multi-provider MCP tool-calling agent (`.env`-only credentials)
- `templates/index.html`, `static/style.css`, `static/app.js` — Multi-window workbench frontend
- `.env.example` — Template for AI provider credentials and custom endpoints
- `uploads/`, `reports/`, `sessions/` — Runtime directories (gitignored)
- `examples/rootfs/` — Qiling rootfs environments

---

## Troubleshooting / Notlar

**`UC_ERR_FETCH_UNMAPPED`, `UC_ERR_WRITE_UNMAPPED` and related Qiling errors**

These are typically expected emulation limitations rather than bugs:
1. **Unimplemented Windows API or syscall**: Try the **Mandiant Speakeasy** profile for Windows binaries or enable `QDB` / `DEBUG` verbosity to pinpoint the missing API.
2. **Environment-specific requirements**: Use the **Linux Patch** option (`ql.patch`) or custom `argv` arguments in the Sandbox window.
3. **Missing DLLs / libraries**: Ensure `dllscollector.bat` (Windows) or `dylibcollector_macos.sh` (macOS) has been run.

---

**Powered by [Qiling Framework](https://docs.qiling.io/en/latest) & [Mandiant Speakeasy](https://github.com/mandiant/speakeasy)**
