# 🚀 SandAnalyze — Multi-Platform Malware Analysis & Qiling Sandbox WebUI

## ❓ What is This? / Bu Nedir?

### ENGLISH
**SandAnalyze** is a unified web-based binary inspection and dynamic sandbox emulation application powered by **Flask**, **Capstone**, **pefile**, **Qiling Framework**, and **Mandiant Speakeasy**. It lets you statically inspect and dynamically emulate Windows (EXE/DLL/SYS), Linux, macOS, Android, iOS, and FreeBSD binaries as well as raw shellcode from a single workbench with structured JSON behavioral reports and optional **GDB** / **QDB** debugging.

### TURKISH
**SandAnalyze**, **Flask**, **Capstone**, **pefile**, **Qiling Framework** ve **Mandiant Speakeasy** tabanlı, tek bir Web arayüzü üzerinden Windows (EXE/DLL/SYS), Linux, macOS, Android, iOS ve FreeBSD ikili dosyalarını (ve ham shellcode'ları) hem statik olarak inceleyebileceğiniz hem de yapılandırılmış JSON davranış raporları ve **GDB / QDB** desteğiyle dinamik olarak emüle edebileceğiniz bir analiz aracıdır.

---

## ✨ Features / Özellikler

- **Static Binary Inspector / Statik İnceleyici**: Inspect PE, ELF, Mach-O, and raw `.bin` files with MD5/SHA1/SHA256 hashes, Shannon entropy, section tables, PE imports, Capstone disassembly, searchable strings, and hex dump.
- **Dual-Engine Emulation / Çift Motorlu Emülasyon**:
  - **Mandiant Speakeasy (Windows EXE / DLL / SYS / Shellcode)** — Emulates Windows binaries and all DLL exports / TLS / DriverEntry without requiring real Windows DLLs, capturing API calls, file/registry/network activity, and dynamic strings.
  - **Qiling Framework (Multi-OS)** — Windows PE (with `QL_INTERCEPT` API telemetry & `GDB`/`QDB`), Windows Disk (`\\.\PHYSICALDRIVE` + `FakeDrive`), Android (`ARM`/`ARM64`), iOS (`ARM64`), macOS (`x86_64`), Linux (`x86`/`x86_64`/`ARM` with `ql.patch` & `ql.save()`/`restore()` snapshots), FreeBSD (`x86_64`), and multi-OS shellcode.
- **Interactive QDB Debugger & Session Recording / İnteraktif QDB & Oturum Kaydı**: Dedicated **QDB** tab with PTY-backed interactive terminal, quick debugger buttons (`r`, `s`, `n`, `c`, `m`, `d`, `Ctrl+C`), command history, and automatic dual recording of every session into both **asciinema v2 (`.cast`)** (with built-in WebUI player + download) and plain-text **`.log`** under `sessions/`.
- **Structured Behavioral Reports / Yapılandırılmış Raporlar**: Every job generates a normalized JSON report viewable in the WebUI (API Calls, File/Registry/Network Activity, Memory Maps, Raw JSON) with one-click JSON export.
- **Shellcode Lab**: Instant Capstone disassembly preview and emulation via Speakeasy or Qiling.
- **Sample Manager**: Drag-and-drop binary uploads stored in `uploads/`.

---

## 📦 Installation & Usage / Kurulum ve Kullanım

### ENGLISH
1. *(Optional, for Windows PE emulation)* Either run `dllscollector.bat` as Administrator on a Windows machine and copy the generated `examples/rootfs/x8664_windows` and `examples/rootfs/x86_windows` folders here, **or** build a working rootfs without Windows using `./examples/scripts/setup_windows_rootfs.sh` (minimal registry hives + Wine PE DLLs).
2. *(Optional, for macOS emulation)* Run `./dylibcollector_macos.sh` on macOS.
3. Install Python dependencies:
   ```bash
   pip3 install -r requirements.txt
   ```
   *(Static inspection and Capstone disassembly work even without `qiling` or `pefile` installed.)*
4. Start the WebUI server:
   ```bash
   python3 app.py
   ```
   Open **http://127.0.0.1:5050** in your browser. Use `--host` and `--port` (or `HOST` / `PORT` env vars) to customize the bind address.

### TURKISH
1. *(İsteğe bağlı — Windows PE emülasyonu için)* Ya bir Windows bilgisayarda `dllscollector.bat` dosyasını Yönetici olarak çalıştırıp oluşan `examples/rootfs/x8664_windows` ile `examples/rootfs/x86_windows` klasörlerini projeye kopyalayın, **ya da** Windows'a erişiminiz yoksa `./examples/scripts/setup_windows_rootfs.sh` betiğiyle hazır bir rootfs oluşturun (minimal registry hive'ları + Wine PE DLL'leri).
2. *(İsteğe bağlı — macOS emülasyonu için)* macOS üzerinde `./dylibcollector_macos.sh` betiğini çalıştırın.
3. Python bağımlılıklarını kurun:
   ```bash
   pip3 install -r requirements.txt
   ```
   *(Statik analiz ve Capstone disassembly, `qiling` veya `pefile` kurulu olmasa da çalışır.)*
4. WebUI uygulamasını başlatın:
   ```bash
   python3 app.py
   ```
   Tarayıcıda **http://127.0.0.1:5050** adresine gidin. Farklı host/port için `--host` ve `--port` parametrelerini kullanabilirsiniz.

---

## 🗂 Project Structure / Proje Yapısı

- `app.py` — Flask WebUI server and REST API
- `sandanalyze/inspector.py` — Static binary analyzer (PE/ELF/Mach-O headers, entropy, strings, hex dump, Capstone disassembly)
- `sandanalyze/engine.py` — Background job manager & environment diagnostics
- `sandanalyze/worker.py` — Isolated Qiling emulation worker (Windows, Android, iOS, Linux, FreeBSD, Shellcode)
- `templates/index.html`, `static/style.css`, `static/app.js` — WebUI frontend
- `uploads/` — User-uploaded binaries for inspection and emulation
- `examples/rootfs/` — Qiling rootfs environments

---

## ⚠️ Troubleshooting / Notlar

**`QlErrorFileNotFound: Windows registry directory not found`**

The Windows rootfs has no registry hives yet. Build one without a Windows machine:
```bash
./examples/scripts/setup_windows_rootfs.sh
```
This generates minimal registry hives (`Windows/registry/{SYSTEM,SOFTWARE,SAM,SECURITY,HARDWARE,NTUSER.DAT}`) and installs Wine's PE-format system DLLs into `Windows/System32` for both rootfs. For full-fidelity hives collected from a real system, run `dllscollector.bat` on a Windows machine (as Administrator) and copy the generated folders over this setup instead.

**`UC_ERR_FETCH_UNMAPPED`, `UC_ERR_WRITE_UNMAPPED` and related Qiling errors**

These are typically expected emulation limitations rather than bugs:
1. **Unimplemented Windows API or syscall**: Some OS APIs/syscalls may not yet be implemented in Qiling.
2. **Environment-specific requirements**: Target firmware or binaries may expect specific interfaces or values (use the **Linux Patch** option in the Sandbox tab for `ql.patch`).
3. **Missing DLLs / libraries**: Ensure `dllscollector.bat` (Windows) or `dylibcollector_macos.sh` (macOS) has been run and turn on `DEBUG` / `DISASM` verbosity or `QDB` / `GDB` mode to pinpoint missing dependencies.

---

**Powered by [Qiling Framework](https://docs.qiling.io/en/latest)**
