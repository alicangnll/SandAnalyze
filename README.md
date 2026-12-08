# SandAnalyze — Multi-Platform Reverse-Engineering, Malware Analysis & DFIR Workbench

## What is This? / Bu Nedir?

### ENGLISH
**SandAnalyze** is a pure-Python, web-based reverse-engineering, dynamic malware analysis, and digital forensics (**DFIR**) workbench powered by **Flask**, **Capstone**, **pefile**, **Qiling Framework**, and **ReverseEasy** (native Qiling+ behavioral engine). It combines a **Detect It Easy (DIE)-style** static binary inspector (with **6-arch inline String/API propagation**, **PE Rich Header**, **ASN.1 Authenticode**, and **CTPH Fuzzy Hashing**), an **IDA-style** Control Flow Graph (**CFG**) and **Multi-CPU Pseudo-Code Decompiler**, **Pattern-Free Structural & Behavioral Heuristics**, **RAM Forensics 3.0** (hardware CR3 page-table `PEB.Ldr` `dlllist`, `malfind`, and live `procdump`/`dlldump`), **MBR/GPT & Live FAT32/NTFS/EXT4 Disk Explorer**, **PhotoRec-style Raw File Carver**, **Windows / Linux / macOS Forensic Artifact Parsers** + **Unified Super Timeline**, **Cellebrite UFED Mobile**, **PCAP/PCAPNG Network**, **Docker/OCI Container**, **Document & Email (PDF/OOXML/OLE2/EML)**, **Firmware / IoT Scanner**, **One-Click HTML & STIX 2.1 Export**, **YARA** rule manager, multi-OS sandbox emulation, interactive PTY **QDB** debugger, **Background GitHub Auto-Updater**, a **59-tool MCP (Model Context Protocol)** server, and a live **SSE-streaming AI Assistant** inside a matte dark multi-window desktop UI.

### TURKISH
**SandAnalyze**, **Flask**, **Capstone**, **pefile**, **Qiling Framework** ve yerel davranışsal motor **ReverseEasy** tabanlı, saf Python ile geliştirilmiş bir web tersine mühendislik, dinamik zararlı yazılım analizi ve dijital adli tıp (**DFIR**) platformudur. **Detect It Easy (DIE)** tarzı statik binary inceleyici (**6 mimaride satır içi String/API çözümleme**, **PE Rich Header**, **ASN.1 Authenticode** ve **CTPH Fuzzy Hashing**), **IDA** tarzı Control Flow Graph (**CFG**) ve **çoklu CPU Pseudo-Code Decompiler**, **İmzasız (Pattern-Free) Yapısal & Davranışsal Sezgisel Motor**, **RAM Forensics 3.0** (donanım CR3 sayfa tablosu `PEB.Ldr` `dlllist`, `malfind` ve canlı `procdump`/`dlldump`), **MBR/GPT & Canlı FAT32/NTFS/EXT4 Disk Gezgini**, **PhotoRec tarzı Ham Dosya Oyma (Raw File Carver)**, **Windows / Linux / macOS Adli Bilişim Ayrıştırıcıları** + **Birleşik Süper Zaman Çizelgesi**, **Cellebrite UFED Mobil**, **PCAP/PCAPNG Ağ**, **Docker/OCI Konteyner**, **Doküman & E-posta (PDF/OOXML/OLE2/EML)**, **Firmware / IoT Tarayıcı**, **Tek Tık HTML & STIX 2.1 Rapor Dışa Aktarma**, **YARA** kural yöneticisi, çoklu işletim sistemi sandbox emülasyonu, asciinema kayıtlı interaktif **QDB** hata ayıklayıcı, **Arka Plan GitHub Otomatik Güncelleyici**, **59 araçlı MCP (Model Context Protocol)** sunucusu ve canlı **SSE akışlı AI Assistant** modüllerini mat koyu çoklu pencere arayüzünde birleştirir.

---

## Capability Matrix / Özellik Matrisi

| Domain / Alan | Capabilities (100% Pure Python, Zero External CLI Tools) |
|---|---|
| **Static RE & Decompiler** | PE/ELF/Mach-O/APK/Multi-DEX/.NET/Go/Rust, 6-arch inline String/API propagation (`x86_64`, `ARM64`, `ARM32`, `MIPS`, `RISC-V`, `PPC`), CFG + Global Call Graph, Multi-CPU Pseudo-C/Java, Multi-Arch Structural Instruction Popover, Built-in UPX Unpacker |
| **Fingerprinting & Attribution** | PE Rich Header (`DanS` XOR + ROL32 tamper validation), ASN.1 DER / PKCS#7 Authenticode X.509 chain, CTPH Fuzzy Hashing & Workspace Variant Similarity |
| **Pattern-Free Heuristics** | Shannon entropy + `zlib` ratio + Pearson chi-square, Modal-Byte Zero-Key XOR auto-deobfuscation, Capstone PIC/PEB/headerless-code semantics, PE/ELF geometry & process-graph anomalies |
| **RAM Forensics 3.0** | WinXP/7/10/11, Linux LiME, macOS Darwin, ELF Core — CR3 page-table walk (`PEB` cmdlines/envars, `PEB.Ldr` `dlllist`, hardware PTE `malfind` for Reflective DLL/Hollowing/RWX shellcode, live `procdump`/`dlldump`), `filescan`, `netscan`, `hivescan` |
| **Disk, Bootkit & Carving** | 512B MBR & EFI GPT, 16-bit x86 `@0x7C00` Capstone disasm, BDA `0x413` bootkit check, Live **FAT16/FAT32 (`0xE5` deleted)** / **NTFS (`$MFT` deleted)** / **EXT2/3/4** explorer, PhotoRec-style **Raw File Carver** (PE/ELF/PDF/ZIP/SQLite/`regf`/EVTX/PNG/JPEG) |
| **OS Artifacts & Timeline** | **Windows**: `$MFT`, `regf`, `.pf`, `.lnk`, `.evtx` · **macOS**: `bplist00`, `.DS_Store`, `LC_CODE_SIGNATURE`/Entitlements, `TCC.db`, `QuarantineEventsV2` · **Linux**: `utmp`/`wtmp`/`btmp`, `systemd .journal` · **Unified UTC Super Timeline** |
| **Network, Mobile, Cloud, Docs & IoT** | **PCAP/PCAPNG** (DNS/DGA, HTTP, TLS SNI/JA3, TCP carving, Follow Stream, beaconing CV) · **Cellebrite UFED** (`.ufdr`/`.ufd`/`.ufdx`, SQLite browser, `freelist_pages`) · **Docker/OCI** (whiteout recovery, SUID) · **PDF / OOXML / OLE2 / EML** · **Firmware / IoT** (SquashFS, U-Boot, DTB, CPIO, ELF) |
| **Dynamic Sandbox, QDB & AI** | **Qiling** (19 profiles) + **ReverseEasy**, PTY **QDB** + `QDB[dalvik]>` + `.cast`/`.log`, **Structural YARA Generator**, **CyberChef-style Decoder Workbench**, **Case Pivot Graph**, **HTML & STIX 2.1 Export**, **Case Workspaces + RBAC + Audit Log**, **Volatility ISF / PDB 7.00 Symbols**, **GitHub Auto-Updater**, **65-tool MCP** server & SSE **AI Assistant** |

---

## Pictures

<img width="2896" height="1510" alt="image" src="https://github.com/user-attachments/assets/5c8c22c1-f6ee-4745-9cfa-3164e4d6d3dc" />

---

<img width="2048" height="1076" alt="image" src="https://github.com/user-attachments/assets/7218b356-9b15-4828-8b3e-fd41b0536ba1" />

---

## Features / Özellikler

- **Multi-Window Workbench, 6 Languages & Experience Levels / Çoklu Pencere, 6 Dil ve Seviye Modu**:
  - Every module (`Inspector`, `Graph`, `Pseudo-Code`, `YARA`, `Sandbox`, `QDB`, `Shellcode`, `AI Assistant`, `Env`) runs as a movable, **8-direction resizable** (all 4 edges & 4 corners), snappable (`TL`, `TR`, `BL`, `BR`, `L`, `R`, `Max`, or double-click titlebar), **minimizable (`_`) to a bottom-right dock** window with draggable split-pane dividers, `Split`, `2x2`, and `Cascade` layout presets, and prompt-before-restore session persistence.
  - **Team-Grade Performance & Live Progress**: `SingleFlightLRUCache` (shared DEX/API/forensics caches), Gzip compression, Gunicorn `gthread` (`16` threads, `600s` timeout), up to **4 GB** file uploads (`SANDANALYZE_MAX_UPLOAD_MB`), live percentage progress bars on all uploads and analysis overlays, and zero `__pycache__` generation (`sys.dont_write_bytecode = True`).
  - **6-Language Internationalization (i18n)**: Full UI localization in **English (`en`, default)**, **Turkish (`tr`)**, **Arabic (`ar`, RTL layout with strict LTR protection for hex/code/tables/graphs)**, **Russian (`ru`)**, **Spanish (`es`)**, and **Portuguese (`pt`)** via `static/locales/*.json` (577 keys), persisted in secure cookies (`SameSite=Lax`).
  - **Experience Level Mode (`Expert` / `Beginner`)**: Top-bar `Level` selector (defaults to `Expert`, persisted in secure cookies). Switching to `Beginner` enables dismissible educational guides across every window and all **36 Inspector sub-menus** (Entropy, Hex, Disasm, Memory Map, Xrefs, PE/ELF/Mach-O/APK headers, etc.).
  - **Interactive Multi-Architecture Code Reference Popover (Simple C Equivalents)**: Hovering (`1.5s`) or **double-clicking** any Assembly, Dalvik/Smali, register, or Pseudo-Code token opens a localized reference card with a **C code equivalent** — featuring a structural suffix/prefix decoder for **x86/x64** (`j<cc>`, `cmov<cc>`, `set<cc>`, `rep*`, SSE/AVX SIMD), **ARM/ARM64** (longest-prefix + 17 condition codes, `s` flags, `b/h/d/ia/fd` suffixes, `andeq`, `rsbvc`, `b.eq`), **MIPS**, **RISC-V** (`c.*`, `amo*`), and **PowerPC** (`.`).
  - **Background GitHub Auto-Updater**: Periodically checks GitHub Releases & active branch HEAD in the background without blocking startup; displays an interactive top-bar notification badge + **Upgrade** modal (`git fetch` + `git pull --ff-only` + automatic `pip install -r requirements.txt` + 1-click server restart).
  - Selecting a binary once in the left sidebar automatically syncs it across all windows, with custom matte dark modals (`Confirm`/`Prompt`/`Alert`), loading overlays, `Hide/Show` pane toggles, and Bash-style `Tab` autocomplete.
- **Always-On JWT Authentication & Per-Boot Bootstrap Admin / Zorunlu JWT Kimlik Doğrulama**:
  - Every start generates a random `admin` password (printed to the server log) and a fresh JWT signing key. All API and MCP endpoints deny access by default and require an HS256 JWT carried by the `HttpOnly` + `SameSite=Strict` session cookie or an `Authorization: Bearer` header; sessions are revoked on logout and restart. Sign-in is PBKDF2-hashed and throttled, cookie-authenticated state changes pass a same-origin (CSRF) check, and the UI ships a nonce-based Content-Security-Policy, `Permissions-Policy`, `Cross-Origin-*` headers and `Cache-Control: no-store` on API responses. Only the sign-in endpoint, the liveness probe and the machine-authenticated SandAcquire agent endpoints are public.
  - The Docker image runs immutable and unprivileged: read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, core dumps disabled, a high-UID service account, and Docker-managed named volumes instead of host bind mounts.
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
- **Pattern-Free Structural, Statistical & Behavioral Heuristics (`heuristic_engine.py`)**:
  - Zero static signatures, zero malware-name blacklists, and zero vendor allowlists: combines **Shannon entropy + `zlib` compression-ratio divergence + Pearson chi-square uniformity**, **Modal-Byte Zero-Key XOR auto-deobfuscation** (`0x00 ^ K = K` unmasking hidden PE/ELF/Mach-O headers or strings), **Capstone PIC / PEB-TEB walking (`fs:[0x30]`/`gs:[0x60]`) / GetPC / direct syscall / API-hashing (`ror`/`xor`) semantics**, **headerless executable code-page detection in RAM**, PE/ELF geometric invariants (`RWX`, virtual-to-raw inflation, overlay, IAT starvation), and **process-graph behavioral anomalies** (burst spawning, concurrent multi-instance cloning, orphan PPIDs).
- **Volatility-Style RAM Forensics 3.0 (`RAM Forensics` — 7 Sub-Tabs)**:
  - Pure-Python chunked scanner for **Windows Crash Dumps (`PAGEDUMP`/`PAGEDU64`)**, **Linux LiME (`EMiL`)**, **ELF Core Dumps**, **VMware `.vmem`**, and **raw `.raw`/`.mem`/`.dmp` images** (verified live on WinXP `wcry.raw` & `stuxnet.vmem`, 3.5 GB Win11 x64, and 5.7 GB macOS Darwin RAM dumps).
  - **Hardware CR3 Page-Table Walker (x86 2-level, x86 PAE 3-level, x64 PML4)**: Walks real kernel `PEB → RTL_USER_PROCESS_PARAMETERS` (exact `CommandLine`, `ImagePathName`, `Environment`), **`PEB.Ldr → InLoadOrderModuleList` (`dlllist`)**, **Hardware PTE `malfind`** (detecting Reflective DLL Injection, Process Hollowing, and RWX unbacked shellcode via Capstone), and **Live `procdump` / `dlldump`** (rebuilding disk-aligned `.exe`/`.dll` binaries directly from virtual memory into `uploads/`).
  - **Overview, `pstree`, Dual-Pane `filescan`, Heuristics, Modules/Drivers, ANY.RUN-Style Network & IOCs, Cmdlines & `regf` Registry Hives** with single-click inspector modals.
- **MBR/GPT Bootkit Forensics, Live Disk Filesystem Explorer & PhotoRec-Style Raw File Carver**:
  - **MBR / GPT (`MBR / Disk`)**: 512-byte MBR, CHS/LBA geometry, 16-bit x86 Capstone disassembly `@ 0x7C00`, BDA `0x413` bootkit detection, Protective MBR → EFI GPT, and 1-click **Live Partition Filesystem Explorer** (**FAT16/FAT32** + `0xE5` deleted files, **NTFS** `$MFT` + unallocated records, **EXT2/3/4** superblock/inode/extent tree) with file extraction.
  - **Raw File Carver (`Raw File Carver`)**: PhotoRec-style structural header + length/footer carving of **PE, ELF, PDF, ZIP/OOXML, SQLite 3, `regf`, EVTX, PNG, and JPEG** from unallocated disk sectors or raw RAM dumps.
- **Windows, Linux & macOS Forensic Artifacts + Unified Super Timeline**:
  - **Windows (`Windows Artifacts & regf`)**: Standalone `regf` Registry Hive tree (`nk`/`vk`), NTFS `$MFT` (deleted, ADS, mathematical timestomping), Prefetch (`.pf`), Shortcut (`.lnk`), and Event Log (`.evtx`).
  - **Linux & macOS (`Linux & macOS Artifacts`)**: macOS `bplist00`/XML LaunchAgents, `.DS_Store` (`Bud1`), Mach-O `LC_CODE_SIGNATURE` SuperBlob & Entitlements XML, `TCC.db`, `QuarantineEventsV2`; Linux `utmp`/`wtmp`/`btmp` binary login records & `systemd .journal`.
  - **Unified Super Timeline (`Super Timeline`)**: Merges UTC timestamps across RAM dumps, Windows/Unix artifacts, PCAP, UFED, Docker, and PE/ELF compile times into a single chronological filterable timeline.
- **Document & Email Forensics (`Documents & Email`) & Firmware / IoT Scanner (`Firmware / IoT`)**:
  - **Documents & Email**: Pure-Python **PDF** (`FlateDecode`, `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile` carving), **Office OOXML/OLE2** (`vbaProject.bin`, `TargetMode="External"` template injection), and **RFC 5322 `.eml`** (`Received` hops, SPF/DKIM/DMARC, attachment extraction).
  - **Firmware / IoT**: Binwalk-style pure-Python scanner for **SquashFS (LE/BE)**, **U-Boot `uImage`**, **DTB**, **CPIO**, **Gzip/XZ/Zstd/Bzip2**, and **Embedded ELFs** with sliding-window entropy and 1-click carving.
- **One-Click Case Report Export (HTML & STIX 2.1)**:
  - Export any inspected sample from `Summary` or `/api/export/<file>` as a self-contained matte dark **HTML DFIR Case Report** or a valid **STIX 2.1 JSON CTI Bundle**.
  - For a native executable the report also maps the imported APIs to **MITRE ATT&CK** techniques: the HTML report lists techniques, capability APIs and anti-debugging evidence, and the STIX bundle carries each technique as an `attack-pattern` object (with its `mitre-attack` reference) linked to the file by a `uses` relationship. Embedded cryptographic constants and statically linked library versions are listed as well. An import shows what the file *can* do, not what it did.
- **Cellebrite UFED Mobile Forensics (`Cellebrite UFED` — 7 Sub-Tabs)**:
  - Pure-Python parser for **`.ufdr`**, **`.ufd`**, **`.ufdx`**, and mobile filesystem **`.zip`** extractions: Device/Case metadata (`IMEI`, `MSISDN`, OS, model), unified chronological timeline, SMS/WhatsApp/Chat messages (`DELETED` recovery), Call Logs, Contacts, Web History, GPS Locations, Installed Apps, Accounts, Wi-Fi networks, structural anomalies (deleted record counts, **SQLite header `freelist_pages`**, unsaved correspondent graph), interactive **SQLite Table Browser Modal**, and 1-click **Extract & Load**.
- **PCAP / PCAPNG Network Forensics (`PCAP Network` — 6 Sub-Tabs)**:
  - Pure-Python binary parser for classic **`.pcap`** (LE/BE, µs/ns) and **`.pcapng`**: Ethernet/VLAN/Linux SLL/Loopback/Raw IP, IPv4/IPv6, TCP/UDP/ICMP, **RFC 1035 DNS** (with mathematical DGA & tunneling scoring), **HTTP/1.x**, **TLS ClientHello (SNI & JA3 MD5)**, **TCP stream object carving** (PE/ELF/ZIP/PDF with 1-click **Extract & Load**), single-click **Follow Stream Modal** (reassembled ASCII + Hex + packet timeline), and pattern-free behavioral anomalies (**periodic C2 beaconing jitter CV**, port-scan sweeps, exfiltration asymmetry, high-entropy non-TLS streams).
- **Docker / OCI Container Image Forensics (`Docker / OCI` — 5 Sub-Tabs)**:
  - Pure-Python analyzer for `docker save` (`.tar`/`.tar.gz`/`.tgz`) and **OCI Image Layout** archives: image config (`Entrypoint`, `Cmd`, `User` root audit, `ExposedPorts`, `Labels`, `ENV`), reconstructed **Dockerfile build history**, **layer-by-layer whiteout forensics (`.wh.*`)** recovering deleted files still intact in earlier layers with 1-click **Recover & Load**, POSIX **SUID/SGID/world-writable** audit, binary/script discovery (`ELF`/`PE`/`Mach-O`/`#!`), and high-entropy ENV/history token detection.
- **Capability & ATT&CK (`Capability & ATT&CK` — 5 views, for PE, ELF and Mach-O)**: the analyzers ported from [Spectra](https://github.com/alicangnll/Spectra) in the workbench. **Capabilities / ATT&CK** maps imported Windows and POSIX APIs to malware capabilities with severity and MITRE ATT&CK technique, names the functions that call them and lists anti-debugging APIs and the x86/x64 instructions only anti-debugging or anti-VM code has a reason to execute; **Bug-Prone Calls** finds classic bug sinks and input sources with their callers; **Crypto Constants** identifies cryptographic algorithms by their structural constants with offsets and addresses; **Embedded Libraries** pins the exact versions of statically linked libraries; **TLS Pinning** reports certificate pinning with a confidence-backed verdict, evidence and hook points. After a sandbox run the **Capabilities** tab of the Sandbox window maps the API calls the job actually observed.
- **iOS Static Analysis (`iOS / IPA Analysis`)**: opens an IPA, a zipped `.app` or a bare iOS Mach-O without running it and reports the identity and version, the permissions the app declares, background modes and URL schemes, App Transport Security exceptions, the entitlements signed into the executable, the provisioning profile and signing certificate (development, ad hoc, enterprise or App Store), embedded frameworks and extensions, privacy manifests, binary hardening (PIE, stack canary, ARC, FairPlay encryption) and, from the code, jailbreak / simulator / debugger checks with their addresses, TLS pinning and embedded URLs. Every member can be extracted into the workbench; iOS cannot be emulated here, so this is static analysis.
- **Deep MCP Server (78 Tools) & Live Streaming AI Assistant (`AI Assistant`)**:
  - Built-in **MCP JSON-RPC 2.0** server (`POST /mcp` and stdio `python3 -m sandanalyze.mcp_server`) exposing **78 deep reverse-engineering & DFIR tools** (capability / MITRE ATT&CK mapping, crypto-constant detection, library fingerprinting and SSL-pinning detection are ported from [Spectra](https://github.com/alicangnll/Spectra); `analyze_ios_app` is the iOS analysis above): binary inspection, disassembly, CFG/Call Graph, Pseudo-C/Java decompilation, Xrefs, patching, diffing, UPX/carving, YARA, **Structural YARA Generator** (`generate_structural_yara`), Sandbox, QDB, **RAM Forensics 3.0** (`analyze_memory_image`, `inspect_memory_process`, `inspect_memory_module`, `browse_memory_files`, `extract_memory_module`, `dump_memory_process_pe`), **PE Rich/Authenticode/CTPH** (`analyze_pe_fingerprint`), **Raw File Carving** (`carve_raw_files`, `extract_carved_file`), **Decoder Workbench & Pivot Graph** (`run_decoder_pipeline`, `build_pivot_graph`), **Case Workspaces & Symbols** (`manage_cases`, `get_case_audit_log`, `load_symbol_profile`), **MBR/GPT & Disk FS** (`analyze_mbr_disk`, `browse_disk_partition`, `extract_disk_file`), **Windows & Linux/macOS Artifacts + Super Timeline** (`analyze_windows_artifact`, `analyze_unix_artifact`, `build_super_timeline`), **Documents & Firmware** (`analyze_document_file`, `analyze_firmware_image`, `extract_firmware_section`), **Case Report Export** (`export_case_report`), **Pattern-Free Heuristics** (`analyze_patternless_heuristics`), **Cellebrite UFED** (`analyze_ufed_image`, `inspect_ufed_sqlite`), **PCAP/PCAPNG** (`analyze_pcap_capture`, `inspect_pcap_flow`), and **Docker/OCI** (`analyze_docker_image`, `extract_docker_file`).
  - Live **SSE streaming** (`POST /api/ai/chat/stream`) with chronological Thinking/Tool/Markdown timeline, instant `Stop` cancellation, unlimited tool-calling depth, and `.env`-only multi-provider support (**OpenAI**, **Claude**, **GLM (Z.AI)**, **DeepSeek**, **Gemini**, **OpenRouter**, **Ollama**, and custom gateways).

---

## Installation & Usage / Kurulum ve Kullanım

### 1. Dependencies / Bağımlılıklar
```bash
pip3 install -r requirements.txt
```
*(Static inspection, Capstone disassembly, CFG graph, Pseudo-Code decompiler, YARA, and MCP work even if `qiling` is not installed.)*

### 2. Optional Rootfs Setup / İsteğe Bağlı Rootfs Kurulumu
- **Windows DLLs (for Qiling Windows PE emulation)**: nothing to do under Docker: the image ships the Wine project's build of the DLLs (LGPLv2) for both Windows profiles and installs it into the rootfs volume on first start, so a plain `docker compose up -d` is enough on a new machine. Outside Docker, build the same rootfs with `examples/scripts/setup_windows_rootfs.sh` (needs `python3`, `curl`, `gzip`, `7z`), or collect real ones on a Windows machine: run `dllscollector.bat` as Administrator and copy `examples/rootfs/x8664_windows` and `examples/rootfs/x86_windows` into this repository.
- **Windows registry hives**: they do not have to be complete. Before every Windows emulation SandAnalyze creates any missing hive (`SECURITY`, `SAM`, `SOFTWARE`, `SYSTEM`, `HARDWARE`, `NTUSER.DAT`) itself and never modifies an existing one, so the `SAM` and `SECURITY` hives that `dllscollector.bat` deliberately does not export are filled in automatically.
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

**Sign-in is mandatory.** Every start generates a random bootstrap admin password and prints it to the server log (username `admin`):

```bash
# dev server: read the "bootstrap admin account" banner in the terminal
# Docker:      docker compose logs sandanalyze | grep "password :" | tail -n 1
```
All API and MCP endpoints require a signed JWT session (see [Security & Authentication](#security--authentication--kimlik-doğrulama)).

### 5. Docker / Docker Compose Installation & Notes / Docker Kurulum Notları

#### Option A — Docker Compose (Recommended / Önerilen)
```bash
git clone https://github.com/alicangnll/SandAnalyze.git
cd SandAnalyze
cp .env.example .env   # optional: AI provider keys only
docker compose up --build -d
docker compose logs sandanalyze | grep "password :" | tail -n 1   # per-boot admin password
```
Open **http://127.0.0.1:5050** in your browser and sign in with the printed password.

#### Option B — Standalone Docker (`docker build` + `docker run`)
The container is immutable and unprivileged: read-only root filesystem, all capabilities dropped, `no-new-privileges`, Docker-managed named volumes instead of host bind mounts, and no network path to the host (it joins the egress-filtered namespace of the guard container).
```bash
docker build -t sandanalyze:egress-guard ./docker/egress-guard
docker build --platform linux/amd64 -t sandanalyze:latest .
# 1. Egress guard: owns the network namespace, publishes localhost:5050 and refuses non-public destinations
docker run -d --name sandanalyze-egress-guard \
  -p 127.0.0.1:5050:5050 \
  --read-only --tmpfs /tmp:nosuid,nodev,noexec,size=1m,mode=0700 \
  --cap-drop=ALL --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt=no-new-privileges:true \
  sandanalyze:egress-guard
# 2. Application: start it only once the guard reports healthy
until [ "$(docker inspect --format '{{.State.Health.Status}}' sandanalyze-egress-guard)" = "healthy" ]; do sleep 2; done
docker run -d --name sandanalyze \
  --network container:sandanalyze-egress-guard \
  --read-only --tmpfs /tmp:nosuid,nodev,noexec,size=4g,mode=1777 \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --init --pids-limit 512 --ulimit core=0 \
  -v sandanalyze_uploads:/app/uploads \
  -v sandanalyze_cases:/app/cases \
  -v sandanalyze_reports:/app/reports \
  -v sandanalyze_sessions:/app/sessions \
  -v sandanalyze_yara:/app/yara \
  -v sandanalyze_symbols:/app/symbols \
  -v sandanalyze_annotations:/app/annotations \
  -v sandanalyze_rootfs:/app/examples/rootfs \
  -e SANDANALYZE_TRUSTED_PROXIES=127.0.0.1 \
  --env-file .env \
  sandanalyze:latest
docker logs sandanalyze 2>&1 | grep "password :" | tail -n 1
```
If the guard container is restarted, the application notices the lost interface within seconds and restarts itself to re-attach; if the guard is recreated, recreate the application container as well (`docker compose up -d` does this automatically).

#### Useful Docker Commands & Operational Notes / Önemli Docker Notları
- **No Host Bind Mounts / Yerel Klasör Bağlantısı Yok**: `uploads/`, `cases/`, `reports/`, `sessions/`, `yara/`, `symbols/`, `annotations/`, and `examples/rootfs/` are Docker-managed named volumes. Nothing on the host filesystem is mounted into the container and the container cannot write to the host. To move an existing local workspace into the volumes (one-time):
  ```bash
  docker compose cp ./uploads/. sandanalyze:/app/uploads/
  docker compose cp ./cases/.   sandanalyze:/app/cases/
  ```
  `docker compose down` keeps the volumes; `docker compose down -v` erases all uploaded evidence and paired-agent keys.
- **Windows Emulation Rootfs / Windows Emülasyon Rootfs'i**: nothing to set up. The image carries the Wine project's build of the Windows DLLs for both emulation profiles (fetched from WineHQ's apt repository at build time; apt verifies the repository signature and the package hashes) and the container installs it into the rootfs volume on its first start, so a plain `docker compose up -d` on a new machine is enough and the first start only takes a few seconds longer. A rootfs volume is filled from the image only when it is created and a rebuild never updates one that exists, which is why the install runs on every start: it fills a profile that has no DLLs, completes a copy that was cut short, and leaves a rootfs collected with `dllscollector.bat` untouched. The Environment panel shows the state of both profiles. Should the install ever fail (a full disk, an unwritable volume) the application still starts and the container log says why; `docker compose up -d --force-recreate sandanalyze` repeats the attempt.
- **Own Windows DLLs under Docker / Docker'da Kendi Windows DLL'leriniz** *(optional)*: for full-fidelity system DLLs, collect them with `dllscollector.bat` on a Windows machine. On a stack that has not been started yet, put `examples/rootfs/x8664_windows` and `examples/rootfs/x86_windows` under `examples/rootfs/` before the first `docker compose up -d` and they become part of the image. To add them to a running stack instead:
  ```bash
  docker compose cp ./examples/rootfs/x8664_windows/. sandanalyze:/app/examples/rootfs/x8664_windows/
  docker compose cp ./examples/rootfs/x86_windows/.    sandanalyze:/app/examples/rootfs/x86_windows/
  docker run --rm --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE \
    -v <project>_rootfs:/rootfs alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc \
    chown -R 10001:10001 /rootfs     # volume name: docker volume ls --filter name=rootfs
  ```
  The last step is only needed if the copied files are not readable by uid 10001: `docker compose cp` keeps the ownership of the copying account, and jobs only *read* the profile (they emulate in their own copy, see below).
- **Private Rootfs per Job / İş Başına Özel Rootfs**: every emulation job and every QDB debugger session runs in its own copy of the rootfs profiles it opens. The copy is made when the job starts, under `examples/rootfs/.sandanalyze-jobs/` in the rootfs volume, and deleted when the job ends (a Windows profile is about 660 MB and takes well under a second to copy; each running Windows job needs that much space on the volume while it runs). What a sample drops, overwrites or changes in the registry therefore cannot reach later jobs or other cases analysed on the same server: the shared profiles are only read. A copy whose worker was killed is deleted by the server, and what a server restart catches mid-job is swept on the next start or the next job. Only the rootfs directory itself has to be writable by uid 10001; the profiles may be read-only. The Environment panel says so and shows the fix when it is not.
- **Immutable Container / Değişmez Konteyner**: The root filesystem is read-only (`read_only: true`), Linux capabilities are dropped, privilege escalation is blocked, and core dumps are disabled. The in-app **Upgrade** action is therefore disabled in Docker (HTTP `409`); update by rebuilding the image (`docker compose up --build -d`). The **Restart** action still works and prints a fresh admin password.
- **Host Isolation / Ana Bilgisayar Yalıtımı**: no SandAnalyze container has a network of its own (the guard itself runs as root with only `NET_ADMIN` + `NET_RAW`; its single job is to install and watch the rules). A tiny `egress-guard` container (Alpine + `iptables`, pinned by digest) owns the shared network namespace and refuses, in the kernel, every outbound connection to loopback, private, carrier-grade NAT and link-local/metadata ranges; the application starts only after that policy is in place. Even with code execution inside the app container, the Docker host, the host's `localhost` services, the LAN and cloud metadata endpoints are unreachable — only the public internet and Docker's embedded DNS remain. Consequences by design: no `host.docker.internal`, no Ollama/LiteLLM on the host or LAN, and no direct SandAcquire peering to LAN agents (use reverse-connect agents or the tunnel).
- **Apple Silicon (M1/M2/M3/M4)**: `docker-compose.yml` pins `platform: linux/amd64` for full Unicorn / Qiling emulation stability.
- **Local Ollama / Host AI**: AI providers must be reachable on the public internet (cloud APIs or a tunnel-exposed gateway). Endpoints on the host or a private network are refused by the egress policy on purpose.
- **Remote SandAcquire Agents (LAN / Network)**: `docker-compose.yml` publishes `127.0.0.1:5050:5050` only. Agents enroll through four machine-authenticated endpoints (enrollment token, then per-agent AES-256-GCM) and never need the admin password. For remote agents, keep the localhost binding and expose the app through a TLS reverse proxy (Nginx/Caddy), an SSH tunnel, or the on-demand Cloudflare Tunnel below rather than publishing the plaintext port on all interfaces.

#### On-Demand Cloudflare Tunnel / İsteğe Bağlı Cloudflare Tunnel
The app is never reachable from the internet by default. When you need remote access, start a `cloudflared` sidecar that opens an **outbound-only** tunnel to Cloudflare — nothing is published on the host, and a plain `docker compose up -d` never starts it.
```bash
./cf-tunnel.sh quick     # ephemeral https://<name>.trycloudflare.com, no Cloudflare account needed
./cf-tunnel.sh           # named tunnel: asks for the tunnel token (input hidden)
./cf-tunnel.sh status    # running tunnel containers and the ephemeral URL
./cf-tunnel.sh stop      # close public access
```
- **The token is typed by hand.** `./cf-tunnel.sh` reads it with a hidden prompt and passes it to the cloudflared container for that launch only: it is never written to `.env`, to disk or to the shell history, and the application container never receives it. Without the script: `docker compose --profile tunnel up -d --wait tunnel` with `SANDANALYZE_TUNNEL_TOKEN` exported for that one command.
- **Route the public hostname to `http://localhost:5050`.** In Cloudflare Zero Trust open the tunnel's *Public Hostname* settings and set the service to `HTTP://localhost:5050` (`http://sandanalyze:5050` works as well: the tunnel sidecar shares the app's network namespace, where both names resolve). The token alone only registers the connector: without a public hostname there is no address to open. This applies to the Windows service too — `cloudflared.exe service install <token>` (run from an elevated terminal) installs the tunnel on the host, where SandAnalyze also listens on `localhost:5050`; the Docker sidecar makes that service unnecessary.
- **PowerShell**: `$t = Read-Host -AsSecureString "Tunnel token"; $env:SANDANALYZE_TUNNEL_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($t)); docker compose --profile tunnel up -d --wait tunnel; Remove-Item Env:SANDANALYZE_TUNNEL_TOKEN`
- A running sidecar is not affected by a later plain `docker compose up -d`, so public access lasts until you stop it; `docker compose down` only removes the services of the profiles it is given (stopped sidecars linger as exited containers). `--profile` must precede the subcommand in current Docker Compose versions.
- **Security**: the full JWT authentication, CSRF checks and CSP stay in force behind the tunnel. For a named tunnel, add a Cloudflare Access application in front of the hostname (approved e-mails / mTLS) so only identities you allow ever reach the sign-in page. Keep Cloudflare features that inject scripts into pages (e.g. Rocket Loader) disabled for this hostname — the strict nonce-based CSP blocks them.
- **Sidecar hardening**: `cloudflared` is pinned by version and digest, runs as an unprivileged user on a read-only root filesystem with all capabilities dropped and `no-new-privileges`, publishes no ports, shares the egress-filtered namespace, and only starts when it is asked for.
- **Real client IPs**: the sidecar connects to the app from loopback, the only address allowed to vouch for a client IP, so sign-in throttling sees each visitor's own address instead of one shared gateway.
- **Cloudflare limits**: responses longer than ~100 s are cut with HTTP 524 (run very long analyses locally or through `/api/tasks`), and upload size depends on the plan (100 MB on Free) — upload large evidence locally. Quick tunnels are for temporary use: no uptime guarantee and a URL that lives only as long as the container.

#### Security & Authentication / Kimlik Doğrulama
- **Per-boot bootstrap admin**: every process start creates the account `admin` with a new ~124-bit random password (printed once to the log) and a new JWT signing key. A restart therefore invalidates the previous password and every active session.
- **JWT everywhere (default deny)**: all `/api/*` and `/mcp` routes require a valid HS256 JWT — RFC 7519 with `iss`/`sub`/`role`/`jti`/`iat`/`nbf`/`exp` claims — carried by the `HttpOnly` + `SameSite=Strict` session cookie (path `/api`) or an `Authorization: Bearer` header. Tokens are also checked against an in-memory session registry, so logout and restart revoke them immediately. New routes are protected automatically; only views explicitly marked `@public_endpoint` (sign-in, liveness probe, and the SandAcquire agent endpoints with their own cryptographic authentication) are reachable anonymously.
- **Browser protections**: nonce-based `Content-Security-Policy` (no inline script), `X-Frame-Options`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-*` policies, `Cache-Control: no-store` on API responses, HSTS behind TLS, and a same-origin check on every cookie-authenticated state-changing request (CSRF defense).
- **Sign-in hardening**: PBKDF2-HMAC-SHA256 (600,000 iterations) credential storage, generic errors, throttling (5 failures per client / 50 globally per 10 minutes), and bounded concurrent KDF work.
- **Unauthenticated surface**: every public endpoint has a small request-body cap (login/enroll 8 KiB, agent poll 256 KiB, agent result/upload 128 MiB — `SANDANALYZE_AGENT_MAX_BODY_MB`), authenticated JSON APIs are capped at 256 MiB, oversized bodies are refused before anything is read, and the sign-in throttle never locks out a client that has not failed itself.
- **Hostile-input hardening**: archive imports and every parser (ZIP/tar/PDF/registry/OLE2/DEX/APK/UPX/ext/E01/PCAP/Docker) are bounded in bytes, members and time; untrusted SQLite databases run under a statement budget; extraction never overwrites evidence and file names from evidence are sanitized; YARA downloads are limited to public `https://` hosts.
- **Privileged actions**: sandbox jobs take an allow-list of settings only (the rootfs, sample and report paths are server-side), emulation workers inherit no API keys and always run under a wall-clock limit, and each one emulates in a private copy of the rootfs that is deleted afterwards; remote agent uploads are owned by the authenticated key and capped; the case ZIP export is capped and audited.
- **Regex time budget**: a pattern sent to an MCP tool is matched in a short-lived helper process that is killed after 3 seconds, so a catastrophic pattern cannot hold a server thread (Python cannot interrupt a running match).
- **AI assistant**: each chat turn is limited to 12 tool steps / 5 minutes; tools that change state (remote acquisition, sandbox, QDB, case switch, patching, extraction) only run when the analyst ticks *Allow effectful tools* or clicks the matching action button, so an instruction hidden inside a sample cannot trigger them; provider keys are sent in headers and redacted from every error.
- **SandAcquire agent** (see `tools/sandacquire/README.md`): the desktop UI is loopback-only and protected by a per-run token plus a strict Host check; acquisition accepts device sources only; enrollment requires `https://` and verifies the server chain or pins the leaf.
- **API / MCP clients** obtain a JWT explicitly and send it as a Bearer header:
  ```bash
  TOKEN=$(curl -s http://127.0.0.1:5050/api/auth/login -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"<printed password>","include_token":true}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
  curl -s http://127.0.0.1:5050/api/status -H "Authorization: Bearer $TOKEN"
  ```
- **Environment Variables**:
  - `SANDANALYZE_SESSION_TTL_MINUTES=480` — session lifetime (5–1440 minutes, default 8 hours).
  - `SANDANALYZE_TRUSTED_PROXIES="172.18.0.0/16"` — CIDRs whose `X-Forwarded-For` may be trusted for client IPs (never set when the app is directly reachable).
  - `SANDANALYZE_USERS="alice:pass123:admin,bob:secret:analyst,eve:read:viewer"` — optional additional accounts with static passwords (viewer = read-only, analyst = no upgrade/restart/case deletion). Prefer omitting it and using the per-boot admin account.
  - `SANDANALYZE_ENROLL_TOKEN="SA-STATIC-TOKEN"` — optional static enrollment token for unattended SandAcquire agent onboarding.
  - `SANDANALYZE_TUNNEL_TOKEN` — tunnel token for the named Cloudflare tunnel. Never put it in `.env`: `./cf-tunnel.sh` prompts for it (see On-Demand Cloudflare Tunnel).
  - `SANDANALYZE_THREADS=16` — Gunicorn gthread worker thread count (default `16`). Keep one Gunicorn worker: the session registry is in-memory.
  - `GET /api/health` is the only unauthenticated API route and returns just `{"status":"ok"}` (used by the container healthcheck).
- **Logs, Healthcheck & Stop**:
  ```bash
  docker compose logs -f sandanalyze
  docker inspect --format='{{.State.Health.Status}}' sandanalyze
  docker compose down
  ```

### 6. External MCP Clients (Optional)
Connect external MCP clients (Claude Desktop, Cursor, etc.) via stdio (no HTTP involved):
```bash
python3 -m sandanalyze.mcp_server
```
The HTTP transport `POST http://127.0.0.1:5050/mcp` is JWT-protected like every other endpoint: sign in with `include_token: true` and configure the client to send `Authorization: Bearer <JWT>`.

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
- `sandanalyze/rootfs_overlay.py` — Private, throw-away rootfs copy for every emulation job and debugger session (the shared profiles are only read)
- `sandanalyze/reverseeasy.py` — Native Qiling+ behavioral engine (anti-analysis bypass, API hammering guard, live memory string scan, IOC extractor)
- `sandanalyze/qdb_manager.py` — PTY-backed interactive QDB manager with `.cast` (asciinema v2) and `.log` recording
- `sandanalyze/heuristic_engine.py` — Zero-signature structural, information-theoretic (entropy/zlib/chi-square), modal-byte XOR auto-deobfuscation, Capstone PIC/PEB-walk/headerless-code, and process-graph behavioral heuristic engine
- `sandanalyze/memory_forensics.py` — Pure-Python RAM Forensics 3.0 engine (WinXP/7/10/11, Linux LiME, macOS Darwin, ELF Core, CR3 page-table `PEB.Ldr` `dlllist`, hardware PTE `malfind`, live `procdump`/`dlldump`, `pstree`, `netscan`, `hivescan`, `filescan`)
- `sandanalyze/pe_fingerprint.py` — Pure-Python PE Rich Header (`DanS` XOR + ROL32 validation), ASN.1 DER / PKCS#7 Authenticode X.509 parser, and CTPH Fuzzy Hashing + workspace similarity
- `sandanalyze/mbr_analyzer.py`, `sandanalyze/disk_fs.py`, `sandanalyze/file_carver.py` — Pure-Python MBR/GPT bootkit analyzer (`@0x7C00`), live FAT16/FAT32/NTFS/EXT4 filesystem explorer (with deleted-file recovery), and PhotoRec-style Raw File Carver
- `sandanalyze/win_artifacts.py`, `sandanalyze/unix_artifacts.py`, `sandanalyze/timeline_engine.py` — Pure-Python Windows (`$MFT`, `regf`, `.pf`, `.lnk`, `.evtx`), Linux (`utmp`/`wtmp`/`btmp`, `.journal`) & macOS (`bplist00`, `.DS_Store`, `LC_CODE_SIGNATURE`, `TCC.db`, `QuarantineEventsV2`) parsers + Unified UTC Super Timeline
- `sandanalyze/doc_analyzer.py`, `sandanalyze/firmware_analyzer.py`, `sandanalyze/report_exporter.py`, `sandanalyze/updater.py` — Pure-Python PDF/OOXML/OLE2/EML forensics, Binwalk-style Firmware/IoT scanner, standalone HTML & STIX 2.1 exporter, and background GitHub Auto-Updater
- `sandanalyze/decoder_pipeline.py`, `sandanalyze/pivot_graph.py`, `sandanalyze/yara_generator.py`, `sandanalyze/fast_scan.py` — CyberChef-style chained decoder, Multi-Sample Pivot Graph, Structural YARA generator, and C-speed `mmap`/`bytes.count` accelerator
- `sandanalyze/case_manager.py`, `sandanalyze/auth_rbac.py`, `sandanalyze/safe_io.py`, `sandanalyze/symbol_loader.py` — Isolated Case Workspaces + UTC audit log, multi-user RBAC (`admin`/`analyst`/`viewer`), Zip-Bomb safe I/O, and Volatility 3 ISF / PDB 7.00 dynamic symbol loader
- `tests/test_sandanalyze_core.py`, `static/js/{mnemonics,timeline,workbench_dfir,case_yara}.js` — Automated regression test suite and modular frontend architecture
- `.github/workflows/ci.yml`, `.github/compose.ci.yml`, `tests/docker_smoke.py`, `tests/pe_fixture.py` — GitHub Actions CI: the regression suite, a frontend syntax check, the SandAcquire Go tests, and a Docker job that builds the image, starts it with `docker compose up` on a fresh volume and runs a smoke test (sign-in, Windows and Linux emulation, private rootfs per job, shared rootfs untouched)
- `sandanalyze/ufed_analyzer.py` — Pure-Python Cellebrite UFED mobile forensics engine (`.ufdr`, `.ufd`, `.ufdx`, `.zip`, `report.xml`, embedded SQLite browser, freelist/deleted-record forensics)
- `sandanalyze/pcap_analyzer.py` — Pure-Python PCAP/PCAPNG network forensics engine (DNS/DGA, HTTP, TLS SNI/JA3, TCP stream carving, Follow Stream, beaconing jitter CV, port-scan & exfil asymmetry)
- `sandanalyze/docker_analyzer.py` — Pure-Python Docker (`docker save`) & OCI container image forensics engine (Dockerfile history, whiteout deleted-file recovery, SUID/SGID, ELF/PE/script discovery, high-entropy ENV/history audit)
- `sandanalyze/dotnet_analyzer.py`, `sandanalyze/gorust_analyzer.py`, `sandanalyze/cache.py` — Pure-Python .NET CLR/CIL & Go/Rust analyzers and thread-safe `SingleFlightLRUCache`
- `sandanalyze/mcp_server.py` — Deep MCP JSON-RPC 2.0 server with 65 reverse-engineering & DFIR tools (HTTP + stdio)
- `sandanalyze/ai_agent.py` — Multi-provider SSE-streaming MCP tool-calling agent (`.env`-only credentials, live model discovery)
- `sandanalyze/auth_rbac.py` — Always-on JWT (HS256) authentication, per-boot bootstrap admin, in-memory session registry, sign-in throttling and role checks
- `sandanalyze/bp_auth_cases.py`, `sandanalyze/bp_dfir.py`, `sandanalyze/bp_re_sandbox.py`, `sandanalyze/bp_peers_pcap.py` — Flask blueprints: auth/cases/YARA/updater/background tasks, DFIR engines, static RE/sandbox/QDB/MCP/AI, and SandAcquire peers with the machine-authenticated agent endpoints
- `docker/egress-guard/` — Minimal Alpine + iptables image that owns the shared network namespace and refuses non-public destinations; `docker/app-run.sh` — gunicorn supervisor that restarts the app if that namespace is ever lost
- `cf-tunnel.sh` — On-demand Cloudflare Tunnel launcher (hidden token prompt, ephemeral quick tunnel, status, stop)
- `sandanalyze/task_queue.py` — In-memory background task queue for long-running analyses (`/api/tasks`)
- `sandanalyze/disk_image.py`, `sandanalyze/browser_artifacts.py` — Transparent E01/EWF, QCOW2, VHDX and VMDK disk container reader; Chrome/Edge, Firefox and Safari artifact parser
- `tests/test_sandanalyze_core.py`, `tests/test_dfir_extended.py`, `tests/test_auth_hardening.py` — Automated regression, fuzz and authentication-hardening suites (`python3 -B -m unittest discover -s tests -v`)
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
3. **Missing DLLs / libraries**: Windows emulation needs no step under Docker (the image ships the DLLs and installs them on first start). Outside Docker run `examples/scripts/setup_windows_rootfs.sh` or `dllscollector.bat` (Windows), and `./dylibcollector_macos.sh` (macOS). A Windows job that stops with *"The Windows DLLs bundled with the image are not installed"* points at the container log: read `docker compose logs sandanalyze`, then repeat the install with `docker compose up -d --force-recreate sandanalyze`.
4. **Apple Silicon ARM32 Unicorn crashes**: Run via `docker compose up --build -d` (which runs under `linux/amd64`) if 32-bit ARM NEON emulation hits upstream macOS Unicorn JIT issues.

---

**Powered by [Qiling Framework](https://docs.qiling.io/en/latest), [Capstone](https://www.capstone-engine.org/), & [pefile](https://github.com/erocarrera/pefile)**
