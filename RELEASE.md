# SandAnalyze v2.1.2 Release Notes

**Release Date:** December 2, 2026  
**Tag:** `2.1.2` (previous: `2.1.1`)

SandAnalyze **v2.1.2** introduces the cross-platform **SandAcquire** companion forensic imaging & remote endpoint agent, a pure-Python **PCAP Network Forensics** engine, native **macOS Mach-O Core (`MH_CORE`) & Windows MiniDump (`MDMP`)** memory forensics support, hardware-accelerated AES-256-GCM peering, and major Kibana Discover-style workbench UI upgrades.

---

## Highlights

### 1. SandAcquire Companion Imager & Remote Endpoint Agents (`tools/sandacquire/`)
- **Cross-Platform Disk & Memory Acquisition**: Zero-dependency Go binary built for `windows/amd64`, `windows/arm64`, `darwin/arm64`, `darwin/amd64`, `android/arm64`, and `android/armv7`.
- **Forensic Integrity (ISO/IEC 27037 & NIST SP 800-86)**: Post-write disk re-hash verification (`-verify`, MD5/SHA-1/SHA-256), `0400` read-only evidence locking, bad-sector offset map, `.manifest.json`, `.sha256`, and `.audit.txt` sidecars.
- **TLS 1.2/1.3 + AES-256-GCM Encrypted Peering & Auto-Enrollment**:
  - One-click enrollment tokens (`POST /api/peers/enroll/token` → `-connect <url> -enroll-token <TOKEN>`) with per-agent unique 256-bit keys and TOFU TLS certificate SHA-256 pinning.
  - Reverse-connect outbound agent supporting remote **Device Discovery**, **Live Process Picker Modal** (RSS/PID/Name sort & filter), **Remote Filesystem Browser**, **Local Triage Inspection**, **Remote Disk/Memory Acquisition** with auto-transfer to SandAnalyze `uploads/` and automatic local evidence cleanup after verified upload, plus **Remote Live PCAP Capture** (with `Unlimited` packet mode).
  - **Zero-Dependency C-Speed AES-256-GCM**: Added `ctypes` OpenSSL (`libcrypto` `EVP_aes_256_gcm`) acceleration in `sandanalyze/peer_client.py` (3,000x+ faster than pure-Python fallback) + live byte-accurate transfer progress (`/api/peers/reverse/<agent_id>/upload_progress`).
- **Hardened Direct Peer Mode**: IP/CIDR allowlist (`-peer-allow`), 5-strike brute-force lockout, and idle TTL (`-peer-ttl`).
- **Embedded Desktop UI & Self-Updater**: Matte-dark web UI (`-ui`) and GitHub Release updater.

### 2. Pure-Python PCAP Network Forensics
- Native **PCAP & PCAPNG** parsing with zero external CLI dependencies (`tshark`/`tcpdump` not required on server).
- **7 Interactive Panels**: Capture Snapshot, Behavioral Anomalies (severity filter), TCP/UDP Conversations, DNS Queries & Responses, redesigned **HTTP & TLS** (`TLS/JA3` & `HTTP/1.x` sub-views + 4-KPI strip), Carved Objects, and Packet List.
- **Follow Stream Workbench**: Syntax-colored Reassembled Stream (ASCII Preview), **3-column draggable-splitter reflowing Raw Payload Hex Dump**, and filterable Packet Timeline.
- Integrated into **Cross-Sample Pivot Graph** (shared IPs, domains, JA3 MD5 fingerprints) and **Super Timeline** (full untruncated details & JA3 hashes).

### 3. Memory Forensics & Core Dump Expansion
- Added native detection & RAM Forensics routing for **macOS Mach-O Core Dumps (`MH_CORE`, ARM64/x86_64)**, **ELF Core Dumps (`ET_CORE`)**, and **Windows Process MiniDumps (`MDMP`)**.
- **Click-to-Read / Click-to-Download** for recovered Disk Image FS files (`/api/disk/<file>/view`) and RAM Forensics files (`/api/memforensics/<file>/file`).
- Redesigned **Classified IOCs, Tor .onion, Domains, URLs & IPs** panel with quick type filter pills (`All`, `.onion`, `URLs`, `Domains`, `IPs`), live visible counter, full unwrapped indicators with one-click Copy, recessed RAM Context snippets, and Hex jump links.

### 4. Workbench UI/UX & Platform Enhancements
- **Resizable Left Sidebar** (`Case Workspace / Binaries / Jobs`) with `localStorage` width persistence and double-click reset.
- **PE Rich Header (`DanS` Toolchain Fingerprint)** redesigned across Summary & Signatures with proportional object-count bars and click-to-copy MD5.
- **CTPH Fuzzy Compare** live progress indicator & redesigned **GitHub Update Manager** modal with non-git **ZipSlip-safe GitHub Zipball Updater** fallback for Docker/Release installs.
- **70 MCP Tools** (added `pcap_analyze`, `peer_list`, `peer_devices`, `peer_fs_inspect`, `peer_acquire`).
- **Docker & CI/CD**: Persistent volume mounts in `docker-compose.yml` (`uploads/`, `reports/`, `sessions/`, `cases/`, `annotations/`, `symbols/`), updated `Dockerfile` & `README.md`, CI test workflow (`.github/workflows/ci.yml`), and automated 6-platform SandAcquire release asset workflow (`.github/workflows/release.yml`).

---

## Verification
- Python Core & API Unit Tests (`tests/test_sandanalyze_core.py`): **15/15 passing**
- Go SandAcquire Unit Tests (`tools/sandacquire/sandacquire_test.go`): **3/3 passing**
- Cross-platform Go builds verified (`darwin/arm64`, `linux/amd64`, `windows/amd64`)
