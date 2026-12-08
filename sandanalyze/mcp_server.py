"""SandAnalyze MCP (Model Context Protocol) JSON-RPC 2.0 Server.

Exposes deep static & dynamic binary analysis capabilities as standard MCP tools:
  - Deep PE / ELF / Mach-O / Android APK (Multi-DEX) header & structure inspection
  - Arbitrary hex reading, byte/ASCII/UTF-16LE binary search, regex string search
  - Multi-architecture disassembly (x86/x64/ARM/ARM64/MIPS/PowerPC/RISC-V/SPARC)
  - Control Flow Graph (CFG), Global Call Graph, Cross-References (Xrefs)
  - Multi-architecture Pseudo-C / Pseudo-Java Decompiler & APK -> Java Project
  - Address conversion (File Offset <-> RVA <-> VA), Entropy/Histogram, Memory Map
  - Binary Diff, Hex/NOP Patching, UPX Unpack & Payload Carving, Artifact Extraction
  - Persistent Analyst Annotations (Notes, Function Renames, Bookmarks)
  - YARA scanning, Sandbox emulation (ReverseEasy / Qiling), and QDB debugging

Served both over HTTP (`POST /mcp`) and stdio (`python3 -m sandanalyze.mcp_server`).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from typing import Any

from sandanalyze import __version__
from sandanalyze.apk_decompiler import decompile_apk_project
from sandanalyze.cfg import analyze_cfg
from sandanalyze.decompiler import decompile_function
from sandanalyze.engine import SandboxManager
from sandanalyze.inspector import (
    disassemble_bytes,
    extract_artifact,
    inspect_binary,
    read_hex_slice,
    search_binary,
)
from sandanalyze.qdb_manager import QdbManager
from sandanalyze.re_tools import (
    AnnotationsStore,
    analyze_xrefs,
    build_call_graph,
    diff_binaries,
    patch_binary,
    unpack_or_carve,
)
from sandanalyze.yara_engine import YaraManager

ALL_ARCHS = ["x86", "x86_64", "arm", "arm64", "mips", "mips64", "powerpc", "riscv32", "riscv64", "sparc"]

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_binaries",
        "description": "List all uploaded binary files available for analysis in SandAnalyze.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "get_environment",
        "description": "Get SandAnalyze runtime environment status: installed engines (Qiling, ReverseEasy, Capstone, pefile, YARA), rootfs availability, and supported sandbox profiles.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "inspect_binary",
        "description": "Deep static inspection of PE, ELF, Mach-O, Android APK/DEX, or raw binaries. Use `detail` to drill into exact low-level structures without truncating data.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "detail": {
                    "type": "string",
                    "enum": [
                        "summary",
                        "headers",
                        "sections",
                        "imports",
                        "exports",
                        "signatures",
                        "mitigations",
                        "entropy",
                        "memmap",
                        "resources",
                        "tls",
                        "exceptions",
                        "elf",
                        "macho",
                        "apk",
                        "dotnet",
                        "gorust",
                        "full",
                    ],
                    "description": "Which structural layer to return (default: summary).",
                },
                "include_strings": {"type": "boolean", "description": "Include top strings in summary mode (default true)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "read_hex",
        "description": "Read raw bytes and formatted hex+ASCII dump from any file offset and length.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "offset": {"type": "string", "description": "File offset (hex like '0x1000' or decimal, default '0')"},
                "length": {"type": "integer", "description": "Bytes to read (1 to 8192, default 512)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "search_binary",
        "description": "Search raw binary bytes for an ASCII string, UTF-16LE string, or hex byte sequence (e.g. '4d 5a 90 00').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "query": {"type": "string", "description": "Pattern to search for"},
                "mode": {"type": "string", "enum": ["ascii", "utf16", "hex"], "description": "Search mode (default ascii)"},
                "max_hits": {"type": "integer", "description": "Maximum matches to return (default 100)"},
            },
            "required": ["filename", "query"],
        },
    },
    {
        "name": "search_strings",
        "description": "Search and filter extracted ASCII & UTF-16LE strings by substring or regular expression.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "query": {"type": "string", "description": "Substring or regex pattern (optional; empty returns top strings)"},
                "regex": {"type": "boolean", "description": "Treat query as regex (default false)"},
                "min_len": {"type": "integer", "description": "Minimum string length (default 4)"},
                "limit": {"type": "integer", "description": "Maximum strings to return (default 120)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "disassemble_range",
        "description": "Disassemble raw bytes starting from any file offset (or PE virtual address) using the binary's architecture or an explicit CPU architecture.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "offset": {"type": "string", "description": "File offset (hex or decimal, e.g. '0x1000')"},
                "va": {"type": "string", "description": "Optional virtual address (auto-mapped to file offset via sections)"},
                "size": {"type": "integer", "description": "Bytes to decode (default 256, max 4096)"},
                "max_instructions": {"type": "integer", "description": "Max instructions to return (default 80)"},
                "arch": {"type": "string", "enum": ["auto", *ALL_ARCHS], "description": "CPU architecture (default auto)"},
                "endian": {"type": "string", "enum": ["auto", "little", "big"], "description": "Byte order (default auto)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "disassemble_shellcode",
        "description": "Disassemble raw hex-encoded shellcode bytes across all supported CPU architectures.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hex": {"type": "string", "description": "Hex-encoded machine code bytes"},
                "arch": {"type": "string", "enum": ALL_ARCHS, "description": "Target CPU architecture (default x86_64)"},
                "endian": {"type": "string", "enum": ["little", "big"], "description": "Byte order (default little; PowerPC defaults big)"},
                "base_addr": {"type": "string", "description": "Optional base address (default 0x10000)"},
            },
            "required": ["hex"],
        },
    },
    {
        "name": "get_cfg",
        "description": "Extract discovered functions and Control Flow Graph (basic blocks, instructions, and true/false/jump edges) for native binaries or Android Dalvik/APK methods.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "address": {"type": "string", "description": "Optional hex function address (e.g. 0x401180)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "get_call_graph",
        "description": "Build the Global Call Graph showing all discovered functions and caller -> callee relationships (with in-degree / out-degree).",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Uploaded binary filename"}},
            "required": ["filename"],
        },
    },
    {
        "name": "decompile_function",
        "description": "Decompile a function (or entry point) into structured Pseudo-C or Pseudo-Java code across x86/x64/ARM/ARM64/MIPS/PowerPC/RISC-V/SPARC and Dalvik/Smali.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "address": {"type": "string", "description": "Optional hex function address"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "get_xrefs",
        "description": "Compute cross-references (API calls, string references, and function calls) across the binary, optionally filtered by query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "query": {"type": "string", "description": "Optional filter matching target symbol, string, function name, or address"},
                "limit": {"type": "integer", "description": "Max xrefs to return (default 120)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "convert_address",
        "description": "Convert between File Offset, RVA, and Virtual Address (VA) for a binary and identify the containing section and permissions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "kind": {"type": "string", "enum": ["offset", "rva", "va"], "description": "Input address type"},
                "value": {"type": "string", "description": "Address value (hex like '0x1000' or decimal)"},
            },
            "required": ["filename", "kind", "value"],
        },
    },
    {
        "name": "get_entropy_profile",
        "description": "Get detailed 128-block Shannon entropy profile, per-section entropy, byte frequency histogram, and packing/encryption assessment.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Uploaded binary filename"}},
            "required": ["filename"],
        },
    },
    {
        "name": "get_memory_map",
        "description": "Get the virtual memory layout (VA start/end, RVA, virtual vs raw size, permissions, and RWX detection) of a binary.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Uploaded binary filename"}},
            "required": ["filename"],
        },
    },
    {
        "name": "diff_binaries",
        "description": "Compare two uploaded binaries: hashes, sizes, section entropy/size changes, added/removed imports, and string differences.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_a": {"type": "string", "description": "First binary filename"},
                "file_b": {"type": "string", "description": "Second binary filename"},
            },
            "required": ["file_a", "file_b"],
        },
    },
    {
        "name": "patch_binary",
        "description": "Apply raw hex or NOP (0x90) patches at file offsets and save a new patched binary copy into uploads/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Source binary filename"},
                "patches": {
                    "type": "array",
                    "description": "List of patch objects: {offset: '0x1040', hex: '90 90'} or {offset: '0x1040', nop_count: 4}",
                    "items": {"type": "object"},
                },
                "out_filename": {"type": "string", "description": "Optional output filename"},
            },
            "required": ["filename", "patches"],
        },
    },
    {
        "name": "unpack_or_carve",
        "description": "Attempt UPX unpacking ('upx') or carve embedded PE/ZIP payloads ('carve') from a binary and save extracted files to uploads/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "action": {"type": "string", "enum": ["upx", "carve"], "description": "Action to perform (default carve)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "extract_artifact",
        "description": "Extract an embedded PE resource, overlay, or APK archive entry by kind and index (optionally saving it to uploads/ for further analysis).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "kind": {"type": "string", "description": "Artifact kind from inspect_binary(detail='resources'), e.g. 'resource', 'overlay', 'apk_entry'"},
                "index": {"type": "integer", "description": "Artifact index (default 0)"},
                "save_to_uploads": {"type": "boolean", "description": "Save extracted artifact into uploads/ (default false)"},
            },
            "required": ["filename", "kind"],
        },
    },
    {
        "name": "analyze_memory_image",
        "description": "Volatility-style RAM / memory image forensics (Windows crash dump PAGEDUMP/PAGEDU64, Linux LiME, ELF core, VMware .vmem, .raw/.mem). Runs psscan, malfind (in-memory PE/ELF carving), netscan (sockets, URLs, IPs, domains, TcpE/TcpL/UdpA pool tags), cmdline, hivescan (regf), and secret/alert extraction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded RAM dump filename (e.g. 'memory.raw', 'crash.dmp', 'ram.vmem', 'dump.lime')"},
                "max_scan_mb": {"type": "integer", "description": "Maximum megabytes to scan (default 64)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "inspect_memory_process",
        "description": "Deep Volatility-style inspection of a single process inside a RAM image by offset or name: returns PID, PPID, CreateTime, parent/children, related files, command lines, local EPROCESS memory strings, and hex dump.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded RAM dump filename"},
                "offset": {"type": "string", "description": "Optional hex offset of the process EPROCESS (e.g. '0x112db608')"},
                "name": {"type": "string", "description": "Optional process name (e.g. '@WanaDecryptor@.exe', 'tasksche.exe', 'lsass.exe')"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "browse_memory_files",
        "description": "Browse and filter in-memory recovered files and directory trees (filescan) from a RAM image.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded RAM dump filename"},
                "query": {"type": "string", "description": "Optional substring/folder/extension filter (e.g. 'Desktop', '.exe', 'donny')"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_patternless_heuristics",
        "description": "Pattern-free, signature-less structural, information-theoretic (entropy/chi-square/zlib), modal-byte XOR auto-deobfuscation, Capstone PIC/PEB-walk/direct-syscall/API-hashing, headerless shellcode page detection, and process-graph behavioral anomaly analysis for ANY binary or RAM image.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary or RAM dump filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "inspect_memory_module",
        "description": "Deeply inspect a single carved in-memory PE/ELF/Mach-O module or kernel driver (name, PDB, PE sections, subsystem, entry point, local memory strings, raw header hex) by index, offset, or name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded RAM dump filename"},
                "index": {"type": "integer", "description": "Optional module index from analyze_memory_image().modules"},
                "offset": {"type": "string", "description": "Optional hex RAM offset (e.g. '0x4d7000')"},
                "name": {"type": "string", "description": "Optional module or driver name (e.g. 'ntoskrnl.exe', 'tcpip.sys')"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_document_file",
        "description": "Analyze PDF (object/stream graph, FlateDecode, /JavaScript, /OpenAction, embedded files), Office OOXML/OLE2 (VBA macros, external template injection, embedded OLE objects), and RFC 5322 Email (.eml Received hops, SPF/DKIM/DMARC, attachments).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded PDF, DOCX/XLSX/PPTX, OLE2, or EML filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_firmware_image",
        "description": "Binwalk-style pure-Python firmware/IoT image scanner: discovers embedded SquashFS, U-Boot uImage, DTB, CPIO, Gzip/XZ/Zstd/Bzip2 streams, and ELF binaries with entropy windows.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded firmware/IoT binary filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "extract_firmware_section",
        "description": "Carve and extract a discovered firmware section (SquashFS, ELF, Gzip, U-Boot, etc.) into uploads/ for inspection or Qiling ARM/MIPS emulation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded firmware filename"},
                "index": {"type": "integer", "description": "Section index from analyze_firmware_image().sections"},
                "save_to_uploads": {"type": "boolean", "description": "Save into uploads/ (default true)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "export_case_report",
        "description": "Export a DFIR Case Report as a STIX 2.1 JSON CTI Bundle or standalone HTML report metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded sample filename"},
                "format": {"type": "string", "enum": ["stix", "html"], "description": "Export format ('stix' or 'html', default 'stix')"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_windows_artifact",
        "description": "Parse standalone Windows DFIR artifacts: Registry Hive (`regf` nk/vk key-value tree), NTFS `$MFT` (deleted files, ADS, mathematical timestomping detection), Windows Prefetch (`.pf`), Shortcut (`.lnk`), and Event Log (`.evtx`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded Windows artifact filename (regf hive, $MFT, .pf, .lnk, .evtx)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "inspect_registry_hive",
        "description": "Browse and filter keys/values inside a standalone Windows Registry Hive (`regf`) file by optional path/key/value substring.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded regf registry hive filename"},
                "query": {"type": "string", "description": "Optional substring filter on key path or value"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "build_super_timeline",
        "description": "Build a unified chronological UTC Super Timeline (Plaso/Timesketch-style) across RAM, PCAP, UFED, Docker, and Windows artifacts for a single file or all uploaded samples.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Optional single filename (omit to merge timeline across workspace samples)"},
                "limit": {"type": "integer", "description": "Maximum events to return (default 400)"},
            },
        },
    },
    {
        "name": "analyze_mbr_disk",
        "description": "Parse a 512-byte Master Boot Record (MBR) or MBR/GPT disk image: disk signature, 4 primary MBR partition entries (boot flag, CHS C/H/S, type, LBA start/end, sectors, VBR filesystem), protective MBR -> full EFI GPT header & partitions, 16-bit x86 real-mode boot code disassembly @ 0x7C00, and structural bootkit/partition anomalies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded MBR sector or raw disk image filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_docker_image",
        "description": "Analyze a Docker (`docker save`) or OCI container image archive: config/Env/Entrypoint/Cmd/User, Dockerfile build history, layer-by-layer filesystem diff, deleted/whiteout files still recoverable from earlier layers, SUID/SGID binaries, ELF/PE/Mach-O executables, and high-entropy leaked ENV/history tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded Docker/OCI image archive filename (.tar, .tar.gz, .tgz)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "extract_docker_file",
        "description": "Extract any file (including a deleted/whiteout file from an earlier layer) out of a Docker/OCI image archive into uploads/ for deep inspection, disassembly, or decompilation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded Docker/OCI image archive filename"},
                "layer_path": {"type": "string", "description": "Layer tar path inside the archive (from analyze_docker_image)"},
                "member": {"type": "string", "description": "File member path inside that layer tar"},
                "save_to_uploads": {"type": "boolean", "description": "Save extracted file into uploads/ (default true)"},
            },
            "required": ["filename", "layer_path", "member"],
        },
    },
    {
        "name": "analyze_pcap_capture",
        "description": "Analyze a PCAP or PCAPNG network capture: TCP/UDP flows, DNS queries (with mathematical DGA/tunneling scoring), HTTP transactions, TLS ClientHello SNI & JA3 fingerprints, carved transferred PE/ELF/ZIP/PDF objects, and pattern-free behavioral anomalies (periodic C2 beaconing jitter CV, port-scan sweeps, exfiltration asymmetry, high-entropy non-TLS streams).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded PCAP/PCAPNG filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "inspect_pcap_flow",
        "description": "Follow and reassemble a single TCP/UDP stream from a PCAP/PCAPNG capture (returns ASCII preview, hex dump, entropy, and packet timeline).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded PCAP/PCAPNG filename"},
                "flow_id": {"type": "string", "description": "Flow ID from analyze_pcap_capture().flows (e.g. 'TCP:10.0.0.1:443-192.168.1.5:51234')"},
            },
            "required": ["filename", "flow_id"],
        },
    },
    {
        "name": "analyze_ufed_image",
        "description": "Analyze a Cellebrite UFED mobile forensics report or extraction (.ufdr, .ufd, .ufdx, .zip): device IMEI/ICCID/OS/case metadata, SMS/WhatsApp/chat messages, call logs, contacts, GPS locations, web history, installed apps, accounts, Wi-Fi networks, embedded SQLite databases, and unified timeline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded Cellebrite UFED filename (.ufdr, .ufd, .ufdx, .zip)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "inspect_ufed_sqlite",
        "description": "Inspect tables and query rows from an embedded SQLite database inside a Cellebrite UFED (.ufdr/.zip) extraction.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded UFED archive filename"},
                "member": {"type": "string", "description": "Path of the SQLite database inside the UFED archive"},
                "table": {"type": "string", "description": "Optional table name to query (defaults to first table)"},
                "limit": {"type": "integer", "description": "Maximum rows to return (default 100, max 300)"},
            },
            "required": ["filename", "member"],
        },
    },
    {
        "name": "extract_memory_module",
        "description": "Carve and extract an in-memory PE or ELF module discovered by analyze_memory_image(malfind) into uploads/ so it can be inspected, disassembled, or decompiled.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded RAM dump filename"},
                "index": {"type": "integer", "description": "Module index from analyze_memory_image().modules (default 0)"},
                "save_to_uploads": {"type": "boolean", "description": "Save carved module into uploads/ (default true)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "decompile_apk_java",
        "description": "Decompile an Android APK/DEX into a Java project structure with decoded AndroidManifest.xml (AXML). Pass `file_path` to read the full Java/XML source of a specific file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded APK or DEX filename"},
                "file_path": {"type": "string", "description": "Optional path inside the decompiled Java project (e.g. 'AndroidManifest.xml' or 'sources/com/app/MainActivity.java')"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "get_annotations",
        "description": "Read persistent analyst notes, custom function renames, and address bookmarks for a binary.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Uploaded binary filename"}},
            "required": ["filename"],
        },
    },
    {
        "name": "set_annotations",
        "description": "Update persistent analyst notes, function renames ({'0x401000': 'decrypt_cfg'}), or address bookmarks for a binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "notes": {"type": "string", "description": "Optional full notes text"},
                "renames": {"type": "object", "description": "Optional map of hex address -> custom function name"},
                "bookmarks": {"type": "array", "description": "Optional list of {address, label} bookmark objects", "items": {"type": "object"}},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "yara_list_rules",
        "description": "List all available YARA rule files in the yara/ directory.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "yara_scan",
        "description": "Scan an uploaded binary against all YARA rules in the yara/ directory.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Uploaded binary filename"}},
            "required": ["filename"],
        },
    },
    {
        "name": "run_sandbox",
        "description": "Run a binary in ReverseEasy (behavioral Qiling+ mode) or standard Qiling sandbox across Windows, Linux (x86/x64/ARM/ARM64/MIPS/PowerPC/RISC-V), Android, iOS, macOS, or FreeBSD.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "mode": {
                    "type": "string",
                    "description": "Profile id (e.g. reverseeasy_pe, windows_sandbox, linux_x86_64, linux_arm64, linux_mipsel, linux_powerpc, linux_riscv64, android_arm64, macos_x86_64)",
                },
                "arch": {"type": "string", "description": "Optional architecture override (auto, x86_64, x86, arm64, arm, mips, powerpc, riscv64, riscv32)"},
                "timeout": {"type": "integer", "description": "Timeout in ms (default 5000)"},
            },
            "required": ["filename", "mode"],
        },
    },
    {
        "name": "get_job_report",
        "description": "Get console output and structured behavioral report (API calls, file/registry/network activity, processes, alerts, IOCs, memory maps) for a sandbox job.",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string", "description": "Sandbox job ID"}},
            "required": ["job_id"],
        },
    },
    {
        "name": "list_jobs",
        "description": "List recent sandbox emulation jobs and their status.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "qdb_start_session",
        "description": "Start an interactive QDB debugger session (recorded to .cast and .log) for native binaries or pure Dalvik APKs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Uploaded binary filename"},
                "mode": {"type": "string", "description": "Qiling profile (e.g. windows_sandbox, linux_x86_64, linux_arm64, android_arm)"},
                "arch": {"type": "string", "description": "auto, x86_64, x86, arm64, arm, mips, powerpc, riscv64, riscv32"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "qdb_send_command",
        "description": "Send an interactive command to a running QDB session (native: r, s, n, c, m, dis, b 0x...; Dalvik APK: methods, dis <idx>, decompile <idx>, strings, classes, s, n, c, r) and return terminal output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Active QDB session ID"},
                "command": {"type": "string", "description": "QDB command string"},
                "wait_ms": {"type": "integer", "description": "Milliseconds to wait for output (default 600)"},
            },
            "required": ["session_id", "command"],
        },
    },
    {
        "name": "qdb_get_output",
        "description": "Read the current status and terminal output of a QDB session.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string", "description": "QDB session ID"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "qdb_list_sessions",
        "description": "List all active and historical QDB sessions.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "qdb_stop_session",
        "description": "Stop an active QDB debugger session.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string", "description": "QDB session ID"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "dump_memory_process_pe",
        "description": "RAM Forensics 3.0 live `procdump` / `dlldump`: reconstruct a running PE executable or DLL directly from a process's CR3 virtual address space and save it into uploads/ for static/CFG analysis.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Memory image filename"},
                "name": {"type": "string", "description": "Target process name (e.g. explorer.exe)"},
                "offset": {"type": "string", "description": "Optional EPROCESS physical offset (hex)"},
                "base_va": {"type": "string", "description": "Optional DLL or unbacked PE virtual address (hex) for dlldump/malfind dump"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "browse_disk_partition",
        "description": "Browse a FAT16/FAT32, NTFS, or EXT2/3/4 filesystem inside a raw disk image at a given byte offset (including deleted files).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Disk image filename"},
                "offset": {"type": "string", "description": "Partition start byte offset (int or hex, default 0)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "extract_disk_file",
        "description": "Extract a regular or deleted file from a FAT16/FAT32, NTFS, or EXT2/3/4 disk image partition into uploads/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Disk image filename"},
                "offset": {"type": "string", "description": "Partition start byte offset (int or hex, default 0)"},
                "file_id": {"type": "string", "description": "File ID returned by browse_disk_partition"},
            },
            "required": ["filename", "file_id"],
        },
    },
    {
        "name": "analyze_unix_artifact",
        "description": "Parse Linux (utmp/wtmp/btmp binary logins, systemd .journal) and macOS (bplist00 LaunchAgents, .DS_Store, Mach-O LC_CODE_SIGNATURE/Entitlements, TCC.db, QuarantineEventsV2) forensic artifacts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Artifact filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_pe_fingerprint",
        "description": "Compute PE Rich Header (DanS XOR decryption & ROL32 checksum validation), pure-Python ASN.1 DER Authenticode X.509 certificate chain, CTPH Fuzzy Hash, and workspace similarity matches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Binary filename"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "carve_raw_files",
        "description": "PhotoRec-style structural raw file carving (PE, ELF, PDF, ZIP, SQLite, regf, EVTX, PNG, JPEG) on raw disk images, RAM dumps, or firmware blobs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Disk/RAM/binary filename"},
                "max_mb": {"type": "integer", "description": "Max MB to scan (default 128)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "extract_carved_file",
        "description": "Extract a carved file at (offset, size) from a raw disk/RAM image into uploads/ for deep inspection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Source image filename"},
                "offset": {"type": "string", "description": "Start byte offset (hex or int)"},
                "size": {"type": "integer", "description": "Carved file size in bytes"},
                "suggested_name": {"type": "string", "description": "Output filename"},
            },
            "required": ["filename", "offset", "size"],
        },
    },
    {
        "name": "run_decoder_pipeline",
        "description": "CyberChef-style chained data decoder (from_hex, from_base64, from_base32, xor, rc4, zlib_decompress, gzip_decompress, rot13, reverse_bytes, swap_endian16/32) with per-step entropy and magic-byte detection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "data": {"type": "string", "description": "Input data (text or hex)"},
                "input_mode": {"type": "string", "description": "text | hex | base64 (default text)"},
                "steps": {"type": "array", "description": "Ordered list of {op, arg} steps"},
                "save_as": {"type": "string", "description": "Optional filename to save decoded bytes into uploads/"},
            },
            "required": ["data", "steps"],
        },
    },
    {
        "name": "build_pivot_graph",
        "description": "Build a multi-sample case entity correlation / pivot graph linking samples across uploads/ and exefiles/ by shared IPs, domains, PE Rich MD5, Imphash, and CTPH fuzzy similarity.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "generate_structural_yara",
        "description": "Generate a relocation-safe structural YARA rule (wildcarded Capstone opcodes + magic/filesize/imphash/Rich MD5 invariants) from any inspected binary and optionally save to yara/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Binary filename"},
                "rule_name": {"type": "string", "description": "Optional custom YARA rule name"},
                "save": {"type": "boolean", "description": "If true, save directly to yara/"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "detect_crypto_constants",
        "description": "Detect cryptographic algorithms embedded in any file by their structural constants: AES S-box, SHA-1/256/512 and MD5 words, CRC polynomials, TEA delta, ChaCha/Salsa sigma, DES tables, Base64 alphabets. Every match carries its file offset, virtual address, section and confidence. Table-less implementations (AES-NI, computed CRC) carry no constant.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Binary, dump or any other uploaded file"},
                "max_mb": {"type": "integer", "description": "Max MB to scan from the start of the file (default 256, max 1024)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "fingerprint_libraries",
        "description": "Identify statically-linked libraries and their exact versions from version banners in the strings (OpenSSL/BoringSSL/LibreSSL, zlib, libcurl, SQLite, Boost, Qt, Go, ...), so known CVEs of the pinned version can be checked.",
        "inputSchema": {"type": "object", "properties": {"filename": {"type": "string", "description": "Binary filename"}}, "required": ["filename"]},
    },
    {
        "name": "detect_ssl_pinning",
        "description": "Detect TLS certificate pinning from structure, not from framework names alone: verification entry points among the imports (with the functions that call them), trust-manager symbols defined in the binary, embedded pin material (OkHttp sha256/ pins, PEM certificates, HPKP pin-sha256) and TLS-adjacent strings. Returns a confidence-backed verdict (high/medium/low/none), the evidence with addresses, hook/patch targets and interception notes per framework. Works on PE, ELF, Mach-O and APK.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Binary, APK or DEX filename"},
                "with_callers": {"type": "boolean", "description": "Resolve the functions that call verification imports (PE only; default true)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_capabilities",
        "description": "Map imported Windows/POSIX APIs to malware capabilities with severity and MITRE ATT&CK technique (process injection, code injection, memory/process/registry/file/network/crypto/anti-analysis), list anti-debugging APIs and (x86/x64) anti-debug instructions such as rdtsc, sidt/sgdt or int 2d in the code, each with the calling functions. With `job_id` instead of `filename`, maps the API calls a sandbox job actually observed. An import shows what the binary can do, not what it did.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Binary filename (omit when job_id is given)"},
                "job_id": {"type": "string", "description": "Sandbox job whose report is mapped (omit when filename is given)"},
                "with_callers": {"type": "boolean", "description": "Resolve calling functions for imports (PE only; default true)"},
                "scan_code": {"type": "boolean", "description": "Disassemble x86/x64 code for anti-debug instructions (default true)"},
            },
            "required": [],
        },
    },
    {
        "name": "audit_dangerous_calls",
        "description": "Vulnerability triage of a native binary: imported functions that are classic bug sinks (strcpy/sprintf/gets/memcpy, the printf format-string family, system/exec, free) and taint sources (read/recv, getenv, file/path input), each with the functions that call it. Static hint only: it cannot tell whether the argument reaching a sink is bounded.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Binary filename"},
                "with_callers": {"type": "boolean", "description": "Resolve calling functions for imports (PE only; default true)"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "analyze_ios_app",
        "description": "Static analysis of an iOS app (IPA or zipped .app) or of a bare iOS Mach-O: bundle identity and version, declared permissions (NS*UsageDescription), background modes, URL schemes, App Transport Security exceptions, entitlements signed into the executable, provisioning profile (development / ad hoc / enterprise / App Store, team, expiry), code signature, embedded frameworks and extensions, privacy manifest, binary hardening (PIE, stack canary, ARC, FairPlay encryption), jailbreak / simulator / debugger checks with addresses, TLS pinning and embedded URLs. iOS cannot be emulated here, so this is the iOS analysis.",
        "inputSchema": {"type": "object", "properties": {"filename": {"type": "string", "description": ".ipa, zipped .app or iOS Mach-O filename"}}, "required": ["filename"]},
    },
    {
        "name": "manage_cases",
        "description": "List, create, or switch isolated DFIR Case Workspaces (`cases/<id>/`) with per-case audit logs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "list | create | select | audit (default list)"},
                "name": {"type": "string", "description": "Case name or ID (for create/select)"},
                "description": {"type": "string", "description": "Optional case description (for create)"},
            },
            "required": [],
        },
    },
    {
        "name": "get_case_audit_log",
        "description": "Retrieve the UTC audit trail (`audit.jsonl`) for the active or specified DFIR Case Workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"case_id": {"type": "string", "description": "Optional case ID (default active)"}},
            "required": [],
        },
    },
    {
        "name": "load_symbol_profile",
        "description": "Parse a Volatility 3 ISF JSON (`.json`/`.json.gz`) or Microsoft PDB 7.00 (`.pdb`) symbol profile to extract dynamic kernel `_EPROCESS` / `_PEB` offsets and symbol metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "Symbol file in uploads/ or symbols/"}},
            "required": ["filename"],
        },
    },
    {
        "name": "pcap_analyze",
        "description": "Analyze a PCAP or PCAPNG network capture (pure Python): extracts TCP/UDP flows, TLS ClientHello/ServerHello SNI + JA3/JA4/JA4S fingerprints, DNS queries/DGA, HTTP, SMB2/SMB3 shares & file carving, NTLMSSP/Kerberos v5 auth, and mathematical C2 beaconing.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "description": "PCAP/PCAPNG file in uploads/ or exefiles/"}},
            "required": ["filename"],
        },
    },
    {
        "name": "decrypt_pcap_tls",
        "description": "Analyze a PCAP/PCAPNG capture with NSS SSLKEYLOGFILE secrets to decrypt TLS 1.3 application data records and inspect plaintext payloads.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "PCAP/PCAPNG file in uploads/ or exefiles/"},
                "keylog": {"type": "string", "description": "NSS SSLKEYLOGFILE text (CLIENT_TRAFFIC_SECRET_0 / SERVER_TRAFFIC_SECRET_0 / CLIENT_RANDOM lines)"},
            },
            "required": ["filename", "keylog"],
        },
    },
    {
        "name": "analyze_browser_artifact",
        "description": "Parse Chrome/Edge (History, Cookies, Login Data), Firefox (places.sqlite, cookies.sqlite, formhistory.sqlite), Safari (History.db), or browser extension manifest.json artifacts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Browser SQLite DB or manifest.json file in uploads/ or exefiles/"},
            },
            "required": ["filename"],
        },
    },
    {
        "name": "peer_list",
        "description": "List all paired SandAcquire remote endpoints (TLS 1.2/1.3 + AES-256-GCM) registered in SandAnalyze.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "peer_devices",
        "description": "Query a paired SandAcquire endpoint over TLS + AES-256-GCM for available disks, partitions, and memory sources.",
        "inputSchema": {
            "type": "object",
            "properties": {"peer_id": {"type": "string", "description": "Paired endpoint ID from peer_list"}},
            "required": ["peer_id"],
        },
    },
    {
        "name": "peer_fs_inspect",
        "description": "Run local forensic triage (magic, SHA-256, MD5, Shannon entropy, header hex) on a file directly on a paired remote SandAcquire endpoint without transferring the full file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "peer_id": {"type": "string", "description": "Paired endpoint ID from peer_list"},
                "path": {"type": "string", "description": "Absolute remote file path on the endpoint"},
            },
            "required": ["peer_id", "path"],
        },
    },
    {
        "name": "peer_acquire",
        "description": "Trigger remote forensic disk or memory acquisition on a paired SandAcquire endpoint over TLS + AES-256-GCM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "peer_id": {"type": "string", "description": "Paired endpoint ID from peer_list"},
                "mode": {"type": "string", "description": "disk | mem | both"},
                "source": {"type": "string", "description": "Remote device path or pid:<PID> or auto"},
                "out_path": {"type": "string", "description": "Optional remote output path on endpoint"},
                "max_mb": {"type": "integer", "description": "Optional size cap in MB (0 = full)"},
            },
            "required": ["peer_id", "mode"],
        },
    },
]


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


_NESTED_QUANTIFIER_RE = re.compile(r"\((?:\\.|[^()\\])*[+*}?]\)\s*[+*{]")
_MAX_REGEX_LENGTH = 200
_MAX_REGEX_STRING_LENGTH = 512
_REGEX_TIME_BUDGET_S = 3.0


# Runs in its own short-lived process: the pattern and the strings arrive on argv / stdin, the
# matching strings leave on stdout. Only the standard library is used, whatever the server imports.
_REGEX_HELPER = """import json, re, sys
rx = re.compile(sys.argv[1], int(sys.argv[2]))
json.dump([text for text in json.load(sys.stdin) if rx.search(text)], sys.stdout)
"""


def _regex_filter(rx: "re.Pattern[str]", strings: list[str], budget_s: float | None = None) -> list[str]:
    """Apply a client-supplied regex under a wall-clock budget that also holds for a single search.

    The `re` engine cannot be interrupted: one catastrophically backtracking pattern kept a server
    thread for as long as the search took, because the budget could only be checked between searches.
    So the whole search runs in a helper process that is killed once the budget is spent.
    """
    candidates = [text for text in strings if len(text) <= _MAX_REGEX_STRING_LENGTH]
    try:
        run = subprocess.run(
            [sys.executable, "-I", "-c", _REGEX_HELPER, rx.pattern, str(rx.flags)],
            input=json.dumps(candidates).encode("utf-8"),
            capture_output=True,
            timeout=_REGEX_TIME_BUDGET_S if budget_s is None else budget_s,
        )
    except subprocess.TimeoutExpired:
        raise ValueError("Regex search exceeded its time budget; use a more specific pattern") from None
    except OSError as exc:
        raise ValueError(f"Regex search could not be started: {exc}") from None
    if run.returncode != 0:
        raise ValueError("Regex search failed in its helper process")
    return json.loads(run.stdout)


_HOME_RE = re.compile(r"(?i)(?:/Users/|/home/|/var/folders/|/private/var/folders/|/tmp/)[^\s'\"]*")


def _public_error(exc: BaseException, root: str) -> str:
    """Error text for MCP clients: local absolute paths are trimmed, the cause is kept."""
    text = f"{type(exc).__name__}: {exc}"
    for prefix in (root + os.sep, os.path.abspath(root) + os.sep):
        text = text.replace(prefix, "")
    text = _HOME_RE.sub("<path>", text)
    return text[:500]


def _parse_int(val: Any, default: int = 0) -> int:
    if val is None or val == "":
        return default
    if isinstance(val, int):
        return val
    return int(str(val).strip(), 0)


def _va_to_file_offset(rep: dict[str, Any], va: int) -> int | None:
    image_base = _parse_int(rep.get("image_base"), 0)
    for sec in rep.get("sections", []):
        vaddr = _parse_int(sec.get("virtual_address"), 0)
        vsize = max(_parse_int(sec.get("virtual_size"), 0), _parse_int(sec.get("raw_size"), 0))
        raw_off = _parse_int(sec.get("raw_offset"), 0)
        sec_va = vaddr if (image_base and vaddr >= image_base) else (image_base + vaddr)
        if sec_va <= va < sec_va + vsize:
            return raw_off + (va - sec_va)
    return None


class SandAnalyzeMCP:
    """In-process & JSON-RPC 2.0 MCP server bound to all SandAnalyze analysis engines."""

    def __init__(
        self,
        sandbox_manager: SandboxManager,
        qdb_manager: QdbManager,
        yara_manager: YaraManager | None = None,
        annotations_store: AnnotationsStore | None = None,
    ) -> None:
        self.sandbox = sandbox_manager
        self.qdb = qdb_manager
        self.yara = yara_manager or YaraManager(sandbox_manager.project_root)
        self.annotations = annotations_store or AnnotationsStore(sandbox_manager.project_root)

    def list_tools(self) -> list[dict[str, Any]]:
        return MCP_TOOLS

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        try:
            result = self._dispatch(name, args)
            return {
                "content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}],
                "isError": False,
                "data": result,
            }
        except Exception as exc:
            err = {"error": _public_error(exc, self.sandbox.project_root)}
            return {
                "content": [{"type": "text", "text": json.dumps(err)}],
                "isError": True,
                "data": err,
            }

    def _dispatch(self, name: str, args: dict[str, Any]) -> Any:
        if name == "list_binaries":
            return {"binaries": self.sandbox.list_samples()}

        if name == "get_environment":
            return self.sandbox.get_environment_status()

        if name == "inspect_binary":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            detail = str(args.get("detail", "summary")).lower()

            if detail == "full":
                out = dict(rep)
                out["strings"] = rep.get("strings", [])[:250]
                return out

            base_meta = {
                "filename": rep["filename"],
                "size": rep["size"],
                "format": rep["format"],
                "arch": rep["arch"],
                "bits": rep["bits"],
                "endian": rep.get("endian"),
                "entry_point": rep.get("entry_point"),
                "image_base": rep.get("image_base"),
                "entropy": rep["entropy"],
                "platform_hint": rep["platform_hint"],
                "hashes": rep["hashes"],
            }

            if detail == "headers":
                return {
                    **base_meta,
                    "dos_header": rep.get("dos_header"),
                    "dos_stub": rep.get("dos_stub"),
                    "file_header": rep.get("file_header"),
                    "optional_header": rep.get("optional_header"),
                    "data_directories": rep.get("data_directories"),
                    "rich_header": rep.get("rich_header"),
                    "version_info": rep.get("version_info"),
                    "elf_info": rep.get("elf_info"),
                    "macho_info": rep.get("macho_info"),
                    "apk_info": rep.get("apk_info"),
                }
            if detail == "sections":
                return {**base_meta, "sections": rep.get("sections", []), "sections_summary": rep.get("sections_summary")}
            if detail == "imports":
                return {**base_meta, "imports": rep.get("imports", []), "imports_summary": rep.get("imports_summary")}
            if detail == "exports":
                return {**base_meta, "exports": rep.get("exports", [])}
            if detail == "signatures":
                return {**base_meta, "signatures": rep.get("signatures", []), "authenticode": rep.get("authenticode")}
            if detail == "mitigations":
                return {**base_meta, "mitigations": rep.get("mitigations", [])}
            if detail == "entropy":
                return {**base_meta, "entropy_profile": rep.get("entropy_profile"), "byte_histogram": rep.get("byte_histogram")}
            if detail == "memmap":
                return {**base_meta, "memory_map": rep.get("memory_map", [])}
            if detail == "resources":
                return {**base_meta, "extractables": rep.get("extractables", [])}
            if detail == "tls":
                return {**base_meta, "tls": rep.get("tls")}
            if detail == "exceptions":
                return {**base_meta, "exceptions": rep.get("exceptions", [])}
            if detail == "elf":
                return {**base_meta, "elf_info": rep.get("elf_info")}
            if detail == "macho":
                return {**base_meta, "macho_info": rep.get("macho_info")}
            if detail == "apk":
                return {**base_meta, "apk_info": rep.get("apk_info")}
            if detail == "dotnet":
                return {**base_meta, "dotnet_info": rep.get("dotnet_info")}
            if detail == "gorust":
                return {**base_meta, "gorust_info": rep.get("gorust_info")}

            # Default: compact summary + key structure counts
            compact = {
                **base_meta,
                "signatures": rep.get("signatures", []),
                "mitigations": rep.get("mitigations", []),
                "sections": rep.get("sections", []),
                "imports_count": sum(len(i.get("functions", [])) for i in rep.get("imports", [])),
                "imports": rep.get("imports", [])[:25],
                "exports_count": len(rep.get("exports", [])),
                "exports": rep.get("exports", [])[:25],
                "extractables_count": len(rep.get("extractables", [])),
                "disassembly": rep.get("disassembly", [])[:40],
                "available_details": [
                    "headers", "sections", "imports", "exports", "signatures",
                    "mitigations", "entropy", "memmap", "resources", "tls",
                    "exceptions", "elf", "macho", "apk", "full",
                ],
            }
            if args.get("include_strings", True):
                compact["strings"] = rep.get("strings", [])[:100]
            return compact

        if name == "read_hex":
            path = self.sandbox.resolve_sample_path(args["filename"])
            offset = max(0, _parse_int(args.get("offset"), 0))
            length = max(1, min(8192, int(args.get("length", 512))))
            res = read_hex_slice(path, offset=offset, length=length)
            with open(path, "rb") as f:
                f.seek(offset)
                raw = f.read(length)
            res["raw_hex"] = raw.hex()
            return res

        if name == "search_binary":
            path = self.sandbox.resolve_sample_path(args["filename"])
            mode = str(args.get("mode", "ascii"))
            max_hits = max(1, min(500, int(args.get("max_hits", 100))))
            return search_binary(path, str(args["query"]), mode=mode, max_hits=max_hits)

        if name == "search_strings":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            all_strings: list[str] = rep.get("strings", [])
            query = str(args.get("query") or "")
            use_regex = bool(args.get("regex", False))
            min_len = max(1, int(args.get("min_len", 4)))
            limit = max(1, min(500, int(args.get("limit", 120))))

            filtered = [s for s in all_strings if len(s) >= min_len]
            if query:
                if use_regex:
                    if len(query) > _MAX_REGEX_LENGTH:
                        raise ValueError(f"Regex longer than {_MAX_REGEX_LENGTH} characters")
                    if _NESTED_QUANTIFIER_RE.search(query):
                        raise ValueError("Regex with a nested quantifier is not allowed (catastrophic backtracking risk)")
                    try:
                        rx = re.compile(query, re.IGNORECASE)
                    except re.error as exc:
                        raise ValueError(f"Invalid regex: {exc}") from None
                    filtered = _regex_filter(rx, filtered)
                else:
                    q_low = query.lower()
                    filtered = [s for s in filtered if q_low in s.lower()]
            return {
                "filename": args["filename"],
                "total_strings": len(all_strings),
                "matched_count": len(filtered),
                "strings": filtered[:limit],
            }

        if name == "disassemble_range":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            arch = str(args.get("arch", "auto"))
            if arch == "auto":
                arch = str(rep.get("arch") or "x86_64").lower()
            endian = str(args.get("endian", "auto"))
            if endian == "auto":
                endian = "big" if str(rep.get("endian", "")).lower().startswith("big") else "little"

            va_arg = args.get("va")
            if va_arg:
                va_int = _parse_int(va_arg, 0)
                offset = _va_to_file_offset(rep, va_int)
                if offset is None:
                    raise ValueError(f"Virtual address {hex(va_int)} does not map to any file section.")
                base_addr = va_int
            else:
                offset = max(0, _parse_int(args.get("offset"), 0))
                base_addr = offset

            size = max(1, min(4096, int(args.get("size", 256))))
            max_insns = max(1, min(400, int(args.get("max_instructions", 80))))
            with open(path, "rb") as f:
                f.seek(offset)
                raw = f.read(size)
            insns = disassemble_bytes(raw, arch=arch, base_addr=base_addr, max_instructions=max_insns, endian=endian)
            return {
                "filename": args["filename"],
                "offset": hex(offset),
                "base_addr": hex(base_addr),
                "arch": arch,
                "endian": endian,
                "bytes_read": len(raw),
                "instruction_count": len(insns),
                "instructions": insns,
            }

        if name == "disassemble_shellcode":
            hex_str = str(args.get("hex", ""))[:65536].replace(" ", "").replace("\\x", "").replace("0x", "").strip()
            raw = bytes.fromhex(hex_str)
            arch = str(args.get("arch", "x86_64")).lower()
            endian = str(args.get("endian") or ("big" if arch in ("powerpc", "ppc32", "ppc64", "sparc") else "little"))
            base_addr = _parse_int(args.get("base_addr"), 0x10000)
            return {
                "size": len(raw),
                "arch": arch,
                "endian": endian,
                "base_addr": hex(base_addr),
                "instructions": disassemble_bytes(raw, arch=arch, base_addr=base_addr, endian=endian),
            }

        if name == "get_cfg":
            fname = args["filename"]
            path = self.sandbox.resolve_sample_path(fname)
            addr = _parse_int(args.get("address")) if args.get("address") else None
            cfg = analyze_cfg(path, target_addr=addr)
            renames = {k.lower(): v for k, v in self.annotations.get(fname).get("renames", {}).items()}
            for f in cfg.get("functions", []):
                if f["address"].lower() in renames:
                    f["name"] = renames[f["address"].lower()]
            if cfg.get("active_function") and cfg["active_function"]["address"].lower() in renames:
                cfg["active_function"]["name"] = renames[cfg["active_function"]["address"].lower()]
            return {
                "filename": cfg["filename"],
                "arch": cfg.get("arch"),
                "active_function": cfg.get("active_function"),
                "function_count": len(cfg.get("functions", [])),
                "functions": cfg.get("functions", [])[:60],
                "block_count": cfg.get("block_count", 0),
                "edge_count": cfg.get("edge_count", 0),
                "blocks": [
                    {
                        "id": b["id"],
                        "address": b["address"],
                        "is_entry": b["is_entry"],
                        "instructions": [f"{i['address']}: {i['mnemonic']} {i['op_str']}" for i in b["instructions"]],
                    }
                    for b in cfg.get("blocks", [])[:35]
                ],
                "edges": cfg.get("edges", [])[:80],
            }

        if name == "get_call_graph":
            fname = args["filename"]
            path = self.sandbox.resolve_sample_path(fname)
            renames = self.annotations.get(fname).get("renames", {})
            cg = build_call_graph(path, renames=renames)
            return {
                "filename": fname,
                "arch": cg.get("arch"),
                "node_count": cg.get("node_count", 0),
                "edge_count": cg.get("edge_count", 0),
                "nodes": [
                    {
                        "id": n["id"],
                        "name": n["name"],
                        "address": n["address"],
                        "is_entry": n.get("is_entry", False),
                        "in_degree": n.get("in_degree", 0),
                        "out_degree": n.get("out_degree", 0),
                    }
                    for n in cg.get("nodes", [])[:120]
                ],
                "edges": cg.get("edges", [])[:200],
            }

        if name == "decompile_function":
            fname = args["filename"]
            path = self.sandbox.resolve_sample_path(fname)
            addr = _parse_int(args.get("address")) if args.get("address") else None
            renames = self.annotations.get(fname).get("renames", {})
            return decompile_function(path, target_addr=addr, custom_names=renames)

        if name == "get_xrefs":
            fname = args["filename"]
            path = self.sandbox.resolve_sample_path(fname)
            renames = self.annotations.get(fname).get("renames", {})
            res = analyze_xrefs(path, renames=renames)
            xrefs = res.get("xrefs", [])
            query = str(args.get("query") or "").strip().lower()
            limit = max(1, min(500, int(args.get("limit", 120))))
            if query:
                xrefs = [
                    x for x in xrefs
                    if query in json.dumps(x, default=str).lower()
                ]
            return {
                "filename": fname,
                "arch": res.get("arch"),
                "total_xrefs": len(res.get("xrefs", [])),
                "matched_count": len(xrefs),
                "xrefs": xrefs[:limit],
            }

        if name == "convert_address":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            kind = str(args["kind"]).lower()
            val = _parse_int(args["value"], 0)
            image_base = _parse_int(rep.get("image_base"), 0)

            hit_sec = None
            file_off = rva = va = None

            for sec in rep.get("sections", []):
                s_va = _parse_int(sec.get("virtual_address"), 0)
                s_vsize = max(_parse_int(sec.get("virtual_size"), 0), _parse_int(sec.get("raw_size"), 0))
                s_raw = _parse_int(sec.get("raw_offset"), 0)
                s_rsize = _parse_int(sec.get("raw_size"), 0)
                s_rva = (s_va - image_base) if (image_base and s_va >= image_base) else s_va
                abs_va = image_base + s_rva

                if kind == "offset" and s_raw <= val < s_raw + max(s_rsize, 1):
                    hit_sec = sec
                    file_off = val
                    rva = s_rva + (val - s_raw)
                    va = image_base + rva
                    break
                if kind == "rva" and s_rva <= val < s_rva + max(s_vsize, 1):
                    hit_sec = sec
                    rva = val
                    va = image_base + rva
                    file_off = s_raw + (val - s_rva)
                    break
                if kind == "va" and abs_va <= val < abs_va + max(s_vsize, 1):
                    hit_sec = sec
                    va = val
                    rva = val - image_base
                    file_off = s_raw + (rva - s_rva)
                    break

            return {
                "filename": args["filename"],
                "image_base": hex(image_base),
                "input": {"kind": kind, "value": hex(val)},
                "file_offset": hex(file_off) if file_off is not None else None,
                "rva": hex(rva) if rva is not None else None,
                "va": hex(va) if va is not None else None,
                "section": hit_sec,
            }

        if name == "get_entropy_profile":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            return {
                "filename": rep["filename"],
                "size": rep["size"],
                "overall_entropy": rep["entropy"],
                "entropy_profile": rep.get("entropy_profile"),
                "sections_entropy": [
                    {"name": s.get("name"), "entropy": s.get("entropy"), "raw_size": s.get("raw_size"), "virtual_size": s.get("virtual_size")}
                    for s in rep.get("sections", [])
                ],
                "byte_histogram": rep.get("byte_histogram"),
            }

        if name == "get_memory_map":
            path = self.sandbox.resolve_sample_path(args["filename"])
            rep = inspect_binary(path)
            return {
                "filename": rep["filename"],
                "format": rep["format"],
                "arch": rep["arch"],
                "image_base": rep.get("image_base"),
                "memory_map": rep.get("memory_map", []),
            }

        if name == "diff_binaries":
            path_a = self.sandbox.resolve_sample_path(args["file_a"])
            path_b = self.sandbox.resolve_sample_path(args["file_b"])
            return diff_binaries(path_a, path_b)

        if name == "patch_binary":
            path = self.sandbox.resolve_sample_path(args["filename"])
            return patch_binary(
                path,
                patches=args.get("patches") or [],
                uploads_dir=self.sandbox.uploads_dir,
                out_filename=args.get("out_filename"),
            )

        if name == "unpack_or_carve":
            path = self.sandbox.resolve_sample_path(args["filename"])
            action = str(args.get("action", "carve")).lower()
            return unpack_or_carve(path, uploads_dir=self.sandbox.uploads_dir, action=action)

        if name == "extract_artifact":
            path = self.sandbox.resolve_sample_path(args["filename"])
            kind = str(args["kind"])
            idx = int(args.get("index", 0))
            out_name, data = extract_artifact(path, kind=kind, index=idx)
            saved_as = None
            if args.get("save_to_uploads", False):
                safe = os.path.basename(out_name) or f"extracted_{kind}_{idx}.bin"
                dest = os.path.join(self.sandbox.uploads_dir, safe)
                with open(dest, "wb") as f:
                    f.write(data)
                saved_as = safe
            return {
                "artifact_name": out_name,
                "size": len(data),
                "saved_to_uploads": saved_as,
                "preview_hex": data[:256].hex(),
                "preview_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data[:256]),
            }

        if name == "analyze_memory_image":
            from sandanalyze.memory_forensics import analyze_memory_image

            path = self.sandbox.resolve_sample_path(args["filename"])
            max_mb = int(args.get("max_scan_mb") or 64)
            return analyze_memory_image(path, max_scan_mb=max(1, min(max_mb, 256)))

        if name == "inspect_memory_process":
            from sandanalyze.memory_forensics import inspect_memory_process

            path = self.sandbox.resolve_sample_path(args["filename"])
            off_s = (args.get("offset") or "").strip()
            off = int(off_s, 0) if off_s else None
            return inspect_memory_process(path, offset=off, name=args.get("name"))

        if name == "browse_memory_files":
            from sandanalyze.memory_forensics import browse_memory_files

            path = self.sandbox.resolve_sample_path(args["filename"])
            return browse_memory_files(path, query=args.get("query") or "")

        if name == "analyze_patternless_heuristics":
            from sandanalyze.heuristic_engine import analyze_binary_heuristics
            from sandanalyze.memory_forensics import analyze_memory_image, detect_memory_image

            path = self.sandbox.resolve_sample_path(args["filename"])
            det = detect_memory_image(path)
            if det.get("is_memory_image"):
                mf = analyze_memory_image(path)
                return {"mode": "memory_image", "filename": args["filename"], **(mf.get("heuristics") or {})}
            insp = inspect_binary(path)
            return {"mode": "binary", "filename": args["filename"], **(insp.get("heuristics") or analyze_binary_heuristics(path, insp))}

        if name == "inspect_memory_module":
            from sandanalyze.memory_forensics import inspect_memory_module

            path = self.sandbox.resolve_sample_path(args["filename"])
            off_s = (args.get("offset") or "").strip()
            off = int(off_s, 0) if off_s else None
            idx = int(args["index"]) if args.get("index") is not None else None
            return inspect_memory_module(path, offset=off, name=args.get("name"), index=idx)

        if name == "analyze_document_file":
            from sandanalyze.doc_analyzer import analyze_document_file

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_document_file(path)

        if name == "analyze_firmware_image":
            from sandanalyze.firmware_analyzer import analyze_firmware_image

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_firmware_image(path)

        if name == "extract_firmware_section":
            from sandanalyze.firmware_analyzer import extract_firmware_section

            path = self.sandbox.resolve_sample_path(args["filename"])
            out_name, raw = extract_firmware_section(path, index=int(args.get("index") or 0))
            saved_as = None
            if args.get("save_to_uploads", True):
                safe = os.path.basename(out_name)
                dst = os.path.join(self.sandbox.uploads_dir, safe)
                with open(dst, "wb") as f:
                    f.write(raw)
                saved_as = safe
            return {"filename": out_name, "saved_as": saved_as, "size": len(raw)}

        if name == "export_case_report":
            from sandanalyze.report_exporter import collect_deep_findings, export_html_report, export_stix21_bundle
            from sandanalyze.timeline_engine import build_super_timeline

            path = self.sandbox.resolve_sample_path(args["filename"])
            insp = inspect_binary(path)
            deep = collect_deep_findings(path)
            fmt = (args.get("format") or "stix").lower()
            if fmt == "html":
                tl = build_super_timeline([(args["filename"], path)], limit=100)
                html_str = export_html_report(args["filename"], insp, timeline=tl, deep=deep)
                return {"format": "html", "size": len(html_str), "download_url": f"/api/export/{args['filename']}?format=html"}
            return export_stix21_bundle(args["filename"], insp, deep=deep)

        if name == "analyze_windows_artifact":
            from sandanalyze.win_artifacts import analyze_windows_artifact

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_windows_artifact(path)

        if name == "inspect_registry_hive":
            from sandanalyze.win_artifacts import analyze_windows_artifact

            path = self.sandbox.resolve_sample_path(args["filename"])
            res = analyze_windows_artifact(path)
            q = (args.get("query") or "").strip().lower()
            keys = res.get("keys", [])
            if q:
                keys = [
                    k for k in keys
                    if q in k["path"].lower() or any(q in v["name"].lower() or q in v["value"].lower() for v in k.get("values", []))
                ]
            return {"meta": res.get("meta"), "query": q, "matched_keys": len(keys), "keys": keys[:150]}

        if name == "build_super_timeline":
            from sandanalyze.timeline_engine import build_super_timeline

            limit = int(args.get("limit") or 400)
            fn = (args.get("filename") or "").strip()
            if fn:
                pairs = [(fn, self.sandbox.resolve_sample_path(fn))]
            else:
                pairs = [(s["name"], self.sandbox.resolve_sample_path(s["name"])) for s in self.sandbox.list_samples()[:12]]
            return build_super_timeline(pairs, limit=min(max(10, limit), 1500))

        if name == "analyze_mbr_disk":
            from sandanalyze.mbr_analyzer import analyze_mbr_image

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_mbr_image(path)

        if name == "analyze_docker_image":
            from sandanalyze.docker_analyzer import analyze_docker_image

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_docker_image(path)

        if name == "extract_docker_file":
            from sandanalyze.docker_analyzer import extract_docker_file

            path = self.sandbox.resolve_sample_path(args["filename"])
            out_name, raw = extract_docker_file(path, args["layer_path"], args["member"])
            saved_as = None
            if args.get("save_to_uploads", True):
                safe = os.path.basename(out_name)
                dst = os.path.join(self.sandbox.uploads_dir, safe)
                with open(dst, "wb") as f:
                    f.write(raw)
                saved_as = safe
            return {"filename": out_name, "saved_as": saved_as, "size": len(raw)}

        if name == "analyze_pcap_capture":
            from sandanalyze.pcap_analyzer import analyze_pcap_file

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_pcap_file(path)

        if name == "inspect_pcap_flow":
            from sandanalyze.pcap_analyzer import inspect_pcap_flow

            path = self.sandbox.resolve_sample_path(args["filename"])
            return inspect_pcap_flow(path, flow_id=args["flow_id"])

        if name == "analyze_ufed_image":
            from sandanalyze.ufed_analyzer import analyze_ufed_image

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_ufed_image(path)

        if name == "inspect_ufed_sqlite":
            from sandanalyze.ufed_analyzer import inspect_ufed_sqlite

            path = self.sandbox.resolve_sample_path(args["filename"])
            return inspect_ufed_sqlite(
                path,
                member_path=args["member"],
                table=args.get("table"),
                limit=int(args.get("limit") or 100),
            )

        if name == "extract_memory_module":
            from sandanalyze.memory_forensics import extract_memory_module

            path = self.sandbox.resolve_sample_path(args["filename"])
            idx = int(args.get("index") or 0)
            out_name, raw = extract_memory_module(path, index=idx)
            saved_as = None
            if args.get("save_to_uploads", True):
                safe = os.path.basename(out_name)
                dst = os.path.join(self.sandbox.uploads_dir, safe)
                with open(dst, "wb") as f:
                    f.write(raw)
                saved_as = safe
            return {
                "artifact_name": out_name,
                "size": len(raw),
                "saved_to_uploads": saved_as,
            }

        if name == "decompile_apk_java":
            path = self.sandbox.resolve_sample_path(args["filename"])
            sel = args.get("file_path")
            res = decompile_apk_project(path, selected_file=sel)
            if not sel:
                # Keep overview concise while listing all files
                return {
                    "filename": args["filename"],
                    "file_count": res.get("file_count", len(res.get("files", []))),
                    "dex_count": res.get("dex_count"),
                    "files": res.get("files", [])[:200],
                    "active_file": res.get("active_file"),
                    "source_preview": (res.get("source") or "")[:4000],
                }
            return res

        if name == "get_annotations":
            return self.annotations.get(args["filename"])

        if name == "set_annotations":
            fname = args["filename"]
            current = self.annotations.get(fname)
            if "notes" in args:
                current["notes"] = str(args["notes"])
            if "renames" in args and isinstance(args["renames"], dict):
                current["renames"].update({str(k): str(v) for k, v in args["renames"].items()})
            if "bookmarks" in args and isinstance(args["bookmarks"], list):
                current["bookmarks"] = args["bookmarks"]
            return self.annotations.save(fname, current)

        if name == "yara_list_rules":
            return {"rules": self.yara.list_rules()}

        if name == "yara_scan":
            path = self.sandbox.resolve_sample_path(args["filename"])
            return self.yara.scan_binary(path)

        if name == "run_sandbox":
            job = self.sandbox.start_job(
                {
                    "filename": args["filename"],
                    "mode": args.get("mode", "windows_sandbox"),
                    "arch": args.get("arch", "auto"),
                    "timeout": int(args.get("timeout", 5000)),
                    "capture_telemetry": True,
                }
            )
            for _ in range(16):
                cur = self.sandbox.get_job(job.id)
                if cur and cur.status != "running":
                    break
                time.sleep(0.25)
            cur = self.sandbox.get_job(job.id)
            out = cur.to_dict(include_logs=True) if cur else job.to_dict()
            out["logs"] = out.get("logs", [])[-80:]
            rep = self.sandbox.get_job_report(job.id)
            if rep:
                out["report_summary"] = rep.get("summary")
                out["apis_sample"] = rep.get("apis", [])[:40]
            return out

        if name == "get_job_report":
            jid = args["job_id"]
            job = self.sandbox.get_job(jid)
            rep = self.sandbox.get_job_report(jid)
            if not job and not rep:
                raise FileNotFoundError(f"Job not found: {jid}")
            return {
                "job": job.to_dict(include_logs=True) if job else None,
                "report": rep,
            }

        if name == "list_jobs":
            return {"jobs": self.sandbox.list_jobs()[:20]}

        if name == "qdb_start_session":
            sess = self.qdb.start_session(
                {
                    "filename": args["filename"],
                    "mode": args.get("mode", "windows_sandbox"),
                    "arch": args.get("arch", "auto"),
                }
            )
            time.sleep(0.7)
            return self.qdb.get_session_state(sess.id)

        if name == "qdb_send_command":
            sid = args["session_id"]
            cmd = str(args.get("command", ""))
            wait_ms = min(3000, max(100, int(args.get("wait_ms", 600))))
            self.qdb.send_input(sid, data=cmd, newline=True)
            time.sleep(wait_ms / 1000.0)
            st = self.qdb.get_session_state(sid)
            if st and isinstance(st.get("output"), str) and len(st["output"]) > 4000:
                st["output"] = st["output"][-4000:]
            return st

        if name == "qdb_get_output":
            st = self.qdb.get_session_state(args["session_id"])
            if not st:
                raise FileNotFoundError(f"QDB session not found: {args['session_id']}")
            if isinstance(st.get("output"), str) and len(st["output"]) > 5000:
                st["output"] = st["output"][-5000:]
            return st

        if name == "qdb_list_sessions":
            return {"sessions": self.qdb.list_sessions()[:20]}

        if name == "qdb_stop_session":
            meta = self.qdb.stop_session(args["session_id"])
            if not meta:
                raise FileNotFoundError(f"Active QDB session not found: {args['session_id']}")
            return meta

        if name == "dump_memory_process_pe":
            from sandanalyze.memory_forensics import dump_process_pe

            path = self.sandbox.resolve_sample_path(args["filename"])
            off = _parse_int(args.get("offset")) if args.get("offset") else None
            bva = _parse_int(args.get("base_va")) if args.get("base_va") else None
            out_name, raw, meta = dump_process_pe(path, offset=off, name=args.get("name"), base_va=bva)
            safe = os.path.basename(out_name)
            dst = os.path.join(self.sandbox.uploads_dir, safe)
            with open(dst, "wb") as f:
                f.write(raw)
            return {"saved_as": safe, "meta": meta}

        if name == "browse_disk_partition":
            from sandanalyze.disk_fs import browse_disk_partition

            path = self.sandbox.resolve_sample_path(args["filename"])
            off = _parse_int(args.get("offset"), 0)
            return browse_disk_partition(path, partition_offset=off)

        if name == "extract_disk_file":
            from sandanalyze.disk_fs import extract_disk_file

            path = self.sandbox.resolve_sample_path(args["filename"])
            off = _parse_int(args.get("offset"), 0)
            out_name, raw = extract_disk_file(path, partition_offset=off, file_id=str(args["file_id"]))
            safe = os.path.basename(out_name)
            dst = os.path.join(self.sandbox.uploads_dir, safe)
            with open(dst, "wb") as f:
                f.write(raw)
            return {"saved_as": safe, "size": len(raw)}

        if name == "analyze_unix_artifact":
            from sandanalyze.unix_artifacts import analyze_unix_artifact

            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_unix_artifact(path)

        if name == "analyze_pe_fingerprint":
            from sandanalyze.pe_fingerprint import analyze_pe_fingerprint

            path = self.sandbox.resolve_sample_path(args["filename"])
            dirs = [self.sandbox.uploads_dir, os.path.join(self.sandbox.project_root, "exefiles")]
            return analyze_pe_fingerprint(path, sample_dirs=dirs)

        if name == "carve_raw_files":
            from sandanalyze.file_carver import carve_raw_files

            path = self.sandbox.resolve_sample_path(args["filename"])
            max_mb = max(4, min(512, int(args.get("max_mb", 128))))
            return carve_raw_files(path, max_scan_mb=max_mb)

        if name == "extract_carved_file":
            from sandanalyze.file_carver import extract_carved_file

            path = self.sandbox.resolve_sample_path(args["filename"])
            off = _parse_int(args.get("offset"), 0)
            sz = int(args["size"])
            out_name, raw = extract_carved_file(path, offset=off, size=sz, suggested_name=str(args.get("suggested_name", "")))
            safe = os.path.basename(out_name)
            dst = os.path.join(self.sandbox.uploads_dir, safe)
            with open(dst, "wb") as f:
                f.write(raw)
            return {"saved_as": safe, "size": len(raw)}

        if name == "run_decoder_pipeline":
            from sandanalyze.decoder_pipeline import run_decoder_pipeline

            mode = str(args.get("input_mode", "text")).lower()
            raw_s = str(args.get("data", ""))
            if mode == "hex":
                clean = re.sub(r"[^0-9a-fA-F]", "", raw_s)
                raw = bytes.fromhex(clean[:len(clean) - (len(clean) % 2)])
            else:
                raw = raw_s.encode("utf-8", errors="replace")
            res = run_decoder_pipeline(raw, args.get("steps") or [])
            out_bytes = res.pop("output_bytes")
            if args.get("save_as"):
                safe = os.path.basename(str(args["save_as"]))
                with open(os.path.join(self.sandbox.uploads_dir, safe), "wb") as f:
                    f.write(out_bytes)
                res["saved_as"] = safe
            return res

        if name == "build_pivot_graph":
            from sandanalyze.pivot_graph import build_pivot_graph

            dirs = [self.sandbox.uploads_dir, os.path.join(self.sandbox.project_root, "exefiles")]
            return build_pivot_graph(dirs)

        if name == "generate_structural_yara":
            from sandanalyze.yara_generator import generate_structural_yara

            path = self.sandbox.resolve_sample_path(args["filename"])
            res = generate_structural_yara(path, rule_name=str(args.get("rule_name") or ""))
            if args.get("save"):
                os.makedirs(self.yara.yara_dir, exist_ok=True)
                with open(os.path.join(self.yara.yara_dir, res["filename"]), "w", encoding="utf-8") as f:
                    f.write(res["rule"])
                res["saved_as"] = res["filename"]
            return res

        if name == "manage_cases":
            from sandanalyze.case_manager import CaseManager

            cm = CaseManager(self.sandbox.project_root, self.sandbox.uploads_dir)
            act = str(args.get("action") or "list").lower()
            if act == "create":
                return cm.create_case(str(args.get("name") or "case"), str(args.get("description") or ""))
            if act == "select":
                new_dir = cm.select_case(str(args.get("name") or "default"))
                self.sandbox.uploads_dir = new_dir
                self.annotations.active_case = cm.active_case_id
                return {"active_case": cm.active_case_id, "uploads_dir": new_dir}
            if act == "audit":
                return {"audit": cm.get_audit_log(args.get("name"))}
            return {"cases": cm.list_cases()}

        if name == "get_case_audit_log":
            from sandanalyze.case_manager import CaseManager

            cm = CaseManager(self.sandbox.project_root, self.sandbox.uploads_dir)
            return {"audit": cm.get_audit_log(args.get("case_id"))}

        if name == "load_symbol_profile":
            from sandanalyze.symbol_loader import parse_symbol_file

            sym_path = os.path.join(self.sandbox.project_root, "symbols", os.path.basename(args["filename"]))
            if not os.path.isfile(sym_path):
                sym_path = self.sandbox.resolve_sample_path(args["filename"])
            return parse_symbol_file(sym_path)

        if name == "pcap_analyze":
            from sandanalyze.pcap_analyzer import analyze_pcap_file

            p = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_pcap_file(p)

        if name == "decrypt_pcap_tls":
            from sandanalyze.pcap_analyzer import analyze_pcap_file

            p = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_pcap_file(p, keylog_text=str(args.get("keylog") or ""))

        if name == "analyze_browser_artifact":
            from sandanalyze.browser_artifacts import analyze_browser_artifact

            p = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_browser_artifact(p)

        if name == "peer_list":
            from sandanalyze.peer_client import PeerRegistry

            reg = PeerRegistry(os.path.join(self.sandbox.project_root, "sessions", "peers.json"))
            return {"peers": reg.list_peers()}

        if name in ("peer_devices", "peer_fs_inspect", "peer_acquire"):
            from sandanalyze.peer_client import PeerRegistry, peer_rpc

            reg = PeerRegistry(os.path.join(self.sandbox.project_root, "sessions", "peers.json"))
            peer = reg.get_peer(args["peer_id"])
            if not peer:
                raise ValueError(f"Unknown peer_id: {args['peer_id']}")
            ep_map = {
                "peer_devices": ("/peer/v1/devices", {}),
                "peer_fs_inspect": ("/peer/v1/fs/inspect", {"path": args["path"]}),
                "peer_acquire": ("/peer/v1/acquire", {
                    "mode": args["mode"],
                    "source": args.get("source", "auto"),
                    "out_path": args.get("out_path", ""),
                    "max_mb": int(args.get("max_mb") or 0),
                    "skip_errors": True,
                }),
            }
            ep, payload = ep_map[name]
            res, _ = peer_rpc(peer["url"], peer["key_hex"], ep, payload, tls_fp=peer.get("tls_fingerprint", ""))
            return res

        if name == "detect_crypto_constants":
            from sandanalyze.crypto_detect import detect_crypto_constants

            path = self.sandbox.resolve_sample_path(args["filename"])
            return detect_crypto_constants(path, max_mb=max(1, min(1024, int(args.get("max_mb", 256)))))

        if name == "fingerprint_libraries":
            from sandanalyze.lib_fingerprint import fingerprint_libraries_in_file

            path = self.sandbox.resolve_sample_path(args["filename"])
            return fingerprint_libraries_in_file(path)

        if name == "detect_ssl_pinning":
            from sandanalyze.ssl_pinning import detect_ssl_pinning

            path = self.sandbox.resolve_sample_path(args["filename"])
            return detect_ssl_pinning(path, with_callers=bool(args.get("with_callers", True)))

        if name == "analyze_capabilities":
            from sandanalyze.api_catalogs import analyze_capabilities, map_observed_apis

            if args.get("job_id"):
                report = self.sandbox.get_job_report(str(args["job_id"]))
                if report is None:
                    raise FileNotFoundError(f"Job report not available yet: {args['job_id']}")
                return map_observed_apis(entry.get("api", "") for entry in report.get("apis") or [])
            if not args.get("filename"):
                raise ValueError("Give either filename or job_id")
            path = self.sandbox.resolve_sample_path(args["filename"])
            return analyze_capabilities(
                path,
                with_callers=bool(args.get("with_callers", True)),
                scan_code=bool(args.get("scan_code", True)),
            )

        if name == "analyze_ios_app":
            from sandanalyze.ios_analyzer import analyze_ios

            path = self.sandbox.resolve_sample_path(args["filename"])
            result = analyze_ios(path)
            if result.get("errors"):  # an agent must see that this is not an iOS app
                raise ValueError(result["errors"][0])
            return result

        if name == "audit_dangerous_calls":
            from sandanalyze.api_catalogs import audit_dangerous_calls

            path = self.sandbox.resolve_sample_path(args["filename"])
            return audit_dangerous_calls(path, with_callers=bool(args.get("with_callers", True)))

        raise ValueError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, request_obj: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(request_obj, dict):
            return _rpc_error(None, -32600, "Invalid Request: expected a JSON-RPC object")
        req_id = request_obj.get("id")
        method = request_obj.get("method", "")
        params = request_obj.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, "params must be an object")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "sandanalyze-mcp", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }

        if method == "notifications/initialized":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments")
            if tool_args is None:
                tool_args = {}
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return _rpc_error(req_id, -32602, "tools/call needs a string name and an object of arguments")
            res = self.call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": res["content"], "isError": res["isError"]},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _serve_stdio() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sb = SandboxManager(root)
    qdb = QdbManager(root, sb.uploads_dir, sb.rootfs_dir)
    server = SandAnalyzeMCP(sb, qdb)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = server.handle_jsonrpc(req)
            if req.get("id") is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    _serve_stdio()
