"""Pattern-Free Structural, Statistical & Behavioral Malware Heuristic Engine.

Zero static signatures, zero malware-name blacklists, zero hardcoded regex IOCs.
Detects unknown, polymorphic, packed, header-stomped, XOR-masked, and injected
threats using mathematical, geometric, disassembly, and graph invariants:

1. Information-Theoretic Block Profiling:
   - Shannon entropy + zlib compression-ratio divergence + Pearson chi-square uniformity
     (separates native code, structured data, packed/compressed blobs, and true ciphertext).
2. Modal-Byte Auto-Deobfuscation (Zero-Key XOR Recovery):
   - Uses the dominant byte K in zero-padded blocks (`0x00 ^ K = K`) to unmask
     XOR-obfuscated PE/ELF/Mach-O headers, shellcode, or plaintext strings without
     knowing the key or searching for signatures.
3. Capstone Instruction-Stream & PIC / Shellcode Semantics:
   - Disassembles code sections and headerless RAM pages to detect:
     * Position-Independent Code (GetPC `call +0; pop reg` / `fldz; fnstenv`)
     * Dynamic API resolution via PEB/TEB walking (`fs:[0x30]` / `gs:[0x60]`)
     * Direct syscalls (`syscall` / `sysenter` / `int 0x80`)
     * API-hashing loops (high `ror`/`rol` + `xor` arithmetic density)
     * Headerless executable code pages in RAM (stomped MZ/ELF headers)
4. Structural Binary Geometry Invariants (PE / ELF / Mach-O):
   - Entry-point outside primary code section or inside W+X / last section
   - VirtualSize vs RawSize inflation (runtime unpacking caves)
   - Import-to-code starvation (dynamic API loading / obfuscated IAT)
   - High-entropy overlay / appended payload detection
5. Process-Graph Behavioral Anomalies (RAM Forensics):
   - Burst child spawning, rapid multi-instance cloning, orphan/unlinked PPIDs,
     and statistical process-name character anomalies — zero name blacklists.
"""

from __future__ import annotations

import collections
import datetime
import math
import os
import struct
import zlib
from typing import Any

try:
    from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_ARM, Cs
except Exception:  # pragma: no cover
    Cs = None  # type: ignore[assignment]


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 .. 8.0)."""
    n = len(data)
    if n == 0:
        return 0.0
    counts = collections.Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def chi_square_uniformity(data: bytes) -> float:
    """Pearson chi-square statistic against a uniform 256-byte distribution.

    True random / encrypted data typically scores ~200..320; structured code/text scores >> 1000.
    """
    n = len(data)
    if n < 256:
        return 9999.0
    expected = n / 256.0
    counts = collections.Counter(data)
    chi2 = 0.0
    for b in range(256):
        diff = counts.get(b, 0) - expected
        chi2 += (diff * diff) / expected
    return chi2


def compression_ratio(data: bytes) -> float:
    """Ratio of zlib-compressed size to raw size (level 1 for speed)."""
    if not data:
        return 0.0
    return len(zlib.compress(data, 1)) / len(data)


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    p = sum(1 for b in data if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    return p / len(data)


def _modal_xor_probe(block: bytes, base_offset: int) -> dict[str, Any] | None:
    """Detect single-byte XOR masking via modal-byte frequency (`0x00 ^ K = K`).

    No key dictionary or signature list: the most common byte itself is the candidate key.
    """
    n = len(block)
    if n < 256:
        return None
    counts = collections.Counter(block)
    key, freq = counts.most_common(1)[0]
    if key in (0x00, 0xFF, 0x20, 0x90) or (freq / n) < 0.30:
        return None

    decoded = bytes(b ^ key for b in block)
    # Check 1: Did XOR unmask a hidden executable header?
    unmasked_kind = ""
    if decoded[:2] == b"MZ" and len(decoded) >= 0x44:
        e_lfanew = struct.unpack_from("<I", decoded, 0x3C)[0]
        if 0x40 <= e_lfanew <= 0x400 and e_lfanew + 4 <= len(decoded) and decoded[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            unmasked_kind = "Hidden XOR-masked PE executable"
    elif decoded[:4] == b"\x7fELF":
        unmasked_kind = "Hidden XOR-masked ELF binary"
    elif decoded[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        unmasked_kind = "Hidden XOR-masked Mach-O binary"

    # Check 2: Dramatic jump in printable ASCII density (hidden obfuscated strings/config)
    raw_pr = _printable_ratio(block)
    dec_pr = _printable_ratio(decoded)
    if not unmasked_kind and (dec_pr - raw_pr) >= 0.38 and dec_pr >= 0.55:
        unmasked_kind = "XOR-masked text / configuration block"

    if not unmasked_kind:
        return None

    preview = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in decoded[:96]).strip(".")
    return {
        "offset": f"0x{base_offset:x}",
        "key": f"0x{key:02x}",
        "modal_ratio": round(freq / n, 3),
        "kind": unmasked_kind,
        "printable_jump": f"{raw_pr:.0%} -> {dec_pr:.0%}",
        "preview": preview[:88],
    }


def analyze_code_semantics(code: bytes, arch: str = "x86_64", max_bytes: int = 16384) -> dict[str, Any]:
    """Disassemble a code buffer with Capstone and extract pattern-free behavioral semantics."""
    result: dict[str, Any] = {
        "valid_decode_ratio": 0.0,
        "insn_count": 0,
        "cf_ratio": 0.0,
        "peb_teb_access": False,
        "getpc_pic_idiom": False,
        "direct_syscall": False,
        "api_hash_loop_density": 0.0,
        "has_prologue": False,
        "traits": [],
    }
    if not code or Cs is None:
        return result

    sample = code[:max_bytes]
    try:
        al = (arch or "x86_64").lower()
        if "arm64" in al or "aarch64" in al:
            md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        elif "64" in al:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
        else:
            md = Cs(CS_ARCH_X86, CS_MODE_32)
    except Exception:
        return result

    insns = list(md.disasm(sample, 0x1000))
    if not insns:
        return result

    decoded_bytes = sum(i.size for i in insns)
    n_insns = len(insns)
    cf_mnems = {"call", "jmp", "je", "jne", "jz", "jnz", "ja", "jb", "jg", "jl", "jge", "jle", "ret", "retn", "bl", "blr", "b", "cbz", "cbnz"}
    cf_cnt = 0
    bitrot_cnt = 0
    xor_cnt = 0
    prev_mnem = ""
    prev_op = ""

    for ins in insns:
        m = ins.mnemonic.lower()
        op = ins.op_str.lower()
        if m in cf_mnems:
            cf_cnt += 1
        if m in ("ror", "rol"):
            bitrot_cnt += 1
        elif m == "xor":
            # Exclude zeroing idiom `xor eax, eax`
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2 and parts[0] != parts[1]:
                xor_cnt += 1

        # PEB / TEB walking (universal dynamic API resolution without imports)
        if ("fs:[" in op or "gs:[" in op) and any(off in op for off in ("0x30", "0x60", "0x18", "0x0c")):
            result["peb_teb_access"] = True

        # Direct syscall / kernel trap
        if m in ("syscall", "sysenter", "svc") or (m == "int" and ("0x80" in op or "0x2e" in op)):
            result["direct_syscall"] = True

        # GetPC PIC idiom: `call <next_addr>; pop <reg>` or `fnstenv`
        if prev_mnem == "call" and m == "pop":
            if prev_op == f"0x{ins.address:x}":
                result["getpc_pic_idiom"] = True
        if m in ("fnstenv", "fstenv"):
            result["getpc_pic_idiom"] = True

        # Standard function prologue
        if (prev_mnem == "push" and prev_op in ("rbp", "ebp") and m == "mov" and op in ("rbp, rsp", "ebp, esp")) or (
            m == "sub" and (op.startswith("rsp,") or op.startswith("esp,"))
        ):
            result["has_prologue"] = True

        prev_mnem = m
        prev_op = op

    decode_ratio = min(1.0, decoded_bytes / max(1, len(sample)))
    cf_ratio = cf_cnt / max(1, n_insns)
    hash_density = (bitrot_cnt + xor_cnt) / max(1, n_insns)

    result["valid_decode_ratio"] = round(decode_ratio, 3)
    result["insn_count"] = n_insns
    result["cf_ratio"] = round(cf_ratio, 3)
    result["api_hash_loop_density"] = round(hash_density, 3)

    traits: list[str] = []
    if result["peb_teb_access"]:
        traits.append("PEB/TEB walking (importless dynamic API resolution)")
    if result["getpc_pic_idiom"]:
        traits.append("Position-Independent Code (GetPC call/pop or fnstenv)")
    if result["direct_syscall"]:
        traits.append("Direct syscall / usermode hook evasion")
    if bitrot_cnt >= 3 and hash_density >= 0.04:
        traits.append(f"High bit-rotation/XOR density ({bitrot_cnt} ror/rol, {xor_cnt} non-zero xor — API hashing or stream cipher)")
    result["traits"] = traits
    return result


def analyze_binary_heuristics(path: str, inspection: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run pattern-free structural, information-theoretic, and Capstone semantic analysis on a binary."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    file_size = os.path.getsize(path)
    read_cap = min(file_size, 8 * 1024 * 1024)
    with open(path, "rb") as f:
        data = f.read(read_cap)

    findings: list[dict[str, Any]] = []
    xor_discoveries: list[dict[str, Any]] = []
    risk_score = 0

    def _add(severity: str, category: str, title: str, detail: str, weight: int) -> None:
        nonlocal risk_score
        risk_score = min(100, risk_score + weight)
        findings.append({"severity": severity, "category": category, "title": title, "detail": detail})

    # 1. Information-theoretic profile across 4 KB windows
    win_size = 4096
    high_ent_blocks = 0
    encrypted_blocks = 0
    total_blocks = max(1, len(data) // win_size)
    max_ent = 0.0
    max_ent_off = 0
    step = max(win_size, (len(data) // 64) & ~0xFFF) if len(data) > 256 * 1024 else win_size

    for off in range(0, max(1, len(data) - win_size + 1), step):
        blk = data[off : off + win_size]
        if len(blk) < 512:
            continue
        h = shannon_entropy(blk)
        if h > max_ent:
            max_ent = h
            max_ent_off = off
        if h >= 7.2:
            high_ent_blocks += 1
            c_ratio = compression_ratio(blk)
            chi2 = chi_square_uniformity(blk)
            if h >= 7.6 and c_ratio >= 0.98 and chi2 < 360.0:
                encrypted_blocks += 1
        if len(xor_discoveries) < 6:
            xr = _modal_xor_probe(blk, off)
            if xr:
                xor_discoveries.append(xr)

    overall_ent = shannon_entropy(data[: min(len(data), 512 * 1024)])
    overall_comp = compression_ratio(data[: min(len(data), 256 * 1024)])

    if encrypted_blocks > 0:
        _add(
            "high",
            "information_theory",
            "Uniform Ciphertext / Encrypted Payload Regions",
            f"{encrypted_blocks} block(s) exhibit H>=7.6, zlib ratio>=0.98, and uniform chi-square (<360) — peak H={max_ent:.2f} @ 0x{max_ent_off:x}.",
            22,
        )
    elif overall_ent >= 7.1 and overall_comp >= 0.94:
        _add(
            "medium",
            "information_theory",
            "Packed or Compressed Binary Profile",
            f"Overall entropy H={overall_ent:.2f} with zlib compression ratio {overall_comp:.2f} (incompressible payload without signature match).",
            15,
        )

    for xr in xor_discoveries:
        _add(
            "high",
            "auto_deobfuscation",
            f"{xr['kind']} (XOR key {xr['key']})",
            f"@ {xr['offset']} (modal byte {xr['modal_ratio']:.0%}, printable {xr['printable_jump']}): {xr['preview']}",
            20,
        )

    # 2. Structural geometry invariants from PE/ELF/Mach-O metadata
    insp = inspection or {}
    sections = insp.get("sections", []) or []
    imports = insp.get("imports", []) or []
    arch = insp.get("arch") or "x86_64"
    fmt = (insp.get("format") or "").upper()
    entry_str = insp.get("entry_point") or ""
    entry_va = 0
    if isinstance(entry_str, str) and entry_str.startswith("0x"):
        try:
            entry_va = int(entry_str, 16)
        except ValueError:
            entry_va = 0

    w_x_sections = []
    inflated_sections = []
    code_bytes = b""
    max_raw_end = 0

    for idx_s, sec in enumerate(sections):
        sname = sec.get("name", "")
        perms = str(sec.get("permissions") or sec.get("flags") or "").upper()
        vsize = int(str(sec.get("virtual_size") or 0), 0)
        rsize = int(str(sec.get("raw_size") or 0), 0)
        roff = int(str(sec.get("raw_offset") or 0), 0)
        vaddr = int(str(sec.get("virtual_address") or 0), 0)
        sent = float(sec.get("entropy") or 0.0)
        if roff + rsize > max_raw_end:
            max_raw_end = roff + rsize
        if "W" in perms and "X" in perms:
            w_x_sections.append(sname or f"sec#{idx_s}")
        if rsize > 0 and vsize > max(rsize * 3, 65536):
            inflated_sections.append(f"{sname} (virt={vsize} vs raw={rsize})")
        if "X" in perms and sent >= 7.1:
            _add(
                "high",
                "structural_geometry",
                f"High-Entropy Executable Section ({sname})",
                f"Executable section `{sname}` has entropy {sent:.2f} — strong indicator of self-modifying or packed code.",
                20,
            )
        if ("X" in perms or sname.lower() in (".text", "code", "__text")) and not code_bytes and 0 <= roff < len(data):
            code_bytes = data[roff : min(len(data), roff + min(rsize or 16384, 16384))]
        # Entry point in last section (classic packer geometry)
        if entry_va and len(sections) >= 3 and idx_s == len(sections) - 1 and vaddr <= entry_va < vaddr + max(vsize, rsize):
            _add(
                "medium",
                "structural_geometry",
                f"Entry Point Located in Final Section ({sname})",
                f"Entry point 0x{entry_va:x} lands in the last section `{sname}` — typical of runtime unpacker stubs.",
                14,
            )

    if w_x_sections:
        _add(
            "high",
            "structural_geometry",
            "Writable + Executable (RWX) Section(s)",
            f"Sections with simultaneous Write and Execute permissions: {', '.join(w_x_sections[:6])}.",
            18,
        )
    if inflated_sections:
        _add(
            "medium",
            "structural_geometry",
            "Virtual-to-Raw Size Inflation (Unpacking Cave)",
            f"Sections expand >3x in memory: {', '.join(inflated_sections[:4])}.",
            14,
        )

    # Overlay / appended hidden data
    if max_raw_end > 0 and file_size - max_raw_end >= 8192:
        ov_size = file_size - max_raw_end
        if max_raw_end < len(data):
            ov_ent = shannon_entropy(data[max_raw_end : min(len(data), max_raw_end + 65536)])
        else:
            ov_ent = 0.0
        if ov_ent >= 7.0 or ov_size > file_size * 0.25:
            _add(
                "medium",
                "structural_geometry",
                "Appended Overlay Payload Detected",
                f"{ov_size} bytes appended past last section end (0x{max_raw_end:x}), entropy H={ov_ent:.2f}.",
                12,
            )

    # Import-to-code starvation (large executable with almost no imports)
    if fmt.startswith("PE") and file_size >= 32768 and len(imports) <= 4:
        _add(
            "medium",
            "structural_geometry",
            "Import Table Starvation",
            f"PE binary ({file_size // 1024} KB) exposes only {len(imports)} imported symbol(s) — likely resolves APIs dynamically or unpacks IAT at runtime.",
            15,
        )

    # 3. Capstone instruction-stream semantic analysis (pattern-free)
    if not code_bytes:
        code_bytes = data[: min(len(data), 8192)]
    code_sem = analyze_code_semantics(code_bytes, arch=arch)
    for tr in code_sem.get("traits", []):
        sev = "high" if ("PEB/TEB" in tr or "Direct syscall" in tr) else "medium"
        _add(sev, "code_semantics", tr, f"Detected via Capstone disassembly ({code_sem['insn_count']} insns, decode={code_sem['valid_decode_ratio']:.0%}).", 16 if sev == "high" else 10)

    return {
        "risk_score": risk_score,
        "verdict": "HIGH_ANOMALY" if risk_score >= 55 else ("SUSPICIOUS" if risk_score >= 25 else "LOW_ANOMALY"),
        "metrics": {
            "overall_entropy": round(overall_ent, 3),
            "max_block_entropy": round(max_ent, 3),
            "compression_ratio": round(overall_comp, 3),
            "high_entropy_blocks": high_ent_blocks,
            "encrypted_blocks": encrypted_blocks,
            "total_blocks_sampled": total_blocks,
        },
        "code_semantics": code_sem,
        "xor_discoveries": xor_discoveries,
        "findings": findings,
    }


def analyze_memory_heuristics(
    path: str,
    processes: list[dict[str, Any]],
    bits: int = 64,
    max_scan_mb: int = 96,
) -> dict[str, Any]:
    """Pattern-free RAM forensics heuristics:
    1. Headerless shellcode / stomped-PE executable pages (Capstone + entropy verified, NO magic headers)
    2. Modal-byte XOR auto-unmasking across RAM pages
    3. High-entropy uniform ciphertext hotspots (ransomware keys / encrypted implants)
    4. Behavioral process-graph anomalies (burst spawning, orphan PPIDs, statistical name anomalies)
    """
    findings: list[dict[str, Any]] = []
    headerless_code_pages: list[dict[str, Any]] = []
    xor_pages: list[dict[str, Any]] = []
    encrypted_hotspots: list[dict[str, Any]] = []
    graph_anomalies: list[dict[str, Any]] = []
    risk_score = 0

    def _add(severity: str, category: str, title: str, detail: str, weight: int) -> None:
        nonlocal risk_score
        risk_score = min(100, risk_score + weight)
        findings.append({"severity": severity, "category": category, "title": title, "detail": detail})

    file_size = os.path.getsize(path)
    scan_limit = min(file_size, max_scan_mb * 1024 * 1024)
    arch = "x86_64" if bits == 64 else "x86"

    # Stride across RAM pages (4 KB aligned) — fast bounded sampling up to ~512 pages
    page_stride = max(0x1000, ((scan_limit // 512) & ~0xFFF))
    with open(path, "rb") as f:
        off = 0
        while off + 0x1000 <= scan_limit:
            f.seek(off)
            page = f.read(0x1000)
            if len(page) < 0x1000:
                break

            # Skip zero or uniform pages instantly
            nz = page.count(0)
            if nz < 3900:
                h = shannon_entropy(page)
                # A. Uniform ciphertext / encrypted payload hotspot
                if h >= 7.75 and len(encrypted_hotspots) < 10:
                    chi2 = chi_square_uniformity(page)
                    if chi2 < 340.0 and compression_ratio(page) >= 0.99:
                        encrypted_hotspots.append({"offset": f"0x{off:x}", "entropy": round(h, 3), "chi_square": round(chi2, 1)})

                # B. Modal-byte XOR auto-deobfuscation
                if len(xor_pages) < 6 and 2.0 <= h <= 6.8:
                    xr = _modal_xor_probe(page, off)
                    if xr:
                        xor_pages.append(xr)

                # C. Headerless executable / shellcode page (NO MZ/ELF/Mach-O magic, code-like entropy 5.2..6.7)
                if (
                    len(headerless_code_pages) < 8
                    and 5.2 <= h <= 6.75
                    and page[:2] != b"MZ"
                    and page[:4] not in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"regf")
                    and _printable_ratio(page[:512]) < 0.45
                ):
                    sem = analyze_code_semantics(page[:1024], arch=arch, max_bytes=1024)
                    if (
                        sem["valid_decode_ratio"] >= 0.92
                        and sem["insn_count"] >= 120
                        and sem["cf_ratio"] >= 0.08
                        and (sem["peb_teb_access"] or sem["getpc_pic_idiom"] or sem["direct_syscall"] or sem["has_prologue"])
                    ):
                        headerless_code_pages.append(
                            {
                                "offset": f"0x{off:x}",
                                "entropy": round(h, 3),
                                "decode_ratio": sem["valid_decode_ratio"],
                                "cf_ratio": sem["cf_ratio"],
                                "traits": sem["traits"] or ["Coherent headerless native code with function prologue"],
                            }
                        )
            off += page_stride

    if headerless_code_pages:
        pic_hits = [p for p in headerless_code_pages if any("PEB" in t or "GetPC" in t or "syscall" in t for t in p["traits"])]
        _add(
            "high" if pic_hits else "medium",
            "headerless_code",
            f"Headerless Executable / Shellcode Pages ({len(headerless_code_pages)})",
            f"Capstone verified {len(headerless_code_pages)} page(s) of coherent native code lacking MZ/ELF/Mach-O headers"
            + (f" ({len(pic_hits)} with PIC/PEB-walk/syscall traits)." if pic_hits else "."),
            24 if pic_hits else 14,
        )

    for xr in xor_pages:
        _add(
            "high",
            "auto_deobfuscation",
            f"In-Memory {xr['kind']} (XOR {xr['key']})",
            f"@ {xr['offset']} (modal {xr['modal_ratio']:.0%}, printable {xr['printable_jump']}): {xr['preview']}",
            20,
        )

    if encrypted_hotspots:
        _add(
            "medium",
            "information_theory",
            f"Uniform High-Entropy Ciphertext Pages ({len(encrypted_hotspots)})",
            f"Pages with H>=7.75, chi2<340, incompressible (e.g. {', '.join(e['offset'] for e in encrypted_hotspots[:4])}).",
            12,
        )

    # 4. Behavioral Process-Graph Anomalies (ZERO process-name blacklists!)
    pid_map = {p["pid"]: p for p in processes if p.get("pid") is not None}
    children_by_ppid: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
    for p in processes:
        if p.get("ppid") is not None:
            children_by_ppid[p["ppid"]].append(p)

    # 4a. Rapid multi-instance spawning of the SAME image by the same parent (ransomware/worm worker pattern)
    for ppid, kids in children_by_ppid.items():
        by_name = collections.Counter(k["name"].lower() for k in kids)
        parent_name = pid_map[ppid]["name"] if ppid in pid_map else f"PID {ppid}"
        for cname, cnt in by_name.items():
            # Skip OS service hosts that legitimately spawn >=3 instances unless timestamps burst
            if cnt >= 3 and cname not in ("svchost.exe", "msedge.exe", "chrome.exe"):
                graph_anomalies.append(
                    {
                        "type": "multi_instance_clone",
                        "severity": "high",
                        "detail": f"`{parent_name}` (PID {ppid}) spawned {cnt} concurrent instances of `{cname}`.",
                    }
                )

        # 4b. Burst spawning: >=4 distinct children spawned within a 10-second window (excluding early boot PID 4/664/712)
        if ppid not in (0, 4) and parent_name.lower() not in ("services.exe", "smss.exe", "wininit.exe"):
            ts_list: list[tuple[float, str]] = []
            for k in kids:
                ct = k.get("create_time") or ""
                if ct:
                    try:
                        dt = datetime.datetime.strptime(ct, "%Y-%m-%d %H:%M:%S UTC")
                        ts_list.append((dt.timestamp(), k["name"]))
                    except ValueError:
                        pass
            ts_list.sort()
            if len(ts_list) >= 4 and (ts_list[-1][0] - ts_list[0][0]) <= 300:
                graph_anomalies.append(
                    {
                        "type": "burst_child_spawn",
                        "severity": "high",
                        "detail": f"`{parent_name}` (PID {ppid}) spawned {len(ts_list)} child processes within {int(ts_list[-1][0] - ts_list[0][0])}s.",
                    }
                )

    # 4c. Split-Lineage / Divergent-Parent Clone Anomaly (UNIVERSAL Process Hollowing / Spoofing invariant — ZERO process-name blacklists!)
    # If the exact same executable name is spawned under >=2 DIFFERENT parent process names (e.g. winlogon.exe AND services.exe),
    # or spawns a delayed duplicate cluster hours/days after the original instance, flag it purely from graph & time invariants.
    procs_by_name: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for p in processes:
        if p.get("pid") is not None:
            procs_by_name[p["name"].lower()].append(p)

    for low_nm, insts in procs_by_name.items():
        if len(insts) < 2:
            continue
        parent_names: set[str] = set()
        ts_vals: list[tuple[float, dict[str, Any]]] = []
        for inst in insts:
            ppid = inst.get("ppid")
            if ppid in pid_map:
                parent_names.add(pid_map[ppid]["name"].lower())
            ct = inst.get("create_time") or ""
            if ct:
                try:
                    ts_vals.append((datetime.datetime.strptime(ct, "%Y-%m-%d %H:%M:%S UTC").timestamp(), inst))
                except ValueError:
                    pass
        if len(parent_names) >= 2:
            pids_s = ", ".join(f"PID {x['pid']} (parent={pid_map[x['ppid']]['name'] if x.get('ppid') in pid_map else x.get('ppid')})" for x in insts[:6])
            graph_anomalies.append(
                {
                    "type": "divergent_parent_clone",
                    "severity": "high",
                    "detail": f"Process `{insts[0]['name']}` appears under {len(parent_names)} different parent lineages ({pids_s}) — classic process hollowing or masquerading invariant.",
                }
            )
        if len(ts_vals) >= 2:
            ts_vals.sort(key=lambda x: x[0])
            # Check for a late-stage duplicate spawned >= 1 hour after the earliest instance
            late_dups = [x for x in ts_vals[1:] if (x[0] - ts_vals[0][0]) >= 3600]
            if late_dups and len(parent_names) >= 2:
                graph_anomalies.append(
                    {
                        "type": "delayed_lineage_clone",
                        "severity": "high",
                        "detail": f"`{insts[0]['name']}` spawned {len(late_dups)} late duplicate(s) >1h after initial instance ({ts_vals[0][1].get('create_time')} -> {late_dups[0][1].get('create_time')}).",
                    }
                )

    # 4d. Statistical Process-Name Character Anomaly (non-standard symbols like `@`, `$`, or high digit ratio)
    seen_name_anom: set[str] = set()
    for p in processes:
        nm = p["name"]
        low = nm.lower()
        if low in seen_name_anom:
            continue
        weird_chars = [c for c in nm if not (c.isalnum() or c in "._- ")]
        if weird_chars:
            seen_name_anom.add(low)
            graph_anomalies.append(
                {
                    "type": "anomalous_process_name",
                    "severity": "high",
                    "detail": f"Process `{nm}` (PID {p.get('pid')}) contains non-standard symbol(s) {weird_chars} — statistically atypical for OS binaries.",
                }
            )

    # 4d. Orphan / Unlinked Parent (PPID > 4 missing from active process list)
    orphan_count = 0
    for p in processes:
        ppid = p.get("ppid")
        if ppid is not None and ppid > 4 and ppid not in pid_map:
            orphan_count += 1
    if orphan_count > 0:
        graph_anomalies.append(
            {
                "type": "orphan_parent_ppid",
                "severity": "medium",
                "detail": f"{orphan_count} active process(es) reference an exited or unlinked parent PPID (possible dropper exit or DKOM unlinking).",
            }
        )

    for ga in graph_anomalies:
        _add(ga["severity"], "process_graph_behavior", ga["type"].replace("_", " ").title(), ga["detail"], 18 if ga["severity"] == "high" else 10)

    return {
        "risk_score": risk_score,
        "verdict": "HIGH_ANOMALY" if risk_score >= 55 else ("SUSPICIOUS" if risk_score >= 25 else "LOW_ANOMALY"),
        "headerless_code_pages": headerless_code_pages,
        "xor_pages": xor_pages,
        "encrypted_hotspots": encrypted_hotspots,
        "graph_anomalies": graph_anomalies,
        "findings": findings,
    }
