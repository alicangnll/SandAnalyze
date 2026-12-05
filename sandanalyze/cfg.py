"""Control Flow Graph (CFG) and function discovery engine powered by Capstone."""

from __future__ import annotations

import os
import struct
from collections import deque
from typing import Any

try:
    import capstone  # type: ignore
except ImportError:
    capstone = None

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

from sandanalyze.inspector import ELF_MACHINES, MACHO_CPUS, PE_MACHINES


X86_UNCOND_JMPS = {"jmp", "ljmp"}
X86_CALLS = {"call", "lcall"}
X86_RETS = {"ret", "retn", "retf", "iret", "iretd", "iretq", "hlt", "ud2"}
X86_COND_JMPS = {
    "ja", "jae", "jb", "jbe", "jc", "jcxz", "jecxz", "jrcxz", "je", "jg", "jge",
    "jl", "jle", "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge",
    "jnl", "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo",
    "js", "jz", "loop", "loope", "loopne",
}

ARM_UNCOND_JMPS = {"b", "br"}
ARM_CALLS = {"bl", "blx", "blr"}
ARM_RETS = {"ret", "retab", "retaa", "bx"}

MIPS_UNCOND_JMPS = {"j", "b", "jr"}
MIPS_CALLS = {"jal", "jalr", "bal", "jalx"}
MIPS_COND_JMPS = {
    "beq", "bne", "blez", "bgtz", "bltz", "bgez", "beqz", "bnez",
    "beql", "bnel", "blezl", "bgtzl", "bltzl", "bgezl", "bc1t", "bc1f",
}

RISCV_UNCOND_JMPS = {"j", "jr", "c.j", "c.jr"}
RISCV_CALLS = {"jal", "jalr", "call", "c.jal", "c.jalr"}
RISCV_RETS = {"ret", "ebreak", "c.ebreak"}
RISCV_COND_JMPS = {
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez",
    "blez", "bgez", "bltz", "bgtz", "bgt", "ble", "bgtu", "bleu",
    "c.beqz", "c.bnez",
}

PPC_UNCOND_JMPS = {"b", "ba", "bctr"}
PPC_CALLS = {"bl", "bla", "bctrl", "blrl"}
PPC_RETS = {"blr"}
PPC_COND_JMPS = {
    "beq", "bne", "blt", "bgt", "ble", "bge", "bso", "bns",
    "bdnz", "bdz", "bc", "bclr",
}

SPARC_UNCOND_JMPS = {"ba", "b", "jmp"}
SPARC_CALLS = {"call"}
SPARC_RETS = {"ret", "retl"}


def _get_capstone(arch: str, endian: str = "little"):
    if capstone is None:
        return None
    a = arch.lower()
    end_flag = capstone.CS_MODE_BIG_ENDIAN if endian == "big" else capstone.CS_MODE_LITTLE_ENDIAN
    if a in ("x86", "i386", "32"):
        return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    if a in ("x86_64", "amd64", "64"):
        return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if a in ("arm64", "aarch64"):
        return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | end_flag)
    if a == "arm":
        return capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | end_flag)
    if a in ("thumb", "arm_thumb"):
        return capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | end_flag)
    if a in ("mips64", "mips64el"):
        return capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 | end_flag)
    if a in ("mips", "mips32", "mipsel", "mips32el"):
        return capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | end_flag)
    if a in ("powerpc", "ppc", "ppc32"):
        return capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | end_flag)
    if a in ("powerpc64", "ppc64", "ppc64le"):
        return capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | end_flag)
    if a in ("risc-v", "riscv", "riscv64", "rv64") and hasattr(capstone, "CS_ARCH_RISCV"):
        c_flag = getattr(capstone, "CS_MODE_RISCVC", 0)
        return capstone.Cs(capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | c_flag)
    if a in ("riscv32", "rv32") and hasattr(capstone, "CS_ARCH_RISCV"):
        c_flag = getattr(capstone, "CS_MODE_RISCVC", 0)
        return capstone.Cs(capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV32 | c_flag)
    if a in ("sparc", "sparc64") and hasattr(capstone, "CS_ARCH_SPARC"):
        return capstone.Cs(capstone.CS_ARCH_SPARC, capstone.CS_MODE_BIG_ENDIAN)
    return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def _extract_code_image(path: str) -> tuple[bytes, int, int, str]:
    """Return (code_bytes, base_va, entry_va, arch_name)."""
    with open(path, "rb") as f:
        data = f.read()

    # PE
    if data[:2] == b"MZ" and len(data) >= 0x40:
        if pefile is not None:
            try:
                pe = pefile.PE(path)
                arch_name, _ = PE_MACHINES.get(pe.FILE_HEADER.Machine, ("x86_64", 64))
                image_base = pe.OPTIONAL_HEADER.ImageBase
                entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                for sec in pe.sections:
                    va = sec.VirtualAddress
                    vsize = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
                    if va <= entry_rva < va + vsize:
                        return sec.get_data(), image_base + va, image_base + entry_rva, arch_name
                mapped = pe.get_memory_mapped_image()
                return mapped, image_base, image_base + entry_rva, arch_name
            except Exception:
                pass

        # Pure-Python PE fallback
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 64 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            machine, num_sec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
            arch_name, _ = PE_MACHINES.get(machine, ("x86_64", 64))
            opt_off = e_lfanew + 24
            opt_magic = struct.unpack_from("<H", data, opt_off)[0]
            entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
            image_base = (
                struct.unpack_from("<Q", data, opt_off + 24)[0]
                if opt_magic == 0x20B
                else struct.unpack_from("<I", data, opt_off + 28)[0]
            )
            sec_off = opt_off + opt_size
            for i in range(min(num_sec, 64)):
                off = sec_off + i * 40
                if off + 40 > len(data):
                    break
                _, vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<8sIIII", data, off)
                if vaddr <= entry_rva < vaddr + max(vsize, raw_size):
                    sec_data = data[raw_ptr : raw_ptr + raw_size]
                    return sec_data, image_base + vaddr, image_base + entry_rva, arch_name

    # ELF
    if data[:4] == b"\x7fELF" and len(data) >= 52:
        bits = 64 if data[4] == 2 else 32
        endian = "<" if data[5] == 1 else ">"
        if bits == 64 and len(data) >= 64:
            _, e_machine, _, e_entry, _, _ = struct.unpack_from(f"{endian}HHIQQQ", data, 16)
        else:
            _, e_machine, _, e_entry, _, _ = struct.unpack_from(f"{endian}HHIIII", data, 16)
        arch_name, _ = ELF_MACHINES.get(e_machine, ("x86_64", "64-bit"))
        # If e_entry maps directly into file bytes (PIE), base=0
        if 0 <= e_entry < len(data):
            return data, 0, e_entry, arch_name
        # Typical non-PIE ELF base
        base = e_entry & ~0xFFF
        off = e_entry - base
        if off < len(data):
            return data, base, e_entry, arch_name
        return data, 0, 0, arch_name

    # Mach-O
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        magic = struct.unpack_from("<I", data, 0)[0]
        endian = "<" if magic in (0xFEEDFACE, 0xFEEDFACF) else ">"
        cputype = struct.unpack_from(f"{endian}I", data, 4)[0]
        arch_name, _ = MACHO_CPUS.get(cputype, ("ARM64", 64))
        start = 0x1000 if len(data) > 0x1000 else 0
        return data[start:], start, start, arch_name

    return data, 0, 0, "x86"


def _parse_imm_target(op_str: str) -> int | None:
    s = op_str.strip()
    if s.startswith("#"):
        s = s[1:].strip()
    if "," in s:
        s = s.split(",")[-1].strip()
        if s.startswith("#"):
            s = s[1:].strip()
    if s.startswith("0x") or s.startswith("-0x"):
        try:
            return int(s, 16)
        except ValueError:
            return None
    return None


def _classify_insn(mnemonic: str, arch: str, op_str: str = "") -> str:
    m = mnemonic.lower()
    a = arch.lower()
    ops_l = op_str.lower()

    if a.startswith("arm") or a == "thumb":
        if m in ARM_RETS or (m in ("pop", "ldmfd", "ldmia") and "pc" in ops_l):
            return "ret"
        if m in ARM_CALLS:
            return "call"
        if m in ARM_UNCOND_JMPS:
            return "uncond_jmp"
        if m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz", "beq", "bne", "blt", "bgt", "ble", "bge", "blo", "bhi", "bls", "bhs"):
            return "cond_jmp"
        return "normal"

    if a.startswith("mips"):
        if m == "jr" and ("$ra" in ops_l or "$31" in ops_l):
            return "ret"
        if m in MIPS_CALLS:
            return "call"
        if m in MIPS_UNCOND_JMPS:
            return "uncond_jmp"
        if m in MIPS_COND_JMPS:
            return "cond_jmp"
        return "normal"

    if "risc" in a or a.startswith("rv"):
        if m in RISCV_RETS or (m in ("jr", "c.jr", "jalr") and "ra" in ops_l and "zero" in ops_l):
            return "ret"
        if m in RISCV_CALLS:
            return "call"
        if m in RISCV_UNCOND_JMPS:
            return "uncond_jmp"
        if m in RISCV_COND_JMPS:
            return "cond_jmp"
        return "normal"

    if a.startswith("ppc") or a.startswith("powerpc"):
        if m in PPC_RETS:
            return "ret"
        if m in PPC_CALLS:
            return "call"
        if m in PPC_UNCOND_JMPS:
            return "uncond_jmp"
        if m in PPC_COND_JMPS:
            return "cond_jmp"
        return "normal"

    if a.startswith("sparc"):
        if m in SPARC_RETS:
            return "ret"
        if m in SPARC_CALLS:
            return "call"
        if m in SPARC_UNCOND_JMPS:
            return "uncond_jmp"
        if m.startswith("b") and len(m) >= 2:
            return "cond_jmp"
        return "normal"

    if m in X86_RETS:
        return "ret"
    if m in X86_CALLS:
        return "call"
    if m in X86_UNCOND_JMPS:
        return "uncond_jmp"
    if m in X86_COND_JMPS:
        return "cond_jmp"
    return "normal"


def _extract_elf_known_functions(path: str, base_va: int, end_va: int) -> dict[int, str]:
    """Extract function names & addresses from ELF .symtab / .dynsym without external deps."""
    known: dict[int, str] = {}
    try:
        with open(path, "rb") as f:
            data = f.read()
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return known
        is64 = data[4] == 2
        endian = ">" if data[5] == 2 else "<"
        if is64:
            e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 58)
        else:
            e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 46)
        if not e_shoff or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(data):
            return known

        shdrs = []
        for i in range(min(e_shnum, 256)):
            so = e_shoff + i * e_shentsize
            if is64:
                sh_name, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, so)
            else:
                sh_name, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(f"{endian}IIIIIIIIII", data, so)
            shdrs.append((sh_type, sh_off, sh_size, sh_link, sh_entsize))

        for sh_type, sh_off, sh_size, sh_link, sh_entsize in shdrs:
            if sh_type not in (2, 11) or sh_entsize == 0 or sh_link >= len(shdrs):
                continue  # SHT_SYMTAB=2, SHT_DYNSYM=11
            _, str_off, str_size, _, _ = shdrs[sh_link]
            strtab = data[str_off : str_off + str_size]
            count = min(sh_size // sh_entsize, 8000)
            for j in range(count):
                eo = sh_off + j * sh_entsize
                if eo + sh_entsize > len(data):
                    break
                if is64:
                    st_name, st_info, _, _, st_value, _ = struct.unpack_from(f"{endian}IBBHQQ", data, eo)
                else:
                    st_name, st_value, _, st_info, _, _ = struct.unpack_from(f"{endian}IIIBBH", data, eo)
                st_type = st_info & 0xF
                if st_type == 2 and base_va <= st_value < end_va and st_name < len(strtab):  # STT_FUNC=2
                    end_nul = strtab.find(b"\x00", st_name)
                    nm = strtab[st_name : end_nul if end_nul != -1 else st_name + 64].decode("utf-8", errors="replace")
                    if nm and st_value not in known:
                        known[st_value] = nm
    except Exception:
        pass
    return known


def _extract_pe_known_functions(path: str, base_va: int, end_va: int) -> dict[int, str]:
    """Extract exact function starts from PE .pdata (Exception table), Exports, and TLS callbacks."""
    known: dict[int, str] = {}
    if pefile is None:
        return known
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            ]
        )
        ib = pe.OPTIONAL_HEADER.ImageBase

        # 1. Exports (real function names)
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                va = ib + exp.address
                if base_va <= va < end_va:
                    name = exp.name.decode("utf-8", errors="replace") if exp.name else f"ord_{exp.ordinal}"
                    known[va] = name

        # 2. 64-bit .pdata Exception Directory (exact function boundaries)
        if hasattr(pe, "DIRECTORY_ENTRY_EXCEPTION") and pe.DIRECTORY_ENTRY_EXCEPTION:
            for entry in pe.DIRECTORY_ENTRY_EXCEPTION:
                va = ib + entry.struct.BeginAddress
                if base_va <= va < end_va and va not in known:
                    known[va] = f"sub_{va:x}"

        # 3. TLS Callbacks
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            cb_va = getattr(pe.DIRECTORY_ENTRY_TLS.struct, "AddressOfCallBacks", 0)
            if cb_va:
                ptr_sz = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
                fmt = "<Q" if ptr_sz == 8 else "<I"
                rva = cb_va - ib
                for idx in range(32):
                    raw = pe.get_data(rva + idx * ptr_sz, ptr_sz)
                    if len(raw) < ptr_sz:
                        break
                    fn_va = struct.unpack(fmt, raw)[0]
                    if fn_va == 0:
                        break
                    if base_va <= fn_va < end_va and fn_va not in known:
                        known[fn_va] = f"tls_callback_{idx}"
    except Exception:
        pass
    return known


def _discover_functions(
    md: Any,
    code: bytes,
    base_va: int,
    entry_va: int,
    arch: str,
    max_functions: int = 5000,
    known_functions: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    end_va = base_va + len(code)
    found: dict[int, str] = {}
    if base_va <= entry_va < end_va:
        found[entry_va] = "entry_point"

    if known_functions:
        for addr, name in known_functions.items():
            if base_va <= addr < end_va and addr not in found:
                found[addr] = name

    # Enable skipdata during linear scan so jump tables / padding never halt discovery early
    prev_skip = getattr(md, "skipdata", False)
    try:
        md.skipdata = True
        scan_bytes = code[: 2 * 1024 * 1024]
        prev_mnem = ""
        prev_op = ""
        prev_addr = 0
        for insn in md.disasm(scan_bytes, base_va):
            mnem = insn.mnemonic.lower()
            if mnem == ".byte":
                prev_mnem = ""
                continue
            op = insn.op_str.lower()
            kind = _classify_insn(mnem, arch, op)
            if kind == "call":
                tgt = _parse_imm_target(op)
                if tgt is not None and base_va <= tgt < end_va and tgt not in found:
                    found[tgt] = f"sub_{tgt:x}"
                    if len(found) >= max_functions:
                        break
            # Detect x86/x64 frame prologues (push ebp/rbp; mov ebp/rbp, esp/rsp)
            if prev_mnem == "push" and prev_op in ("ebp", "rbp") and mnem == "mov" and op in ("ebp, esp", "rbp, rsp"):
                if prev_addr not in found and len(found) < max_functions:
                    found[prev_addr] = f"sub_{prev_addr:x}"
            # Detect ARM64 frame prologues (stp x29, x30, [sp, ...])
            elif arch == "arm64" and mnem == "stp" and op.startswith("x29, x30"):
                if insn.address not in found and len(found) < max_functions:
                    found[insn.address] = f"sub_{insn.address:x}"
            prev_mnem, prev_op, prev_addr = mnem, op, insn.address
    finally:
        md.skipdata = prev_skip

    ordered = sorted(found.items(), key=lambda kv: (0 if kv[0] == entry_va else 1, kv[0]))
    return [{"address": f"0x{addr:x}", "addr_int": addr, "name": name} for addr, name in ordered]


def _build_function_cfg(
    md: Any,
    code: bytes,
    base_va: int,
    start_va: int,
    arch: str,
    max_blocks: int = 120,
    max_insns_per_block: int = 60,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    end_va = base_va + len(code)
    if not (base_va <= start_va < end_va):
        return [], []

    # Step 1: Recursive descent disassembly to collect instructions and branch targets
    insns_by_addr: dict[int, dict[str, Any]] = {}
    leaders: set[int] = {start_va}
    worklist: deque[int] = deque([start_va])
    visited_starts: set[int] = set()
    total_insns = 0
    max_total_insns = 700

    while worklist and len(visited_starts) < max_blocks * 2 and total_insns < max_total_insns:
        cur = worklist.popleft()
        if cur in visited_starts or not (base_va <= cur < end_va):
            continue
        visited_starts.add(cur)

        offset = cur - base_va
        chunk = code[offset : min(len(code), offset + 512)]
        step_count = 0
        for insn in md.disasm(chunk, cur):
            if step_count >= max_insns_per_block or total_insns >= max_total_insns:
                break
            if insn.address in insns_by_addr:
                break

            kind = _classify_insn(insn.mnemonic, arch, insn.op_str)
            target = _parse_imm_target(insn.op_str) if kind in ("cond_jmp", "uncond_jmp", "call") else None
            next_addr = insn.address + insn.size

            insns_by_addr[insn.address] = {
                "address": insn.address,
                "addr_hex": f"0x{insn.address:x}",
                "size": insn.size,
                "next_addr": next_addr,
                "bytes": insn.bytes.hex(" "),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "kind": kind,
                "target": target,
            }
            step_count += 1
            total_insns += 1

            if kind == "ret":
                break
            if kind == "uncond_jmp":
                if target is not None and base_va <= target < end_va:
                    leaders.add(target)
                    worklist.append(target)
                break
            if kind == "cond_jmp":
                if target is not None and base_va <= target < end_va:
                    leaders.add(target)
                    worklist.append(target)
                if base_va <= next_addr < end_va:
                    leaders.add(next_addr)
                    worklist.append(next_addr)
                break

    if not insns_by_addr:
        return [], []

    # Step 2: Group instructions into basic blocks
    valid_leaders = sorted(a for a in leaders if a in insns_by_addr)
    if start_va in insns_by_addr and start_va not in valid_leaders:
        valid_leaders.insert(0, start_va)

    blocks_map: dict[int, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[int, int, str]] = set()

    for leader in valid_leaders[:max_blocks]:
        block_insns: list[dict[str, Any]] = []
        cur = leader
        while cur in insns_by_addr and len(block_insns) < max_insns_per_block:
            if cur != leader and cur in leaders:
                break
            ins = insns_by_addr[cur]
            block_insns.append(ins)
            if ins["kind"] in ("ret", "uncond_jmp", "cond_jmp"):
                break
            cur = ins["next_addr"]

        if not block_insns:
            continue

        blocks_map[leader] = {
            "id": f"blk_{leader:x}",
            "address": f"0x{leader:x}",
            "addr_int": leader,
            "is_entry": leader == start_va,
            "instructions": [
                {
                    "address": i["addr_hex"],
                    "mnemonic": i["mnemonic"],
                    "op_str": i["op_str"],
                    "kind": i["kind"],
                    "target": f"0x{i['target']:x}" if i["target"] is not None else None,
                }
                for i in block_insns
            ],
        }

    # Step 3: Build edges between existing basic blocks
    for leader, blk in blocks_map.items():
        last_addr = int(blk["instructions"][-1]["address"], 16)
        last = insns_by_addr[last_addr]
        kind = last["kind"]
        target = last["target"]
        nxt = last["next_addr"]

        def _add_edge(dst: int, etype: str) -> None:
            if dst in blocks_map and (leader, dst, etype) not in seen_edges:
                seen_edges.add((leader, dst, etype))
                edges.append(
                    {
                        "from": f"blk_{leader:x}",
                        "to": f"blk_{dst:x}",
                        "type": etype,  # true | false | unconditional
                    }
                )

        if kind == "cond_jmp":
            if target is not None:
                _add_edge(target, "true")
            _add_edge(nxt, "false")
        elif kind == "uncond_jmp":
            if target is not None:
                _add_edge(target, "unconditional")
        elif kind != "ret":
            _add_edge(nxt, "unconditional")

    # Step 4: Hierarchical top-to-bottom layout (BFS layering)
    adj: dict[str, list[str]] = {b["id"]: [] for b in blocks_map.values()}
    for e in edges:
        adj[e["from"]].append(e["to"])

    entry_id = f"blk_{start_va:x}"
    layer_of: dict[str, int] = {}
    q: deque[str] = deque()
    if entry_id in adj:
        layer_of[entry_id] = 0
        q.append(entry_id)

    while q:
        u = q.popleft()
        for v in adj.get(u, []):
            if v not in layer_of:
                layer_of[v] = layer_of[u] + 1
                q.append(v)

    max_layer = max(layer_of.values(), default=0)
    for b in blocks_map.values():
        if b["id"] not in layer_of:
            max_layer += 1
            layer_of[b["id"]] = max_layer

    layers: dict[int, list[dict[str, Any]]] = {}
    for b in blocks_map.values():
        layers.setdefault(layer_of[b["id"]], []).append(b)

    node_w = 290
    h_gap = 44
    v_gap = 56
    y_cursor = 28

    positioned_blocks: list[dict[str, Any]] = []
    for lyr in sorted(layers.keys()):
        row = sorted(layers[lyr], key=lambda x: x["addr_int"])
        row_width = len(row) * node_w + max(0, len(row) - 1) * h_gap
        start_x = max(28, int((1100 - row_width) / 2))
        max_h = 0
        for idx, b in enumerate(row):
            h = 30 + len(b["instructions"]) * 18 + 10
            max_h = max(max_h, h)
            b["x"] = start_x + idx * (node_w + h_gap)
            b["y"] = y_cursor
            b["width"] = node_w
            b["height"] = h
            positioned_blocks.append(b)
        y_cursor += max_h + v_gap

    return positioned_blocks, edges


def analyze_cfg(path: str, target_addr: int | None = None) -> dict[str, Any]:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    from sandanalyze.dex_analyzer import analyze_dex_cfg, load_dex_bytes

    if load_dex_bytes(path) is not None:
        return analyze_dex_cfg(path, target_addr=target_addr)

    if capstone is None:
        return {
            "filename": os.path.basename(path),
            "error": "Capstone is not installed.",
            "functions": [],
            "blocks": [],
            "edges": [],
        }

    code, base_va, entry_va, arch = _extract_code_image(path)
    endian = "little"
    try:
        with open(path, "rb") as _ef:
            hdr = _ef.read(8)
        if hdr[:4] == b"\x7fELF" and len(hdr) >= 6 and hdr[5] == 2:
            endian = "big"
        elif hdr[:4] in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
            endian = "big"
    except Exception:
        pass
    md = _get_capstone(arch, endian=endian)
    if md is None:
        return {"filename": os.path.basename(path), "error": "Unsupported architecture", "functions": [], "blocks": [], "edges": []}

    known_fns = _extract_pe_known_functions(path, base_va, base_va + len(code))
    if not known_fns:
        known_fns = _extract_elf_known_functions(path, base_va, base_va + len(code))
    # Enrich with Go .gopclntab function names and demangle Rust symbols
    try:
        from sandanalyze.gorust_analyzer import demangle_rust_symbol, extract_go_functions
        go_fns = extract_go_functions(path)
        for va, nm in go_fns.items():
            if base_va <= va < base_va + len(code) and va not in known_fns:
                known_fns[va] = nm
        known_fns = {va: demangle_rust_symbol(nm) for va, nm in known_fns.items()}
    except Exception:
        pass
    functions = _discover_functions(md, code, base_va, entry_va, arch, known_functions=known_fns)
    start_va = target_addr if target_addr is not None else (functions[0]["addr_int"] if functions else entry_va)
    blocks, edges = _build_function_cfg(md, code, base_va, start_va, arch)

    active_fn = next((f for f in functions if f["addr_int"] == start_va), {"address": f"0x{start_va:x}", "name": f"sub_{start_va:x}"})

    return {
        "filename": os.path.basename(path),
        "arch": arch,
        "base_address": f"0x{base_va:x}",
        "entry_point": f"0x{entry_va:x}",
        "active_function": {"address": active_fn["address"], "name": active_fn["name"]},
        "functions": [{"address": f["address"], "name": f["name"]} for f in functions],
        "block_count": len(blocks),
        "edge_count": len(edges),
        "blocks": blocks,
        "edges": edges,
    }
