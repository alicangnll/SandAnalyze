"""Multi-architecture Capstone-based Pseudo-C decompiler.

Supports x86, x86_64, ARM, ARM64 (AArch64), MIPS (32/64), RISC-V (32/64),
PowerPC (32/64), and SPARC. Lifts Capstone basic blocks into structured,
IDA-style C pseudo-code with ABI calling-convention awareness, stack local
variable recovery, PE IAT import & string literal resolution, loop back-edge
detection, SIMD/FP lifting, and register-argument propagation.
"""

from __future__ import annotations

import re
from typing import Any

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

from sandanalyze.cfg import analyze_cfg


# Architecture ABI metadata
def _get_arch_profile(arch: str, is_pe: bool = False) -> dict[str, Any]:
    a = arch.lower()
    if a in ("x86_64", "amd64"):
        return {
            "family": "x86",
            "bits": 64,
            "ret_reg": "rax",
            "ret_type": "int64_t",
            "cc": "__fastcall" if is_pe else "__sysv_abi",
            "arg_regs": ["rcx", "rdx", "r8", "r9"] if is_pe else ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            "sp": {"rsp"},
            "fp": {"rbp"},
            "zero": set(),
            "syscall_reg": "rax",
        }
    if a in ("x86", "i386"):
        return {
            "family": "x86",
            "bits": 32,
            "ret_reg": "eax",
            "ret_type": "int32_t",
            "cc": "__cdecl",
            "arg_regs": [],
            "sp": {"esp"},
            "fp": {"ebp"},
            "zero": set(),
            "syscall_reg": "eax",
        }
    if a in ("arm64", "aarch64"):
        return {
            "family": "arm64",
            "bits": 64,
            "ret_reg": "x0",
            "ret_type": "int64_t",
            "cc": "__aapcs64",
            "arg_regs": ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            "sp": {"sp"},
            "fp": {"x29", "fp"},
            "zero": {"xzr", "wzr"},
            "syscall_reg": "x8",
        }
    if a in ("arm", "thumb", "arm_thumb"):
        return {
            "family": "arm",
            "bits": 32,
            "ret_reg": "r0",
            "ret_type": "int32_t",
            "cc": "__aapcs",
            "arg_regs": ["r0", "r1", "r2", "r3"],
            "sp": {"sp", "r13"},
            "fp": {"fp", "r11", "r7"},
            "zero": set(),
            "syscall_reg": "r7",
        }
    if a.startswith("mips"):
        bits = 64 if "64" in a else 32
        return {
            "family": "mips",
            "bits": bits,
            "ret_reg": "$v0",
            "ret_type": "int64_t" if bits == 64 else "int32_t",
            "cc": "__mips_n64" if bits == 64 else "__mips_o32",
            "arg_regs": ["$a0", "$a1", "$a2", "$a3"],
            "sp": {"$sp", "$29"},
            "fp": {"$fp", "$s8", "$30"},
            "zero": {"$zero", "$0"},
            "syscall_reg": "$v0",
        }
    if "risc" in a or a.startswith("rv"):
        bits = 32 if "32" in a else 64
        return {
            "family": "riscv",
            "bits": bits,
            "ret_reg": "a0",
            "ret_type": "int64_t" if bits == 64 else "int32_t",
            "cc": "__riscv",
            "arg_regs": ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
            "sp": {"sp", "x2"},
            "fp": {"s0", "fp", "x8"},
            "zero": {"zero", "x0"},
            "syscall_reg": "a7",
        }
    if a.startswith("ppc") or a.startswith("powerpc"):
        bits = 64 if "64" in a else 32
        return {
            "family": "ppc",
            "bits": bits,
            "ret_reg": "r3",
            "ret_type": "int64_t" if bits == 64 else "int32_t",
            "cc": "__ppc_sysv",
            "arg_regs": ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
            "sp": {"r1"},
            "fp": {"r31"},
            "zero": set(),
            "syscall_reg": "r0",
        }
    return {
        "family": "generic",
        "bits": 64,
        "ret_reg": "r0",
        "ret_type": "int64_t",
        "cc": "",
        "arg_regs": [],
        "sp": {"sp"},
        "fp": {"fp"},
        "zero": set(),
        "syscall_reg": "r0",
    }


_COND_OPS = {
    # x86 / x86_64
    "je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
    "jl": "<", "jnge": "<", "jle": "<=", "jng": "<=",
    "jg": ">", "jnle": ">", "jge": ">=", "jnl": ">=",
    "jb": "<", "jc": "<", "jnae": "<", "jbe": "<=", "jna": "<=",
    "ja": ">", "jnbe": ">", "jae": ">=", "jnb": ">=", "jnc": ">=",
    "js": "< 0", "jns": ">= 0",
    # ARM / ARM64
    "b.eq": "==", "beq": "==", "b.ne": "!=", "bne": "!=",
    "b.lt": "<", "blt": "<", "b.le": "<=", "ble": "<=",
    "b.gt": ">", "bgt": ">", "b.ge": ">=", "bge": ">=",
    "b.lo": "<", "blo": "<", "b.cc": "<", "bcc": "<",
    "b.hi": ">", "bhi": ">", "b.ls": "<=", "bls": "<=",
    "b.hs": ">=", "bhs": ">=", "b.cs": ">=", "bcs": ">=",
    "b.mi": "< 0", "b.pl": ">= 0",
    # PowerPC / SPARC
    "bdnz": "--ctr != 0", "bdz": "--ctr == 0",
}

_CC_SUFFIX = {
    "e": "==", "z": "==", "ne": "!=", "nz": "!=",
    "l": "<", "lt": "<", "le": "<=", "g": ">", "gt": ">", "ge": ">=",
    "b": "<", "lo": "<", "be": "<=", "ls": "<=", "a": ">", "hi": ">", "ae": ">=", "hs": ">=",
    "s": "< 0", "ns": ">= 0", "eq": "==",
}

_DIRECT_BRANCH_2OP = {
    # MIPS / RISC-V: beq r1, r2, target
    "beq": "==", "beql": "==",
    "bne": "!=", "bnel": "!=",
    "blt": "<", "bltu": "<",
    "bge": ">=", "bgeu": ">=",
    "bgt": ">", "bgtu": ">",
    "ble": "<=", "bleu": "<=",
}

_DIRECT_BRANCH_1OP = {
    # MIPS / RISC-V / ARM64: beqz r1, target / cbz r1, target
    "beqz": "== 0", "c.beqz": "== 0", "cbz": "== 0",
    "bnez": "!= 0", "c.bnez": "!= 0", "cbnz": "!= 0",
    "blez": "<= 0", "blezl": "<= 0",
    "bgtz": "> 0", "bgtzl": "> 0",
    "bltz": "< 0", "bltzl": "< 0",
    "bgez": ">= 0", "bgezl": ">= 0",
}

_BIN_OPS = {
    # Generic / x86 / ARM / MIPS / RISC-V / PPC
    "add": "+", "adds": "+", "addi": "+", "addiu": "+", "addu": "+", "daddu": "+", "daddiu": "+", "addw": "+", "addiw": "+", "c.add": "+", "c.addi": "+",
    "sub": "-", "subs": "-", "subi": "-", "subu": "-", "dsubu": "-", "subw": "-", "subf": "-", "c.sub": "-",
    "and": "&", "ands": "&", "andi": "&", "c.and": "&", "c.andi": "&",
    "or": "|", "orr": "|", "ori": "|", "oris": "|", "c.or": "|",
    "xor": "^", "eor": "^", "xori": "^", "xoris": "^", "c.xor": "^",
    "shl": "<<", "sal": "<<", "lsl": "<<", "sll": "<<", "slli": "<<", "sllv": "<<", "slw": "<<", "dsll": "<<", "c.slli": "<<",
    "shr": ">>", "lsr": ">>", "srl": ">>", "srli": ">>", "srlv": ">>", "srw": ">>", "dsrl": ">>", "c.srli": ">>",
    "sar": ">>", "asr": ">>", "sra": ">>", "srai": ">>", "srav": ">>", "sraw": ">>", "dsra": ">>", "c.srai": ">>",
    "imul": "*", "mul": "*", "muls": "*", "mulw": "*", "mullw": "*", "mulli": "*",
    "udiv": "/", "sdiv": "/", "divu": "/", "divw": "/",
    "rem": "%", "remu": "%", "remw": "%",
}

_FP_BIN_OPS = {
    "addss": "+", "addsd": "+", "vaddss": "+", "vaddsd": "+", "fadd": "+", "add.s": "+", "add.d": "+",
    "subss": "-", "subsd": "-", "vsubss": "-", "vsubsd": "-", "fsub": "-", "sub.s": "-", "sub.d": "-",
    "mulss": "*", "mulsd": "*", "vmulss": "*", "vmulsd": "*", "fmul": "*", "mul.s": "*", "mul.d": "*",
    "divss": "/", "divsd": "/", "vdivss": "/", "vdivsd": "/", "fdiv": "/", "div.s": "/", "div.d": "/",
}

_LOAD_CASTS = {
    "lb": "int8_t", "lbu": "uint8_t", "lbz": "uint8_t", "ldrb": "uint8_t", "ldrsb": "int8_t",
    "lh": "int16_t", "lhu": "uint16_t", "lhz": "uint16_t", "ldrh": "uint16_t", "ldrsh": "int16_t",
    "lw": "int32_t", "lwu": "uint32_t", "lwz": "uint32_t", "ldrsw": "int32_t", "c.lw": "int32_t",
    "ld": "int64_t", "c.ld": "int64_t", "ldr": "uintptr_t",
}

_STORE_CASTS = {
    "sb": "uint8_t", "stb": "uint8_t", "strb": "uint8_t",
    "sh": "uint16_t", "sth": "uint16_t", "strh": "uint16_t",
    "sw": "uint32_t", "stw": "uint32_t", "c.sw": "uint32_t",
    "sd": "uint64_t", "std": "uint64_t", "c.sd": "uint64_t", "str": "uintptr_t",
}


def _load_pe_context(path: str) -> tuple[bool, dict[int, str], bytes, int]:
    """Return (is_pe, iat_map, mapped_image, image_base), cached per file version."""
    from sandanalyze.cache import DEX_PARSE_CACHE, file_fingerprint

    fp = file_fingerprint(path)

    def _build() -> tuple[bool, dict[int, str], bytes, int]:
        iat: dict[int, str] = {}
        if pefile is None:
            return False, iat, b"", 0
        try:
            with open(path, "rb") as f:
                if f.read(2) != b"MZ":
                    return False, iat, b"", 0
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            image_base = pe.OPTIONAL_HEADER.ImageBase
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.address:
                            name = imp.name.decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                            iat[imp.address] = name
            # Map only the span the sections really occupy (declared image sizes are attacker-controlled
            # and the result is cached).
            span = max((s.VirtualAddress + max(s.SizeOfRawData, s.Misc_VirtualSize)) for s in pe.sections) if pe.sections else 0x10000
            mapped = pe.get_memory_mapped_image(max_virtual_address=min(0x10000000, span + 0x1000))
            return True, iat, mapped, image_base
        except Exception:
            return False, iat, b"", 0

    return DEX_PARSE_CACHE.get_or_compute(("pe_ctx", fp), _build)


def _try_read_string_at(va: int, mapped: bytes, image_base: int) -> str | None:
    if not mapped or va < image_base:
        return None
    rva = va - image_base
    if rva <= 0 or rva + 4 >= len(mapped):
        return None
    chunk = mapped[rva : rva + 96]

    # Try ASCII C-string (including 2-char mode/format strings like "rb", "wb", "%s")
    end = chunk.find(b"\x00")
    if end >= 2:
        cand = chunk[:end]
        if all(32 <= b <= 126 or b in (9, 10, 13) for b in cand) and (end >= 3 or all(32 <= b <= 126 for b in cand)):
            escaped = cand.decode("ascii").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
            return f'"{escaped}"'

    # Try UTF-16LE wide string
    if len(chunk) >= 8 and chunk[1] == 0 and 32 <= chunk[0] <= 126:
        chars: list[str] = []
        for i in range(0, len(chunk) - 1, 2):
            lo, hi = chunk[i], chunk[i + 1]
            if lo == 0 and hi == 0:
                break
            if hi == 0 and 32 <= lo <= 126:
                chars.append(chr(lo))
            else:
                chars = []
                break
        if len(chars) >= 3:
            s = "".join(chars).replace("\\", "\\\\").replace('"', '\\"')
            return f'L"{s}"'
    return None


def _split_operands(op_str: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch in ("[", "{", "("):
            depth += 1
        elif ch in ("]", "}", ")"):
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _format_operand(
    op: str,
    profile: dict[str, Any],
    locals_set: set[str],
    args_set: set[str],
    iat_map: dict[int, str],
    mapped: bytes,
    image_base: int,
    rip_next: int = 0,
    cast_override: str | None = None,
) -> str:
    s = op.strip()
    if s.startswith("#"):
        s = s[1:].strip()

    # Zero register normalization (ARM64 xzr/wzr, MIPS $zero/$0, RISC-V zero/x0)
    if s.lower() in profile["zero"]:
        return "0"

    # Immediate address string lookup (for x86 `push 0x40a100` / `mov eax, 0x40a100`)
    if re.match(r"^0x[0-9a-fA-F]{4,}$", s):
        val = int(s, 16)
        lit = _try_read_string_at(val, mapped, image_base)
        if lit:
            return lit

    # RIP-relative memory access: qword ptr [rip + 0x1234] (dereference, NOT lea string addr)
    m_rip = re.search(r"(?:(byte|word|dword|qword)\s+ptr\s+)?\[\s*rip\s*([+-])\s*0x([0-9a-fA-F]+)\s*\]", s, re.I)
    if m_rip and rip_next:
        sign = 1 if m_rip.group(2) == "+" else -1
        target = rip_next + sign * int(m_rip.group(3), 16)
        if target in iat_map:
            return iat_map[target]
        ctype = cast_override or {"byte": "uint8_t", "word": "uint16_t", "dword": "uint32_t", "qword": "uint64_t"}.get(
            (m_rip.group(1) or "qword").lower(), "uint64_t"
        )
        return f"*({ctype} *)0x{target:x}"

    # Direct absolute memory access: dword ptr [0x40a100]
    m_abs = re.search(r"(?:(byte|word|dword|qword)\s+ptr\s+)?\[\s*0x([0-9a-fA-F]+)\s*\]", s, re.I)
    if m_abs:
        addr = int(m_abs.group(2), 16)
        if addr in iat_map:
            return iat_map[addr]
        ctype = cast_override or {"byte": "uint8_t", "word": "uint16_t", "dword": "uint32_t", "qword": "uint64_t"}.get(
            (m_abs.group(1) or "dword").lower(), "uintptr_t"
        )
        return f"*({ctype} *)0x{addr:x}"

    # MIPS / RISC-V / PPC base-displacement memory: -0x10($fp), 0x18($sp), 8(sp), -4(r31)
    m_disp = re.match(r"^(-?(?:0x[0-9a-fA-F]+|\d+))\s*\(\s*([^)]+)\s*\)$", s)
    if m_disp:
        off_val = int(m_disp.group(1), 0)
        base_reg = m_disp.group(2).strip()
        base_l = base_reg.lower()
        if base_l in profile["fp"] and off_val < 0:
            vname = f"var_{abs(off_val):x}"
            locals_set.add(vname)
            return vname
        if base_l in profile["fp"] and off_val > 0:
            aname = f"arg_{off_val:x}"
            args_set.add(aname)
            return aname
        if base_l in profile["sp"] and off_val >= 0:
            vname = f"stack_{off_val:x}"
            locals_set.add(vname)
            return vname
        ctype = cast_override or "uintptr_t"
        sign_str = f" + 0x{off_val:x}" if off_val > 0 else (f" - 0x{abs(off_val):x}" if off_val < 0 else "")
        return f"*({ctype} *)({base_reg}{sign_str})"

    # ARM / ARM64 bracket memory: [sp, #0x10], [x29, #-0x8], [r0, #4]!
    m_arm_mem = re.match(r"^\[\s*([^,\]]+)\s*(?:,\s*#?(-?(?:0x[0-9a-fA-F]+|\d+|[a-zA-Z0-9_]+)))?\s*\]!?$", s)
    if m_arm_mem and profile["family"] in ("arm", "arm64"):
        base_reg = m_arm_mem.group(1).strip()
        disp_str = m_arm_mem.group(2)
        base_l = base_reg.lower()
        if disp_str is not None:
            try:
                off_val = int(disp_str, 0)
                if base_l in profile["fp"] and off_val < 0:
                    vname = f"var_{abs(off_val):x}"
                    locals_set.add(vname)
                    return vname
                if base_l in profile["fp"] and off_val > 0:
                    aname = f"arg_{off_val:x}"
                    args_set.add(aname)
                    return aname
                if base_l in profile["sp"] and off_val >= 0:
                    vname = f"stack_{off_val:x}"
                    locals_set.add(vname)
                    return vname
                sign_str = f" + 0x{off_val:x}" if off_val > 0 else (f" - 0x{abs(off_val):x}" if off_val < 0 else "")
                ctype = cast_override or "uintptr_t"
                return f"*({ctype} *)({base_reg}{sign_str})"
            except ValueError:
                ctype = cast_override or "uintptr_t"
                return f"*({ctype} *)({base_reg} + {disp_str})"
        ctype = cast_override or "uintptr_t"
        return f"*({ctype} *)({base_reg})"

    # x86/x64 Stack frame local: [rbp - 0x18] / [ebp - 8]
    m_loc = re.search(r"\[\s*(?:rbp|ebp)\s*-\s*(0x[0-9a-fA-F]+|\d+)\s*\]", s, re.I)
    if m_loc:
        vname = f"var_{int(m_loc.group(1), 0):x}"
        locals_set.add(vname)
        return vname

    # x86/x64 Stack frame arg: [rbp + 0x10] / [ebp + 8]
    m_arg = re.search(r"\[\s*(?:rbp|ebp)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]", s, re.I)
    if m_arg:
        aname = f"arg_{int(m_arg.group(1), 0):x}"
        args_set.add(aname)
        return aname

    # x86/x64 Stack pointer offset: [rsp + 0x20] / [esp + 4]
    m_sp = re.search(r"\[\s*(?:rsp|esp)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]", s, re.I)
    if m_sp:
        vname = f"stack_{int(m_sp.group(1), 0):x}"
        locals_set.add(vname)
        return vname

    # Generic bracket memory dereference
    m_mem = re.match(r"^(?:(byte|word|dword|qword|xmmword)\s+ptr\s+)?(?:([cdefgs]s):)?\[(.+)\]$", s, re.I)
    if m_mem:
        seg = f"{m_mem.group(2).lower()}:" if m_mem.group(2) else ""
        inner = m_mem.group(3).strip()
        ctype = cast_override or {
            "byte": "uint8_t", "word": "uint16_t", "dword": "uint32_t",
            "qword": "uint64_t", "xmmword": "__m128",
        }.get((m_mem.group(1) or "").lower(), "uintptr_t")
        if seg:
            return f"__read{seg[0]}s({inner})"
        return f"*({ctype} *)({inner})"

    return s


_KNOWN_CALL_ARITY: dict[str, int] = {
    # C / POSIX (from r2dec-js db/c_calls.js)
    "exit": 1, "_exit": 1, "puts": 1, "strlen": 1, "wcslen": 1, "malloc": 1,
    "free": 1, "fclose": 1, "atoi": 1, "atol": 1, "getenv": 1, "system": 1,
    "sleep": 1, "usleep": 1, "close": 1, "unlink": 1, "remove": 1, "chdir": 1,
    "fopen": 2, "strcmp": 2, "wcscmp": 2, "strcpy": 2, "strcat": 2, "strchr": 2,
    "strstr": 2, "access": 2, "calloc": 2, "realloc": 2, "chmod": 2, "mkdir": 2,
    "rename": 2, "kill": 2, "signal": 2, "setlocale": 2, "bindtextdomain": 2,
    "memcpy": 3, "memmove": 3, "memset": 3, "memcmp": 3, "strncmp": 3, "strncpy": 3,
    "fgets": 3, "read": 3, "write": 3, "open": 3, "socket": 3, "connect": 3,
    "bind": 3, "mprotect": 3, "lseek": 3,
    "fread": 4, "fwrite": 4, "send": 4, "recv": 4, "ptrace": 4,
    "mmap": 6, "libc_start_main": 7, "__libc_start_main": 7,
    "__set_app_type": 1, "__p__fmode": 0, "__p__commode": 0, "__setusermatherr": 1,
    "_controlfp": 2, "__getmainargs": 5, "_initterm": 2, "_cexit": 0,
    # Windows APIs
    "GetLastError": 0, "GetCurrentProcess": 0, "GetCurrentProcessId": 0,
    "GetTickCount": 0, "IsDebuggerPresent": 0, "GetCommandLineA": 0, "GetCommandLineW": 0,
    "Sleep": 1, "ExitProcess": 1, "CloseHandle": 1, "GetModuleHandleA": 1,
    "GetModuleHandleW": 1, "LoadLibraryA": 1, "LoadLibraryW": 1, "FreeLibrary": 1,
    "GetProcAddress": 2, "DeleteFileA": 1, "DeleteFileW": 1, "WaitForSingleObject": 2,
    "GetExitCodeProcess": 2, "GetCurrentDirectoryA": 2, "GetCurrentDirectoryW": 2,
    "GetComputerNameA": 2, "GetComputerNameW": 2, "RegCloseKey": 1,
    "RegCreateKeyA": 3, "RegCreateKeyW": 3, "RegCreateKeyExA": 9, "RegCreateKeyExW": 9,
    "RegQueryValueExA": 6, "RegQueryValueExW": 6,
    "WinExec": 2, "TerminateProcess": 2, "OpenProcess": 3, "VirtualFree": 3,
    "MessageBoxA": 4, "MessageBoxW": 4, "VirtualAlloc": 4, "VirtualProtect": 4,
    "ReadFile": 5, "WriteFile": 5, "WriteProcessMemory": 5, "ReadProcessMemory": 5,
    "RegOpenKeyExA": 5, "RegOpenKeyExW": 5, "RegSetValueExA": 6, "RegSetValueExW": 6,
    "CreateFileA": 7, "CreateFileW": 7, "CreateRemoteThread": 7,
    "CreateProcessA": 10, "CreateProcessW": 10,
    "wcslen": 1, "wcscpy": 2, "wcscat": 2, "wcscmp": 2, "wcsncpy": 3, "wcsncat": 3,
    "srand": 1, "rand": 0, "__getmainargs": 5, "__set_app_type": 1,
    "__setusermatherr": 1, "__p__fmode": 0, "__p__commode": 0,
}

_X64_SUBREG_TO_FULL: dict[str, str] = {
    "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
    "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10d": "r10", "r11d": "r11", "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
}

_CMOV_SET_COND: dict[str, str] = {
    "e": "==", "z": "==", "eq": "==",
    "ne": "!=", "nz": "!=",
    "l": "<", "lt": "<", "b": "<", "c": "<", "lo": "<", "cc": ">=",
    "le": "<=", "be": "<=", "na": "<=", "ls": "<=",
    "g": ">", "gt": ">", "a": ">", "nbe": ">", "hi": ">",
    "ge": ">=", "ae": ">=", "nb": ">=", "nc": ">=", "hs": ">=", "cs": "<",
    "s": "< 0", "mi": "< 0", "ns": ">= 0", "pl": ">= 0",
}

_COND_INV = {
    "==": "!=",
    "!=": "==",
    "<": ">=",
    ">=": "<",
    "<=": ">",
    ">": "<=",
}

_RE_LABEL_DEF = re.compile(r"^\s*(loc_[0-9a-fA-F]+):\s*(?://.*)?$")
_RE_IF_GOTO = re.compile(r"^(\s*)if \((.+)\) goto (loc_[0-9a-fA-F]+);(?:\s*(//.*))?$")
_RE_UNCOND_GOTO = re.compile(r"^(\s*)goto (loc_[0-9a-fA-F]+);(?:\s*(//.*))?$")
_RE_ANY_GOTO_REF = re.compile(r"\bgoto (loc_[0-9a-fA-F]+);")


def _invert_condition(cond: str) -> str:
    """Invert a simple C relational expression (r2dec-js style condition inversion)."""
    c = cond.strip()
    m = re.match(r"^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", c)
    if m and "&&" not in c and "||" not in c:
        lhs, op, rhs = m.group(1).strip(), m.group(2), m.group(3).strip()
        return f"{lhs} {_COND_INV[op]} {rhs}"
    if c.startswith("!(") and c.endswith(")"):
        return c[2:-1]
    return f"!({c})"


def _count_goto_refs(lines: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ln in lines:
        for m in _RE_ANY_GOTO_REF.finditer(ln):
            lbl = m.group(1)
            counts[lbl] = counts.get(lbl, 0) + 1
    return counts


_REG_FAMILY: dict[str, set[str]] = {
    "rax": {"rax", "eax", "ax", "al", "ah"}, "eax": {"rax", "eax", "ax", "al", "ah"},
    "rbx": {"rbx", "ebx", "bx", "bl", "bh"}, "ebx": {"rbx", "ebx", "bx", "bl", "bh"},
    "rcx": {"rcx", "ecx", "cx", "cl", "ch"}, "ecx": {"rcx", "ecx", "cx", "cl", "ch"},
    "rdx": {"rdx", "edx", "dx", "dl", "dh"}, "edx": {"rdx", "edx", "dx", "dl", "dh"},
    "rsi": {"rsi", "esi", "si", "sil"}, "esi": {"rsi", "esi", "si", "sil"},
    "rdi": {"rdi", "edi", "di", "dil"}, "edi": {"rdi", "edi", "di", "dil"},
    "r8": {"r8", "r8d", "r8w", "r8b"}, "r9": {"r9", "r9d", "r9w", "r9b"},
    "r10": {"r10", "r10d", "r10w", "r10b"}, "r11": {"r11", "r11d", "r11w", "r11b"},
    "r12": {"r12", "r12d", "r12w", "r12b"}, "r13": {"r13", "r13d", "r13w", "r13b"},
    "r14": {"r14", "r14d", "r14w", "r14b"}, "r15": {"r15", "r15d", "r15w", "r15b"},
}

_CPU_REGS_SET: set[str] = (
    set(_REG_FAMILY.keys())
    | {f"r{i}" for i in range(13)}
    | {f"x{i}" for i in range(29)}
    | {f"w{i}" for i in range(29)}
)

_RE_SIMPLE_ASSIGN = re.compile(r"^(\s*)([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.+);$")
_RE_CALL_ASSIGN = re.compile(r"^(\s*)([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_!]*\s*\(.*\));$")
_RE_HAS_CALL = re.compile(r"\b[A-Za-z_][A-Za-z0-9_!]*\s*\(")
_RE_IDENT = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b")


def _expr_uses_reg(expr: str, reg: str) -> bool:
    fam = _REG_FAMILY.get(reg.lower(), {reg.lower()})
    for tok in _RE_IDENT.findall(expr):
        if tok.lower() in fam:
            return True
    return False


def _optimize_pseudo_c(body_lines: list[str], ret_reg: str) -> list[str]:
    """Post-lifting C optimization pass:
    1. Collapse MSVC boolean idioms (`r = -r; r -= r + cf; r++;` -> `r = (r == 0) ? 1 : 0;`)
    2. Eliminate intra-block dead pure register stores (`eax = &var_8; eax = &var_198; eax = foo(&var_198, &var_8);`)
    3. Strip unused return-value assignment (`eax = fclose(edi); eax = esi;` -> `fclose(edi);`)
    4. Fold call-result copies (`eax = fopen(...); edi = eax;` -> `edi = fopen(...);`)
    """
    lines = list(body_lines)

    # Pass A: Peephole MSVC neg/sbb/inc boolean idiom
    out: list[str] = []
    i = 0
    while i < len(lines):
        m0 = _RE_SIMPLE_ASSIGN.match(lines[i])
        if m0 and i + 1 < len(lines):
            ind, r, rhs = m0.group(1), m0.group(2), m0.group(3).strip()
            if rhs == f"-{r}" and lines[i + 1].strip() == f"{r} -= {r} + cf;":
                if i + 2 < len(lines) and lines[i + 2].strip() == f"{r}++;":
                    out.append(f"{ind}{r} = ({r} == 0) ? 1 : 0;")
                    i += 3
                    continue
                out.append(f"{ind}{r} = ({r} != 0) ? -1 : 0;")
                i += 2
                continue
        out.append(lines[i])
        i += 1
    lines = out

    # Pass B: Intra-block dead register store elimination & unused call-result stripping (iterate to fixpoint)
    for _ in range(3):
        changed = False
        new_lines: list[str] = []
        n = len(lines)
        for idx in range(n):
            ln = lines[idx]
            ma = _RE_SIMPLE_ASSIGN.match(ln)
            if not ma:
                new_lines.append(ln)
                continue
            ind, reg, rhs = ma.group(1), ma.group(2), ma.group(3).strip()
            reg_l = reg.lower()
            if reg_l not in _CPU_REGS_SET:
                new_lines.append(ln)
                continue

            is_call = bool(_RE_CALL_ASSIGN.match(ln))
            is_pure = not is_call and not _RE_HAS_CALL.search(rhs) and "++" not in rhs and "--" not in rhs

            # Look ahead within the same basic block to see if `reg` is overwritten before any read
            dead = False
            for j in range(idx + 1, min(n, idx + 16)):
                nxt = lines[j].strip()
                if not nxt or nxt.startswith("//"):
                    continue
                if (
                    _RE_LABEL_DEF.match(lines[j])
                    or nxt.startswith(("if ", "if(", "else", "goto ", "return ", "while ", "do ", "}", "{", "__asm"))
                ):
                    break
                mn = _RE_SIMPLE_ASSIGN.match(lines[j])
                if mn:
                    n_lhs, n_rhs = mn.group(2).lower(), mn.group(3)
                    if _expr_uses_reg(n_rhs, reg_l):
                        break
                    if n_lhs == reg_l:
                        dead = True
                        break
                else:
                    if _expr_uses_reg(nxt, reg_l):
                        break
                    # Bare call without assignment still clobbers ret_reg
                    if reg_l == ret_reg.lower() and _RE_HAS_CALL.search(nxt):
                        dead = True
                        break

            if dead:
                if is_pure:
                    changed = True
                    continue  # Drop dead pure assignment (e.g. `eax = &var_10;` already inlined into call)
                if is_call:
                    mc = _RE_CALL_ASSIGN.match(ln)
                    if mc:
                        new_lines.append(f"{mc.group(1)}{mc.group(3)};")
                        changed = True
                        continue
            new_lines.append(ln)
        lines = new_lines
        if not changed:
            break

    # Pass C: Fold `ret_reg = foo(...); dst = ret_reg;` -> `dst = foo(...);` when ret_reg isn't used next
    folded: list[str] = []
    i = 0
    while i < len(lines):
        mc = _RE_CALL_ASSIGN.match(lines[i])
        if mc and mc.group(2).lower() == ret_reg.lower() and i + 1 < len(lines):
            m_next = _RE_SIMPLE_ASSIGN.match(lines[i + 1])
            if m_next and m_next.group(3).strip().lower() == ret_reg.lower() and m_next.group(2).lower() != ret_reg.lower():
                dst = m_next.group(2)
                # Ensure ret_reg is not read in the immediately following statement
                nxt2 = lines[i + 2].strip() if i + 2 < len(lines) else ""
                if not _expr_uses_reg(nxt2, ret_reg):
                    folded.append(f"{mc.group(1)}{dst} = {mc.group(3)};")
                    i += 2
                    continue
        folded.append(lines[i])
        i += 1
    return folded


def _fold_returns(lines: list[str], ret_reg: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Fold `<ret_reg> = <expr>; return <ret_reg>;` -> `return <expr>;` and inline trivial return-only labels."""
    def _next_code_idx(arr: list[str], start: int) -> int | None:
        k = start
        while k < len(arr):
            s = arr[k].strip()
            if s and not s.startswith("//"):
                return k
            k += 1
        return None

    # Run 2 passes so newly exposed trivial return labels (after deleting a trailing `loc_exit:`) also inline
    surviving_labels: list[dict[str, Any]] = []
    for _ in range(2):
        # 1. Collapse `<ret_reg> = <expr>; [blank/comment] return <ret_reg>;`
        out: list[str] = []
        i = 0
        while i < len(lines):
            ma = _RE_SIMPLE_ASSIGN.match(lines[i])
            if ma and ma.group(2).lower() == ret_reg.lower():
                nxt_i = _next_code_idx(lines, i + 1)
                if nxt_i is not None and lines[nxt_i].strip() == f"return {ret_reg};" and lines[nxt_i][: len(ma.group(1))] == ma.group(1):
                    out.append(f"{ma.group(1)}return {ma.group(3).strip()};")
                    i = nxt_i + 1
                    continue
            out.append(lines[i])
            i += 1
        lines = out

        # 2. Identify trivial return-only labels: `loc_X:` followed by `return <expr>;`
        ret_labels: dict[str, str] = {}
        for idx, ln in enumerate(lines):
            ml = _RE_LABEL_DEF.match(ln)
            if ml:
                nxt_i = _next_code_idx(lines, idx + 1)
                if nxt_i is not None:
                    m_ret = re.match(r"^return\s+(.+);$", lines[nxt_i].strip())
                    if m_ret:
                        ret_labels[ml.group(1)] = m_ret.group(1)

        if ret_labels:
            inlined: list[str] = []
            i = 0
            while i < len(lines):
                ma = _RE_SIMPLE_ASSIGN.match(lines[i])
                if ma and ma.group(2).lower() == ret_reg.lower() and i + 1 < len(lines):
                    mug = _RE_UNCOND_GOTO.match(lines[i + 1])
                    if mug and mug.group(2) in ret_labels and ret_labels[mug.group(2)].lower() == ret_reg.lower():
                        inlined.append(f"{ma.group(1)}return {ma.group(3).strip()};")
                        i += 2
                        continue
                mug = _RE_UNCOND_GOTO.match(lines[i])
                if mug and mug.group(2) in ret_labels:
                    inlined.append(f"{mug.group(1)}return {ret_labels[mug.group(2)]};")
                    i += 1
                    continue
                mig = _RE_IF_GOTO.match(lines[i])
                if mig and mig.group(3) in ret_labels:
                    inlined.append(f"{mig.group(1)}if ({mig.group(2)}) return {ret_labels[mig.group(3)]};")
                    i += 1
                    continue
                inlined.append(lines[i])
                i += 1
            lines = inlined

        # 3. Prune any return labels that are now unreferenced
        final_refs = _count_goto_refs(lines)
        cleaned: list[str] = []
        surviving_labels = []
        for ln in lines:
            ml = _RE_LABEL_DEF.match(ln)
            if ml:
                lbl = ml.group(1)
                if final_refs.get(lbl, 0) == 0:
                    continue
                surviving_labels.append(
                    {
                        "name": lbl,
                        "address": "0x" + lbl.replace("loc_", ""),
                        "is_loop": "loop header" in ln,
                    }
                )
            cleaned.append(ln)
        lines = cleaned
        # Remove dead unreachable trailing `return ...;` right after an unconditional `return ...;`
        trimmed: list[str] = []
        for idx, ln in enumerate(lines):
            if re.match(r"^\s*return\s+.+;$", ln) and trimmed:
                prev_non_empty = next((x.strip() for x in reversed(trimmed) if x.strip()), "")
                if prev_non_empty.startswith("return "):
                    continue
            trimmed.append(ln)
        lines = trimmed

    return lines, surviving_labels


def _structure_pseudo_c(body_lines: list[str]) -> tuple[list[str], list[dict[str, Any]]]:
    """r2dec-js style control-flow structuring pass:
    1. Collapse back-edge loops into `do { ... } while (cond);` or `while (1) { ... }`
    2. Collapse fork-join patterns into `if (!cond) { ... }` and `if (!cond) { ... } else { ... }`
    3. Prune unused `loc_*:` labels and return the surviving label list.
    """
    lines = list(body_lines)

    # Pre-pass: Remove unreferenced `loc_*:` labels before structuring so fallthrough labels don't block if/else
    pre_refs = _count_goto_refs(lines)
    lines = [
        ln for ln in lines
        if not (_RE_LABEL_DEF.match(ln) and pre_refs.get(_RE_LABEL_DEF.match(ln).group(1), 0) == 0)
    ]

    def _braces_balanced(chunk: list[str]) -> bool:
        depth = 0
        for x in chunk:
            depth += x.count("{") - x.count("}")
            if depth < 0:
                return False
        return depth == 0

    # Pass 1: Structure natural loops (`loc_H: // loop header` ... `if (c) goto loc_H; // loop back-edge`)
    changed = True
    passes = 0
    while changed and passes < 6:
        changed = False
        passes += 1
        refs = _count_goto_refs(lines)
        i = 0
        while i < len(lines):
            ml = _RE_LABEL_DEF.match(lines[i])
            if ml and "loop header" in lines[i]:
                lbl = ml.group(1)
                end_idx = None
                back_cond = None
                for j in range(i + 1, min(len(lines), i + 80)):
                    mig = _RE_IF_GOTO.match(lines[j])
                    if mig and mig.group(3) == lbl:
                        end_idx = j
                        back_cond = mig.group(2)
                        break
                    mug = _RE_UNCOND_GOTO.match(lines[j])
                    if mug and mug.group(2) == lbl:
                        end_idx = j
                        back_cond = None
                        break
                if end_idx is not None and refs.get(lbl, 0) == 1:
                    inner = ["  " + ln if ln.strip() else "" for ln in lines[i + 1 : end_idx]]
                    if back_cond is not None:
                        block = ["  do {"] + inner + [f"  }} while ({back_cond});"]
                    else:
                        block = ["  while (1) {"] + inner + ["  }"]
                    lines[i : end_idx + 1] = block
                    changed = True
                    break
            i += 1

    # Pass 2: Structure `if (!cond) { ... } else { ... }` and `if (!cond) { ... }`
    changed = True
    passes = 0
    while changed and passes < 12:
        changed = False
        passes += 1
        refs = _count_goto_refs(lines)
        label_pos: dict[str, int] = {}
        for idx, ln in enumerate(lines):
            ml = _RE_LABEL_DEF.match(ln)
            if ml:
                label_pos[ml.group(1)] = idx

        i = 0
        while i < len(lines):
            mig = _RE_IF_GOTO.match(lines[i])
            if mig:
                indent, cond, tgt = mig.group(1), mig.group(2), mig.group(3)
                tgt_idx = label_pos.get(tgt)
                if tgt_idx is not None and i + 1 < tgt_idx <= i + 32:
                    mid = lines[i + 1 : tgt_idx]
                    has_inner_lbl = any(_RE_LABEL_DEF.match(x) for x in mid)
                    if not has_inner_lbl and _braces_balanced(mid) and refs.get(tgt, 0) == 1:
                        non_empty = [k for k, x in enumerate(mid) if x.strip()]
                        if non_empty:
                            last_k = non_empty[-1]
                            mug = _RE_UNCOND_GOTO.match(mid[last_k])
                            if mug:
                                end_lbl = mug.group(2)
                                end_idx = label_pos.get(end_lbl)
                                if end_idx is not None and tgt_idx + 1 < end_idx <= tgt_idx + 32:
                                    else_mid = lines[tgt_idx + 1 : end_idx]
                                    if not any(_RE_LABEL_DEF.match(x) for x in else_mid) and _braces_balanced(else_mid):
                                        inv = _invert_condition(cond)
                                        then_body = ["  " + x for x in mid[:last_k] if x.strip()]
                                        else_body = ["  " + x for x in else_mid if x.strip()]
                                        repl = (
                                            [f"{indent}if ({inv}) {{"]
                                            + then_body
                                            + [f"{indent}}} else {{"]
                                            + else_body
                                            + [f"{indent}}}"]
                                        )
                                        if refs.get(end_lbl, 0) <= 1:
                                            lines[i : end_idx + 1] = repl
                                        else:
                                            lines[i:end_idx] = repl
                                        changed = True
                                        break
                        inv = _invert_condition(cond)
                        stripped_mid = [x for x in mid if x.strip()]
                        # If body is a single `goto loc_Y;`, collapse to a clean one-liner instead of 3-line block
                        if len(stripped_mid) == 1 and _RE_UNCOND_GOTO.match(stripped_mid[0]):
                            mug_only = _RE_UNCOND_GOTO.match(stripped_mid[0])
                            repl = [f"{indent}if ({inv}) goto {mug_only.group(2)};"]
                        elif not stripped_mid:
                            repl = []
                        else:
                            then_body = ["  " + x for x in stripped_mid]
                            repl = [f"{indent}if ({inv}) {{"] + then_body + [f"{indent}}}"]
                        lines[i : tgt_idx + 1] = repl
                        changed = True
                        break
            i += 1

    # Pass 3: Remove unreferenced `loc_*:` labels and collect surviving labels
    final_refs = _count_goto_refs(lines)
    cleaned: list[str] = []
    surviving_labels: list[dict[str, Any]] = []
    for ln in lines:
        ml = _RE_LABEL_DEF.match(ln)
        if ml:
            lbl = ml.group(1)
            if final_refs.get(lbl, 0) == 0:
                continue
            surviving_labels.append(
                {
                    "name": lbl,
                    "address": "0x" + lbl.replace("loc_", ""),
                    "is_loop": "loop header" in ln,
                }
            )
        cleaned.append(ln)

    return cleaned, surviving_labels


def decompile_function(
    path: str,
    target_addr: int | None = None,
    custom_names: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Decompile a function (or entry point) across any supported CPU into Pseudo-C."""
    from sandanalyze.dex_analyzer import decompile_dex_method, load_dex_bytes

    if load_dex_bytes(path) is not None:
        return decompile_dex_method(path, target_addr=target_addr, custom_names=custom_names)

    cfg = analyze_cfg(path, target_addr=target_addr)
    renames = {k.lower(): v for k, v in (custom_names or {}).items()}
    for f in cfg.get("functions", []):
        if f["address"].lower() in renames:
            f["name"] = renames[f["address"].lower()]
    if cfg.get("active_function") and cfg["active_function"]["address"].lower() in renames:
        cfg["active_function"]["name"] = renames[cfg["active_function"]["address"].lower()]
    arch = cfg.get("arch", "x86_64")
    is_pe, iat_map, mapped, image_base = _load_pe_context(path)
    profile = _get_arch_profile(arch, is_pe=is_pe)
    ret_reg = profile["ret_reg"]
    ret_type = profile["ret_type"]
    family = profile["family"]

    fn_map = {f["address"].lower(): f["name"] for f in cfg.get("functions", [])}
    active_fn = cfg.get("active_function") or {"name": "sub_0", "address": "0x0"}
    fn_name = active_fn.get("name", "sub_0")
    blocks = sorted(cfg.get("blocks", []), key=lambda b: int(b["address"], 16))

    # Map CFG block IDs ("blk_401000") -> normalized hex addresses ("0x401000")
    blk_id_to_addr = {b["id"].lower(): b["address"].lower() for b in blocks}

    # Identify jump targets, predecessors/successors (for CFG stack-state propagation), and loop headers
    jumped_targets: set[str] = set()
    loop_headers: set[str] = set()
    back_edges: set[tuple[str, str]] = set()
    preds_map: dict[str, list[str]] = {}
    succs_map: dict[str, list[str]] = {}
    for e in cfg.get("edges", []):
        src_a = blk_id_to_addr.get(e["from"].lower(), e["from"].lower())
        dst_a = blk_id_to_addr.get(e["to"].lower(), e["to"].lower())
        preds_map.setdefault(dst_a, []).append(src_a)
        succs_map.setdefault(src_a, []).append(dst_a)
        if e.get("kind") != "fallthrough":
            jumped_targets.add(dst_a)
        try:
            if int(dst_a, 16) <= int(src_a, 16):
                loop_headers.add(dst_a)
                jumped_targets.add(dst_a)
                back_edges.add((src_a, dst_a))
        except ValueError:
            pass

    # Also scan explicit branch targets inside instructions so every `goto loc_X` has a matching label
    for blk in blocks:
        for ins in blk.get("instructions", []):
            tgt = (ins.get("target") or "").lower()
            if tgt.startswith("0x"):
                jumped_targets.add(tgt)

    locals_set: set[str] = set()
    args_set: set[str] = set()
    body_lines: list[str] = []
    asm_lines: list[dict[str, str]] = []
    emitted_labels: list[dict[str, Any]] = []
    call_targets: dict[str, dict[str, str]] = {}
    block_exit_state: dict[str, dict[str, Any]] = {}

    for blk in blocks:
        blk_addr = blk["address"].lower()
        # Propagate pushed_args / reg_args / last_cmp cleanly from CFG predecessors (prevents if/else arg stealing!)
        in_preds = [p for p in preds_map.get(blk_addr, []) if p in block_exit_state and (p, blk_addr) not in back_edges]
        if len(in_preds) == 1:
            st = block_exit_state[in_preds[0]]
            pushed_args = list(st["pushed"])
            reg_args_written = dict(st["regs"])
            reg_values = dict(st["vals"])
            last_cmp = st["cmp"]
        elif len(in_preds) > 1:
            # Merge point (e.g. if/else branches pushing different args before a shared call)
            st0 = block_exit_state[in_preds[0]]
            st1 = block_exit_state[in_preds[-1]]
            pushed_args = list(st0["pushed"])
            if st0["pushed"] and st1["pushed"] and st0["pushed"][-1] != st1["pushed"][-1]:
                pushed_args[-1] = f"({st0['pushed'][-1]} /* or {st1['pushed'][-1]} */)"
            reg_args_written = dict(st0["regs"])
            # Keep only register values that agree across merging predecessors
            reg_values = {k: v for k, v in st0["vals"].items() if st1["vals"].get(k) == v}
            last_cmp = st0["cmp"]
        else:
            pushed_args = []
            reg_args_written = {}
            reg_values = {}
            last_cmp = None

        lbl_name = f"loc_{blk_addr.replace('0x', '')}"
        if blk_addr in loop_headers:
            body_lines.append("")
            body_lines.append(f"{lbl_name}: // loop header")
            emitted_labels.append({"name": lbl_name, "address": blk_addr, "is_loop": True})
        elif not blk.get("is_entry") and blk_addr in jumped_targets:
            body_lines.append("")
            body_lines.append(f"{lbl_name}:")
            emitted_labels.append({"name": lbl_name, "address": blk_addr, "is_loop": False})

        insns = blk.get("instructions", [])

        for idx, ins in enumerate(insns):
            asm_lines.append(
                {
                    "address": ins["address"],
                    "mnemonic": ins["mnemonic"],
                    "op_str": ins["op_str"],
                    "kind": ins.get("kind", "normal"),
                }
            )
            raw_m = ins["mnemonic"].lower()
            # Handle x86 rep / lock prefixes ("rep movsb", "lock xadd" -> prefix, base mnemonic)
            rep_prefix = ""
            lock_prefix = False
            if raw_m.startswith(("rep ", "repe ", "repne ", "repz ", "repnz ")):
                rep_prefix, m = raw_m.split(" ", 1)
            elif raw_m.startswith("lock "):
                lock_prefix = True
                m = raw_m.split(" ", 1)[1]
            else:
                m = raw_m

            ops = _split_operands(ins.get("op_str", ""))
            cur_addr = int(ins["address"], 16)
            next_addr = int(insns[idx + 1]["address"], 16) if idx + 1 < len(insns) else cur_addr + 4

            def fmt(o: str, cast_override: str | None = None) -> str:
                return _format_operand(o, profile, locals_set, args_set, iat_map, mapped, image_base, next_addr, cast_override)

            _MUTABLE_REGS = {
                "eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp",
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc",
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "w0", "w1", "w2", "w3",
                "al", "bl", "cl", "dl", "ax", "bx", "cx", "dx", "si", "di",
            }

            def track_arg(dst_name: str, expr: str) -> None:
                dl = dst_name.lower()
                # Track non-volatile values (constants, strings, &var_*, API symbols) — never alias to another mutable reg
                if re.match(r"^[a-z][a-z0-9]{1,4}$", dl) and not dl.startswith(("var_", "arg_", "stack_", "loc_")):
                    if expr.lower() in _MUTABLE_REGS:
                        reg_values.pop(dl, None)
                    else:
                        reg_values[dl] = expr
                        if profile["bits"] == 64 and dl in _X64_SUBREG_TO_FULL:
                            reg_values[_X64_SUBREG_TO_FULL[dl]] = expr
                arg_regs_l = [r.lower() for r in profile["arg_regs"]]
                if dl in arg_regs_l:
                    reg_args_written[dl] = expr
                elif profile["bits"] == 64 and dl in _X64_SUBREG_TO_FULL:
                    canon = _X64_SUBREG_TO_FULL[dl]
                    if canon in arg_regs_l:
                        reg_args_written[canon] = expr

            def invalidate_reg(dst_name: str) -> None:
                dl = dst_name.lower()
                reg_values.pop(dl, None)
                if profile["bits"] == 64 and dl in _X64_SUBREG_TO_FULL:
                    reg_values.pop(_X64_SUBREG_TO_FULL[dl], None)

            # 1. Pure NOPs / barriers
            if m in ("nop", "endbr64", "endbr32", "int3", "c.nop", "ssnop", "ehb", "dmb", "dsb", "isb"):
                continue

            # 2. String operations (x86 rep movs/stos and non-rep stos*/movs*/lods*)
            if rep_prefix and m.startswith("movs"):
                elem_sz = {"movsb": 1, "movsw": 2, "movsd": 4, "movsq": 8}.get(m, 1)
                di_r = "rdi" if profile["bits"] == 64 else "edi"
                si_r = "rsi" if profile["bits"] == 64 else "esi"
                cx_r = "rcx" if profile["bits"] == 64 else "ecx"
                dst_e = reg_values.get(di_r, di_r)
                src_e = reg_values.get(si_r, si_r)
                cnt_raw = reg_values.get(cx_r, cx_r)
                try:
                    cnt_e = hex(int(cnt_raw, 0) * elem_sz) if elem_sz > 1 else cnt_raw
                except ValueError:
                    cnt_e = f"{cnt_raw} * {elem_sz}" if elem_sz > 1 else cnt_raw
                body_lines.append(f"  memcpy({dst_e}, {src_e}, {cnt_e});")
                invalidate_reg(di_r)
                invalidate_reg(si_r)
                invalidate_reg(cx_r)
                continue
            if rep_prefix and m.startswith("stos"):
                elem_sz = {"stosb": 1, "stosw": 2, "stosd": 4, "stosq": 8}.get(m, 1)
                di_r = "rdi" if profile["bits"] == 64 else "edi"
                cx_r = "rcx" if profile["bits"] == 64 else "ecx"
                ax_r = "rax" if profile["bits"] == 64 else "eax"
                dst_e = reg_values.get(di_r, di_r)
                val_e = reg_values.get(ax_r, "al")
                cnt_raw = reg_values.get(cx_r, cx_r)
                try:
                    cnt_e = hex(int(cnt_raw, 0) * elem_sz) if elem_sz > 1 else cnt_raw
                except ValueError:
                    cnt_e = f"{cnt_raw} * {elem_sz}" if elem_sz > 1 else cnt_raw
                body_lines.append(f"  memset({dst_e}, {val_e}, {cnt_e});")
                invalidate_reg(di_r)
                invalidate_reg(cx_r)
                continue
            if lock_prefix and m in ("xadd", "cmpxchg") and len(ops) >= 2:
                dst, src = fmt(ops[0]), fmt(ops[1])
                if m == "xadd":
                    body_lines.append(f"  {src} = __sync_fetch_and_add(&{dst}, {src});")
                else:
                    body_lines.append(f"  __sync_val_compare_and_swap(&{dst}, {ret_reg}, {src});")
                continue
            if m in ("stosb", "stosw", "stosd", "stosq") and not rep_prefix:
                sz_map = {"stosb": ("uint8_t", "al", 1), "stosw": ("uint16_t", "ax", 2), "stosd": ("uint32_t", "eax", 4), "stosq": ("uint64_t", "rax", 8)}
                ct, sr, step = sz_map[m]
                di_r = "rdi" if profile["bits"] == 64 else "edi"
                body_lines.append(f"  *({ct} *){di_r} = {sr}; {di_r} += {step};")
                invalidate_reg(di_r)
                continue
            if m in ("movsb", "movsw", "movsd", "movsq") and not rep_prefix and (not ops or "ptr" in ins["op_str"].lower()):
                sz_map = {"movsb": ("uint8_t", 1), "movsw": ("uint16_t", 2), "movsd": ("uint32_t", 4), "movsq": ("uint64_t", 8)}
                ct, step = sz_map[m]
                di_r = "rdi" if profile["bits"] == 64 else "edi"
                si_r = "rsi" if profile["bits"] == 64 else "esi"
                body_lines.append(f"  *({ct} *){di_r} = *({ct} *){si_r}; {di_r} += {step}; {si_r} += {step};")
                invalidate_reg(di_r)
                invalidate_reg(si_r)
                continue
            if m in ("lodsb", "lodsw", "lodsd", "lodsq") and not rep_prefix:
                sz_map = {"lodsb": ("uint8_t", "al", 1), "lodsw": ("uint16_t", "ax", 2), "lodsd": ("uint32_t", "eax", 4), "lodsq": ("uint64_t", "rax", 8)}
                ct, dr, step = sz_map[m]
                si_r = "rsi" if profile["bits"] == 64 else "esi"
                body_lines.append(f"  {dr} = *({ct} *){si_r}; {si_r} += {step};")
                invalidate_reg(dr)
                invalidate_reg(si_r)
                continue

            # 3. Prologue / Epilogue folding
            if m == "push" and ops and ops[0].lower() in profile["fp"] and idx <= 2 and blk.get("is_entry"):
                continue
            if m == "mov" and len(ops) == 2 and ops[0].lower() in profile["fp"] and ops[1].lower() in profile["sp"] and idx <= 3:
                continue
            if m in ("leave", "c.mv") and m == "leave":
                continue
            if m in ("stp", "ldp") and len(ops) >= 3 and ("x29" in ins["op_str"].lower() or "fp" in ins["op_str"].lower()):
                continue
            if m in ("pop", "ldmfd", "ldmia") and family == "arm" and "pc" in ins["op_str"].lower():
                body_lines.append(f"  return {ret_reg};")
                continue

            # Stack frame allocation/deallocation
            if m in ("sub", "add", "addi", "addiu", "c.addi", "c.addi16sp") and len(ops) >= 2 and ops[0].lower() in profile["sp"]:
                imm = ops[-1]
                if m.startswith("sub") or imm.startswith("-"):
                    pushed_args.clear()  # Prologue pushes before frame alloc are saved regs / SEH, not call args
                    body_lines.append(f"  // stack frame: {imm.lstrip('-')} bytes")
                else:
                    pushed_args.clear()
                continue

            # Push / Pop (skip callee-saved register saves in function prologue; resolve push-imm/pop-reg & reg values)
            if m == "push" and ops:
                raw_op_s = ins.get("op_str", "").strip()
                if raw_op_s.startswith("{"):  # ARM multi-register callee-save push {r4, r5, ..., lr}
                    continue
                op0_l = ops[0].lower()
                if blk.get("is_entry") and idx <= 8 and op0_l in ("ebx", "esi", "edi", "rbx", "r12", "r13", "r14", "r15"):
                    continue
                val = fmt(ops[0])
                # Resolve register value (e.g. `lea eax, [ebp-0x10]; push eax` -> `&var_10`, `xor esi, esi; push esi` -> `0`)
                if op0_l in reg_values and len(reg_values[op0_l]) <= 40:
                    val = reg_values[op0_l]
                pushed_args.append(val)
                # Only emit visible stack_arg hint when this block is an if/else branch feeding a join-point call
                has_later_call_or_pop = any(
                    x["mnemonic"].lower().startswith(("call", "pop")) for x in insns[idx + 1 :]
                )
                succs = succs_map.get(blk_addr, [])
                feeds_join = any(len(preds_map.get(s, [])) > 1 for s in succs)
                if not has_later_call_or_pop and feeds_join:
                    body_lines.append(f"  /* push arg */ stack_arg = {val};")
                continue
            if m == "pop":
                raw_op_s = ins.get("op_str", "").strip()
                if raw_op_s.startswith("{") or not ops:
                    continue
                op0_l = ops[0].lower()
                if op0_l in profile["fp"]:
                    continue
                # Compact x86 constant/value load idiom: `push 0x10; pop ecx` or `push 1; pop esi`
                if pushed_args:
                    popped = pushed_args.pop()
                    dst = fmt(ops[0])
                    body_lines.append(f"  {dst} = {popped};")
                    track_arg(dst, popped)
                continue

            # 4. System calls
            if m in ("syscall", "svc", "ecall", "sc") or (m == "int" and ops and ops[0].lower() in ("0x80", "0x2e")):
                body_lines.append(f"  {ret_reg} = syscall({profile['syscall_reg']});")
                continue

            # 5. Comparisons & Tests
            if m in ("cmp", "cmn", "cmpw", "cmpwi", "cmpd", "cmpdi", "cmplw", "ucomiss", "ucomisd", "comiss", "comisd", "fcmp") and len(ops) >= 2:
                last_cmp = ("cmp", fmt(ops[-2]), fmt(ops[-1]))
                continue
            if m in ("test", "tst") and len(ops) >= 2:
                last_cmp = ("test", fmt(ops[0]), fmt(ops[1]))
                continue

            # 6. Direct 2-operand branches (MIPS / RISC-V: beq r1, r2, target)
            if m in _DIRECT_BRANCH_2OP and len(ops) >= 3:
                lhs, rhs = fmt(ops[0]), fmt(ops[1])
                target = (ins.get("target") or ops[2]).lower()
                lbl = f"loc_{target.replace('0x', '')}" if target.startswith("0x") else target
                note = " // loop back-edge" if (blk_addr, target) in back_edges else ""
                body_lines.append(f"  if ({lhs} {_DIRECT_BRANCH_2OP[m]} {rhs}) goto {lbl};{note}")
                continue

            # 7. Direct 1-operand branches (MIPS / RISC-V / ARM64: beqz / cbz / bnez / cbnz)
            if m in _DIRECT_BRANCH_1OP and len(ops) >= 2:
                lhs = fmt(ops[0])
                target = (ins.get("target") or ops[-1]).lower()
                lbl = f"loc_{target.replace('0x', '')}" if target.startswith("0x") else target
                note = " // loop back-edge" if (blk_addr, target) in back_edges else ""
                body_lines.append(f"  if ({lhs} {_DIRECT_BRANCH_1OP[m]}) goto {lbl};{note}")
                continue

            # ARM64 bit-test branches (tbz / tbnz reg, #bit, target)
            if m in ("tbz", "tbnz") and len(ops) >= 3:
                reg = fmt(ops[0])
                bit = fmt(ops[1])
                target = (ins.get("target") or ops[2]).lower()
                lbl = f"loc_{target.replace('0x', '')}" if target.startswith("0x") else target
                op_c = "==" if m == "tbz" else "!="
                body_lines.append(f"  if (({reg} & (1ULL << {bit})) {op_c} 0) goto {lbl};")
                continue

            # 8. Flag-based Conditional Jumps (x86, ARM, PPC)
            if m in _COND_OPS:
                target = (ins.get("target") or (ops[-1] if ops else "")).lower()
                lbl = f"loc_{target.replace('0x', '')}" if target.startswith("0x") else target
                cmp_op = _COND_OPS[m]
                if cmp_op.startswith("--ctr"):
                    cond = cmp_op
                elif last_cmp:
                    ctype, lhs, rhs = last_cmp
                    if ctype == "test" and lhs == rhs:
                        cond = f"{lhs} {cmp_op} 0"
                    elif ctype == "test":
                        cond = f"({lhs} & {rhs}) {cmp_op} 0"
                    elif cmp_op in ("< 0", ">= 0"):
                        cond = f"{lhs} {cmp_op}"
                    else:
                        cond = f"{lhs} {cmp_op} {rhs}"
                else:
                    cond = f"{ret_reg} {cmp_op} 0" if cmp_op not in ("< 0", ">= 0") else f"{ret_reg} {cmp_op}"
                note = " // loop back-edge" if (blk_addr, target) in back_edges else ""
                body_lines.append(f"  if ({cond}) goto {lbl};{note}")
                last_cmp = None
                continue

            # 9. Returns (x86 ret, ARM64 ret, ARM bx lr / bx<cc> lr, MIPS jr $ra, PPC blr, RISC-V ret)
            if (
                m in ("ret", "retn", "retf", "retab", "retaa", "blr", "retl")
                or (m == "bx" and ops and "lr" in ops[0].lower())
                or (m == "jr" and ops and ops[0].lower() in ("$ra", "$31", "ra"))
                or (m == "c.jr" and ops and ops[0].lower() == "ra")
            ):
                body_lines.append(f"  return {ret_reg};")
                continue
            if m.startswith("bx") and len(m) == 4 and m[2:] in _CC_SUFFIX and ops and "lr" in ops[0].lower():
                cc = _CC_SUFFIX[m[2:]]
                cond_s = f"{last_cmp[1]} {cc} {last_cmp[2]}" if last_cmp and last_cmp[0] == "cmp" else f"{ret_reg} {cc} 0"
                body_lines.append(f"  if ({cond_s}) return {ret_reg};")
                continue
            if m == "bx" and ops:
                body_lines.append(f"  return ((int32_t(*)(void)){fmt(ops[0])})();")
                continue

            # 10. Unconditional Jumps (self-loop, IAT thunk, tail-call, or local goto)
            if m in ("jmp", "b", "j", "c.j", "ba", "br", "jr", "c.jr"):
                target = (ins.get("target") or (ops[0] if ops else "")).lower()
                if target and target == ins["address"].lower():
                    body_lines.append("  while (1) { /* halt */ }")
                elif target in fn_map:
                    t_args = ", ".join(reversed(pushed_args[-6:])) if pushed_args else ""
                    pushed_args.clear()
                    body_lines.append(f"  return {fn_map[target]}({t_args}); // tailcall")
                elif target.startswith("0x") and int(target, 16) in iat_map:
                    body_lines.append(f"  return {iat_map[int(target, 16)]}(); // IAT thunk")
                elif target.startswith("0x"):
                    note = " // loop back-edge" if (blk_addr, target) in back_edges else ""
                    body_lines.append(f"  goto loc_{target.replace('0x', '')};{note}")
                else:
                    resolved = fmt(ops[0]) if ops else "unknown"
                    if "!" in resolved or resolved in _KNOWN_CALL_ARITY:
                        body_lines.append(f"  return {resolved}(); // IAT thunk")
                    else:
                        body_lines.append(f"  goto {resolved};")
                continue

            # 11. Function Calls (x86 call, ARM bl/blx/blr, MIPS jal/jalr/bal, RISC-V jal/jalr/c.jal, PPC bl/bctrl)
            if m in ("call", "lcall", "bl", "blx", "blr", "jal", "jalr", "bal", "c.jal", "c.jalr", "bla", "bctrl"):
                raw_target = (ins.get("target") or "").lower()
                if raw_target and raw_target in fn_map:
                    callee = fn_map[raw_target]
                    call_targets[callee] = {"address": raw_target, "name": callee}
                    bare_c = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
                    if bare_c and bare_c not in call_targets:
                        call_targets[bare_c] = {"address": raw_target, "name": callee}
                elif raw_target.startswith("0x") and int(raw_target, 16) in iat_map:
                    callee = iat_map[int(raw_target, 16)]
                elif ops:
                    callee = fmt(ops[-1])
                    if callee.lower() in reg_values and re.match(r"^[A-Za-z_][A-Za-z0-9_!]*$", reg_values[callee.lower()]):
                        callee = reg_values[callee.lower()]
                    elif callee.startswith("0x"):
                        callee = f"sub_{callee[2:]}"
                else:
                    callee = "indirect_call"

                short_name = callee.split("!")[-1].lstrip("_")
                arity = _KNOWN_CALL_ARITY.get(callee)
                if arity is None:
                    arity = _KNOWN_CALL_ARITY.get(short_name)

                if arity == 0:
                    call_args = ""
                    reg_args_written.clear()
                elif pushed_args:
                    take = arity if arity is not None else min(len(pushed_args), 6)
                    call_args = ", ".join(reversed(pushed_args[-take:]))
                    del pushed_args[-take:]
                elif reg_args_written:
                    ordered_args = []
                    for ar in profile["arg_regs"]:
                        if ar.lower() in reg_args_written:
                            ordered_args.append(reg_args_written[ar.lower()])
                        elif ordered_args:
                            break
                    if arity is not None:
                        ordered_args = ordered_args[:arity]
                    call_args = ", ".join(ordered_args)
                    reg_args_written.clear()
                else:
                    call_args = ""
                body_lines.append(f"  {ret_reg} = {callee}({call_args});")
                # Invalidate caller-saved registers clobbered by call
                for clob in ("eax", "rax", "ecx", "rcx", "edx", "rdx", "r0", "r1", "r2", "r3", "x0", "x1", "x2", "x3", ret_reg):
                    reg_values.pop(clob, None)
                last_cmp = None
                continue

            # 12. Conditional Move / Set (x86 cmov*/set*, ARM64 csel/cset/csinc/cneg)
            def _cond_str(cc_op: str) -> str:
                if last_cmp:
                    ctype, lhs, rhs = last_cmp
                    if ctype == "test" and lhs == rhs:
                        return f"{lhs} {cc_op} 0" if cc_op not in ("< 0", ">= 0") else f"{lhs} {cc_op}"
                    if ctype == "test":
                        return f"({lhs} & {rhs}) {cc_op} 0" if cc_op not in ("< 0", ">= 0") else f"({lhs} & {rhs}) {cc_op}"
                    if cc_op in ("< 0", ">= 0"):
                        return f"{lhs} {cc_op}"
                    return f"{lhs} {cc_op} {rhs}"
                return f"{ret_reg} {cc_op}" if cc_op in ("< 0", ">= 0") else f"{ret_reg} {cc_op} 0"

            if m.startswith("cmov") and len(ops) >= 2:
                cc = _CC_SUFFIX.get(m[4:], "!=")
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = ({_cond_str(cc)}) ? {src} : {dst};")
                track_arg(dst, src)
                continue
            if m.startswith("set") and len(ops) == 1 and m[3:] in _CC_SUFFIX:
                cc = _CC_SUFFIX[m[3:]]
                dst = fmt(ops[0])
                body_lines.append(f"  {dst} = ({_cond_str(cc)}) ? 1 : 0;")
                continue
            if m in ("csel", "csinc", "cneg") and len(ops) >= 3:
                cc = _CC_SUFFIX.get(ops[-1].lower(), "==")
                if m == "cneg":
                    body_lines.append(f"  {fmt(ops[0])} = ({_cond_str(cc)}) ? -{fmt(ops[1])} : {fmt(ops[1])};")
                else:
                    alt = f"({fmt(ops[2])} + 1)" if m == "csinc" else fmt(ops[2])
                    body_lines.append(f"  {fmt(ops[0])} = ({_cond_str(cc)}) ? {fmt(ops[1])} : {alt};")
                continue
            if m == "cset" and len(ops) >= 2:
                cc = _CC_SUFFIX.get(ops[1].lower(), "==")
                body_lines.append(f"  {fmt(ops[0])} = ({_cond_str(cc)}) ? 1 : 0;")
                continue

            # 13. MIPS / RISC-V Set-Less-Than (slt, slti, sltu, sltiu)
            if m in ("slt", "slti", "sltu", "sltiu") and len(ops) >= 3:
                cast = "(uint64_t)" if m.endswith("u") and profile["bits"] == 64 else ("(uint32_t)" if m.endswith("u") else "")
                body_lines.append(f"  {fmt(ops[0])} = ({cast}{fmt(ops[1])} < {cast}{fmt(ops[2])}) ? 1 : 0;")
                continue

            # 14. Typed Memory Loads & Stores (ARM/ARM64/MIPS/RISC-V/PPC)
            if m in _LOAD_CASTS and len(ops) >= 2:
                dst = fmt(ops[0])
                src = fmt(ops[1], cast_override=_LOAD_CASTS[m])
                body_lines.append(f"  {dst} = {src};")
                track_arg(dst, src)
                continue
            if m in _STORE_CASTS and len(ops) >= 2:
                src = fmt(ops[0])
                dst = fmt(ops[1], cast_override=_STORE_CASTS[m])
                body_lines.append(f"  {dst} = {src};")
                continue

            # 15. Data Moves, Sign/Zero Extensions & Address Formation
            if m in ("movn", "movz") and len(ops) >= 3 and family == "mips":
                op_c = "!=" if m == "movn" else "=="
                body_lines.append(f"  if ({fmt(ops[2])} {op_c} 0) {fmt(ops[0])} = {fmt(ops[1])};")
                continue
            if m == "movn" and len(ops) == 2 and family == "arm64":
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = ~{src};")
                track_arg(dst, f"~{src}")
                continue
            if m in ("mov", "movw", "movabs", "mv", "c.mv", "li", "c.li", "la", "move", "mr", "movz", "fmov", "movss", "movsd", "movaps", "movups", "movdqa", "movdqu") and len(ops) >= 2:
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = {src};")
                track_arg(dst, src)
                continue
            if m == "movt" and len(ops) >= 2:
                dst, imm = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = ({dst} & 0xffff) | ({imm} << 16);")
                invalidate_reg(dst)
                continue
            if m.startswith("mvn") and len(m) == 5 and m[3:] in _CC_SUFFIX and len(ops) >= 2:
                cc = _CC_SUFFIX[m[3:]]
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  if ({_cond_str(cc)}) {dst} = ~{src};")
                invalidate_reg(dst)
                continue
            if m in ("movzx", "uxtb", "uxth", "uxtw") and len(ops) >= 2:
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = (uint64_t){src};" if profile["bits"] == 64 else f"  {dst} = (uint32_t){src};")
                track_arg(dst, src)
                continue
            if m in ("movsx", "movsxd", "sxtb", "sxth", "sxtw") and len(ops) >= 2:
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = (int64_t){src};" if profile["bits"] == 64 else f"  {dst} = (int32_t){src};")
                track_arg(dst, src)
                continue
            if m in ("lui", "lis", "adrp", "adr") and len(ops) >= 2:
                dst, imm = fmt(ops[0]), fmt(ops[1])
                expr = f"({imm} << 16)" if m in ("lui", "lis") else f"(void *){imm}"
                body_lines.append(f"  {dst} = {expr};")
                track_arg(dst, expr)
                continue
            if m == "lea" and len(ops) >= 2:
                dst = fmt(ops[0])
                raw_src = re.sub(r"^(?:byte|word|dword|qword|xmmword|ymmword)\s+ptr\s+", "", ops[1].strip(), flags=re.I)
                if raw_src.startswith("[") and raw_src.endswith("]"):
                    inner = raw_src[1:-1].strip()
                    m_rip = re.match(r"^rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)$", inner, re.I)
                    m_fp_neg = re.match(r"^(?:rbp|ebp)\s*-\s*(0x[0-9a-fA-F]+|\d+)$", inner, re.I)
                    m_fp_pos = re.match(r"^(?:rbp|ebp)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$", inner, re.I)
                    m_sp_pos = re.match(r"^(?:rsp|esp)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$", inner, re.I)
                    if m_rip:
                        sign = 1 if m_rip.group(1) == "+" else -1
                        target = next_addr + sign * int(m_rip.group(2), 0)
                        lit = _try_read_string_at(target, mapped, image_base)
                        expr = lit if lit else f"(void *)0x{target:x}"
                    elif m_fp_neg:
                        vname = f"var_{int(m_fp_neg.group(1), 0):x}"
                        locals_set.add(vname)
                        expr = f"&{vname}"
                    elif m_fp_pos:
                        aname = f"arg_{int(m_fp_pos.group(1), 0):x}"
                        args_set.add(aname)
                        expr = f"&{aname}"
                    elif m_sp_pos:
                        sname = f"stack_{int(m_sp_pos.group(1), 0):x}"
                        locals_set.add(sname)
                        expr = f"&{sname}"
                    else:
                        expr = f"&({inner})"
                else:
                    expr = f"&{fmt(raw_src)}"
                body_lines.append(f"  {dst} = {expr};")
                track_arg(dst, expr)
                continue

            # 16. Floating-Point & SIMD Binary Ops
            if m in _FP_BIN_OPS and len(ops) >= 2:
                op_sym = _FP_BIN_OPS[m]
                if len(ops) >= 3:
                    body_lines.append(f"  {fmt(ops[0])} = {fmt(ops[1])} {op_sym} {fmt(ops[2])};")
                else:
                    body_lines.append(f"  {fmt(ops[0])} {op_sym}= {fmt(ops[1])};")
                continue
            if m in ("xorps", "xorpd", "pxor", "vpxor") and len(ops) >= 2:
                dst = fmt(ops[0])
                if len(ops) == 3 and fmt(ops[1]) == fmt(ops[2]):
                    body_lines.append(f"  {dst} = 0.0;")
                elif len(ops) == 2 and dst == fmt(ops[1]):
                    body_lines.append(f"  {dst} = 0.0;")
                else:
                    body_lines.append(f"  {dst} ^= {fmt(ops[-1])};")
                continue
            if m in ("cvtsi2sd", "cvtsi2ss", "scvtf") and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = (double){fmt(ops[1])};")
                continue
            if m in ("cvttsd2si", "cvttss2si", "fcvtzs") and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = (int64_t){fmt(ops[1])};")
                continue

            # 17. Special Bitwise / Rotate / Swap / Count Ops (r2dec-js rules)
            if m in ("movn", "movz") and len(ops) >= 3:
                op_c = "!=" if m == "movn" else "=="
                body_lines.append(f"  if ({fmt(ops[2])} {op_c} 0) {fmt(ops[0])} = {fmt(ops[1])};")
                continue
            if m in ("rem", "remu", "remw", "remuw") and len(ops) >= 3:
                body_lines.append(f"  {fmt(ops[0])} = {fmt(ops[1])} % {fmt(ops[2])};")
                continue
            if m == "auipc" and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = {ins['address']} + ({fmt(ops[1])} << 12);")
                continue
            if m == "sethi" and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[1])} = ({fmt(ops[0])} << 10);")
                continue
            if m == "sext.w" and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = (int64_t)(int32_t){fmt(ops[1])};")
                continue
            if m in ("bt", "bts", "btr", "btc") and len(ops) >= 2:
                a, b = fmt(ops[0]), fmt(ops[1])
                if m == "bt":
                    last_cmp = ("test", f"(({a} >> {b}) & 1)", "1")
                elif m == "bts":
                    body_lines.append(f"  {a} |= (1ULL << {b});")
                elif m == "btr":
                    body_lines.append(f"  {a} &= ~(1ULL << {b});")
                else:
                    body_lines.append(f"  {a} ^= (1ULL << {b});")
                continue
            if m in ("adc", "sbb") and len(ops) >= 2:
                op_s = "+" if m == "adc" else "-"
                body_lines.append(f"  {fmt(ops[0])} {op_s}= {fmt(ops[1])} + cf;")
                continue
            if m in ("xnor", "xnorcc") and len(ops) >= 3:
                body_lines.append(f"  {fmt(ops[0])} = ~({fmt(ops[1])} ^ {fmt(ops[2])});")
                continue
            if m == "eon" and len(ops) >= 3:
                body_lines.append(f"  {fmt(ops[0])} = {fmt(ops[1])} ^ ~{fmt(ops[2])};")
                continue
            if m == "nor" and len(ops) >= 3:
                body_lines.append(f"  {fmt(ops[0])} = ~({fmt(ops[1])} | {fmt(ops[2])});")
                continue
            if m in ("bic", "bics", "andn", "andncc") and len(ops) >= 3:
                body_lines.append(f"  {fmt(ops[0])} = {fmt(ops[1])} & ~{fmt(ops[2])};")
                continue
            if m in ("orn", "orncc") and len(ops) >= 3:
                body_lines.append(f"  {fmt(ops[0])} = {fmt(ops[1])} | ~{fmt(ops[2])};")
                continue
            if m in ("ubfx", "sbfx") and len(ops) >= 4:
                body_lines.append(f"  {fmt(ops[0])} = ({fmt(ops[1])} >> {fmt(ops[2])}) & ((1ULL << {fmt(ops[3])}) - 1);")
                continue
            if m in ("rol", "ror") and len(ops) >= 2:
                dst = fmt(ops[0])
                fn_rot = f"rotate_{'left' if m == 'rol' else 'right'}{profile['bits']}"
                body_lines.append(f"  {dst} = {fn_rot}({dst}, {fmt(ops[-1])});")
                continue
            if m in ("bswap", "rev", "rev32", "rev16") and ops:
                v = fmt(ops[0])
                bits_s = 16 if m == "rev16" else profile["bits"]
                body_lines.append(f"  {v} = SWAP{bits_s}({fmt(ops[-1])});")
                continue
            if m in ("clz", "lzcnt", "cntlzw", "cntlz") and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = __builtin_clz({fmt(ops[1])});")
                continue
            if m in ("bsf", "tzcnt") and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = __builtin_ctz({fmt(ops[1])});")
                continue
            if m == "popcnt" and len(ops) >= 2:
                body_lines.append(f"  {fmt(ops[0])} = __builtin_popcount({fmt(ops[1])});")
                continue
            if m == "xchg" and len(ops) >= 2:
                body_lines.append(f"  swap({fmt(ops[0])}, {fmt(ops[1])});")
                continue
            if m in ("cdq", "cqo", "cdqe", "cwde", "cbw"):
                continue
            if m.startswith(("pac", "aut")) and family == "arm":
                continue
            if m in ("hlt", "ud2", "int3", "ebreak"):
                body_lines.append(f"  __trap(); // {m}")
                continue

            # 18. General Binary Arithmetic / Bitwise / Shift Ops (2-op & 3-op)
            if m in _BIN_OPS and len(ops) >= 2:
                op_sym = _BIN_OPS[m]
                dst = fmt(ops[0])
                if len(ops) >= 3:
                    lhs, rhs = fmt(ops[1]), fmt(ops[2])
                    if op_sym == "+" and rhs == "0":
                        body_lines.append(f"  {dst} = {lhs};")
                        track_arg(dst, lhs)
                    elif op_sym == "|" and rhs == "0":
                        body_lines.append(f"  {dst} = {lhs};")
                        track_arg(dst, lhs)
                    elif op_sym == "^" and lhs == rhs:
                        body_lines.append(f"  {dst} = 0;")
                        track_arg(dst, "0")
                    else:
                        expr = f"{lhs} {op_sym} {rhs}"
                        body_lines.append(f"  {dst} = {expr};")
                        track_arg(dst, expr)
                else:
                    src = fmt(ops[1])
                    if (op_sym == "^" and dst == src) or (op_sym == "&" and src == "0"):
                        body_lines.append(f"  {dst} = 0;")
                        track_arg(dst, "0")
                    else:
                        body_lines.append(f"  {dst} {op_sym}= {src};")
                        invalidate_reg(dst)
                        if dst.lower() in [r.lower() for r in profile["arg_regs"]]:
                            reg_args_written[dst.lower()] = f"{dst} {op_sym} {src}"
                continue

            # 19. Unary Ops (inc, dec, neg, not, div, idiv)
            if m == "inc" and ops:
                d0 = fmt(ops[0])
                body_lines.append(f"  {d0}++;")
                invalidate_reg(d0)
                last_cmp = ("cmp", d0, "0")
                continue
            if m == "dec" and ops:
                d0 = fmt(ops[0])
                body_lines.append(f"  {d0}--;")
                invalidate_reg(d0)
                last_cmp = ("cmp", d0, "0")
                continue
            if m in ("neg", "negs") and ops:
                dst = fmt(ops[0])
                body_lines.append(f"  {dst} = -{fmt(ops[-1])};")
                invalidate_reg(dst)
                continue
            if m in ("not", "mvn") and ops:
                dst = fmt(ops[0])
                body_lines.append(f"  {dst} = ~{fmt(ops[-1])};")
                invalidate_reg(dst)
                continue
            if m in ("div", "idiv") and len(ops) == 1:
                divisor = fmt(ops[0])
                rem_reg = "rdx" if profile["bits"] == 64 else "edx"
                body_lines.append(f"  {rem_reg} = {ret_reg} % {divisor};")
                body_lines.append(f"  {ret_reg} /= {divisor};")
                invalidate_reg(ret_reg)
                invalidate_reg(rem_reg)
                continue

            # 20. Fallback inline asm for esoteric instructions
            body_lines.append(f'  __asm("{ins["mnemonic"]} {ins["op_str"]}"); // {ins["address"]}')

        # Save block exit stack/register/flag state for successor CFG blocks
        block_exit_state[blk_addr] = {
            "pushed": list(pushed_args),
            "regs": dict(reg_args_written),
            "vals": dict(reg_values),
            "cmp": last_cmp,
        }

    def _off_key(v: str) -> tuple[int, str]:
        try:
            return (int(v.split("_", 1)[1], 16), v)
        except Exception:
            return (0, v)

    arg_list = ", ".join(f"{ret_type} {a}" for a in sorted(args_set, key=_off_key)) or "void"
    cc_prefix = f"{profile['cc']} " if profile["cc"] else ""

    header = [
        f"// Function: {fn_name} @ {active_fn.get('address', '0x0')} | Arch: {arch} ({profile['bits']}-bit)",
        f"// CFG: {len(blocks)} basic block(s), {len(asm_lines)} instruction(s), {len(loop_headers)} loop(s)",
        f"{ret_type} {cc_prefix}{fn_name}({arg_list}) {{",
    ]
    if locals_set:
        for v in sorted(locals_set, key=_off_key):
            header.append(f"  {ret_type} {v};")
        header.append("")

    if not body_lines:
        body_lines.append("  // No decodable instructions in this function.")
    else:
        body_lines = _optimize_pseudo_c(body_lines, ret_reg)
        body_lines, emitted_labels = _structure_pseudo_c(body_lines)
        body_lines, emitted_labels = _fold_returns(body_lines, ret_reg)

    pseudo_c = "\n".join(header + body_lines + ["}"])

    return {
        "arch": arch,
        "bits": profile["bits"],
        "calling_convention": profile["cc"],
        "active_function": active_fn,
        "functions": cfg.get("functions", []),
        "labels": emitted_labels,
        "call_targets": call_targets,
        "block_count": len(blocks),
        "instruction_count": len(asm_lines),
        "pseudo_code": pseudo_c,
        "assembly": asm_lines,
    }


def decompile_all_functions(
    path: str,
    custom_names: dict[str, str] | None = None,
    max_functions: int = 80,
) -> dict[str, Any]:
    """Decompile all discovered functions in a binary into a single combined Pseudo-C/Java file."""
    from sandanalyze.dex_analyzer import _get_apk_manifest_package, _load_multi_dex, decompile_dex_method, load_dex_bytes

    dex_preloaded = None
    if load_dex_bytes(path) is not None:
        dex_list = _load_multi_dex(path)
        if dex_list:
            app_pkg = _get_apk_manifest_package(path)
            app_pkg_prefix = f"{app_pkg}." if app_pkg else ""
            all_pairs = [(dex, m) for _, _, dex in dex_list for m in dex.defined_methods]
            all_pairs.sort(
                key=lambda dm: (
                    0 if (app_pkg_prefix and dm[1]["full_name"].startswith(app_pkg_prefix)) else (
                        2 if dm[1]["full_name"].startswith(("android.", "androidx.", "kotlin.", "kotlinx.", "java.", "com.google.")) else 1
                    ),
                    dm[1]["full_name"],
                )
            )
            fns_all = [
                {"address": m["address"], "name": m["full_name"], "short_name": m["name"], "full_name": m["full_name"], "dex": m.get("dex_name", "classes.dex")}
                for _, m in all_pairs[:25000]
            ]
            dex_preloaded = (dex_list, all_pairs, fns_all)

    first = (
        decompile_dex_method(path, target_addr=None, custom_names=custom_names, _preloaded=dex_preloaded)
        if dex_preloaded is not None
        else decompile_function(path, target_addr=None, custom_names=custom_names)
    )
    funcs = first.get("functions", [])
    if not funcs:
        return first

    all_chunks: list[str] = [
        f"// =============================================================",
        f"// SandAnalyze Full Binary Decompilation ({len(funcs[:max_functions])}/{len(funcs)} functions)",
        f"// Arch: {first.get('arch', 'unknown')} ({first.get('bits', 0)}-bit)",
        f"// =============================================================",
        "",
    ]
    all_asm: list[dict[str, str]] = []
    all_labels: list[dict[str, Any]] = []
    total_blocks = 0
    total_insns = 0

    first_addr = (first.get("active_function") or {}).get("address", "").lower()
    for fn in funcs[:max_functions]:
        f_addr = fn["address"].lower()
        try:
            if f_addr == first_addr:
                res = first
            elif dex_preloaded is not None:
                res = decompile_dex_method(path, target_addr=int(f_addr, 16), custom_names=custom_names, _preloaded=dex_preloaded)
            else:
                res = decompile_function(path, target_addr=int(f_addr, 16), custom_names=custom_names)
        except Exception as exc:
            all_chunks.append(f"// Failed to decompile {fn.get('name')} @ {f_addr}: {exc}\n")
            continue
        all_chunks.append(res.get("pseudo_code", ""))
        all_chunks.append("")
        total_blocks += res.get("block_count", 0)
        total_insns += res.get("instruction_count", 0)
        if len(all_asm) < 4000:
            all_asm.extend(res.get("assembly", [])[: 4000 - len(all_asm)])
        for lbl in res.get("labels", []):
            all_labels.append(lbl)

    return {
        "arch": first.get("arch"),
        "bits": first.get("bits"),
        "calling_convention": first.get("calling_convention"),
        "active_function": {"name": f"ALL ({len(funcs[:max_functions])} functions)", "address": "all"},
        "functions": funcs,
        "labels": all_labels,
        "block_count": total_blocks,
        "instruction_count": total_insns,
        "pseudo_code": "\n".join(all_chunks),
        "assembly": all_asm,
        "is_all": True,
    }


def _scan_raw_binary_strings(path: str, query: str, max_hits: int = 40) -> list[dict[str, Any]]:
    """Fast case-insensitive ASCII + UTF-16LE string search across the entire raw binary file."""
    q_bytes = query.encode("utf-8", errors="ignore")
    if not q_bytes:
        return []
    try:
        with open(path, "rb") as f:
            raw = f.read(32 * 1024 * 1024)
    except OSError:
        return []

    hits: list[dict[str, Any]] = []
    seen_off: set[int] = set()
    q_low = q_bytes.lower()
    raw_low = raw.lower()

    # 1. ASCII / UTF-8 scan
    pos = 0
    while len(hits) < max_hits:
        idx = raw_low.find(q_low, pos)
        if idx == -1:
            break
        pos = idx + len(q_low)
        # Expand to surrounding printable string
        s = idx
        while s > 0 and idx - s < 64 and 32 <= raw[s - 1] <= 126:
            s -= 1
        e = idx + len(q_low)
        while e < len(raw) and e - s < 140 and 32 <= raw[e] <= 126:
            e += 1
        if s not in seen_off:
            seen_off.add(s)
            snippet = raw[s:e].decode("ascii", errors="replace")
            hits.append(
                {
                    "address": f"0x{s:x}",
                    "name": f"file_offset @ 0x{s:x}",
                    "match": snippet,
                    "kind": "binary_ascii",
                    "file_offset": s,
                }
            )

    # 2. UTF-16LE wide string scan (Windows PE L"..." strings)
    if len(hits) < max_hits and len(query) >= 2:
        try:
            q_wide_low = query.lower().encode("utf-16le")
            # Build lowercase ASCII-wide view only at even/odd positions via regex on raw bytes
            pat = b"".join(
                (b"[" + bytes([c]) + bytes([c - 32]) + b"]\x00" if 97 <= c <= 122 else re.escape(bytes([c])) + b"\x00")
                for c in q_low
            )
            for m in re.finditer(pat, raw):
                if len(hits) >= max_hits:
                    break
                idx = m.start()
                s = idx
                while s >= 2 and idx - s < 120 and raw[s - 1] == 0 and 32 <= raw[s - 2] <= 126:
                    s -= 2
                e = m.end()
                while e + 2 <= len(raw) and e - s < 240 and raw[e + 1] == 0 and 32 <= raw[e] <= 126:
                    e += 2
                if s not in seen_off:
                    seen_off.add(s)
                    snippet = raw[s:e].decode("utf-16le", errors="replace")
                    hits.append(
                        {
                            "address": f"0x{s:x}",
                            "name": f"wide_offset @ 0x{s:x}",
                            "match": f'L"{snippet}"',
                            "kind": "binary_wide",
                            "file_offset": s,
                        }
                    )
        except Exception:
            pass

    return hits


def search_decompiler_strings(path: str, query: str, max_results: int = 80) -> dict[str, Any]:
    """Search for a string/symbol across all functions AND the entire raw binary (ASCII + UTF-16LE)."""
    q = (query or "").strip()
    if not q:
        return {"query": "", "count": 0, "matches": []}

    from sandanalyze.dex_analyzer import load_dex_bytes, search_dex_strings_in_methods

    if load_dex_bytes(path) is not None:
        matches = search_dex_strings_in_methods(path, q, max_results=max_results)
        for m in matches:
            m["kind"] = "method"
        # If no direct const-string method hit, also check DEX string pools across all DEXes
        if len(matches) < max_results:
            try:
                from sandanalyze.dex_analyzer import _load_multi_dex

                q_low = q.lower()
                seen_s: set[str] = {m["match"] for m in matches}
                for _didx, dname, dex in _load_multi_dex(path):
                    for sid, s in enumerate(dex.strings):
                        if q_low in s.lower() and s[:140] not in seen_s:
                            seen_s.add(s[:140])
                            matches.append(
                                {
                                    "address": f"str#{sid}",
                                    "name": f"{dname} string pool",
                                    "match": s[:140],
                                    "kind": "dex_string",
                                }
                            )
                            if len(matches) >= max_results:
                                break
                    if len(matches) >= max_results:
                        break
            except Exception:
                pass
        return {"query": q, "count": len(matches), "matches": matches}

    # Native binary: 1) Xrefs (string -> referencing function), 2) Entire raw binary ASCII + UTF-16LE scan
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    q_low = q.lower()
    try:
        from sandanalyze.re_tools import analyze_xrefs

        xr = analyze_xrefs(path)
        for x in xr.get("xrefs", []):
            tgt = str(x.get("target_label") or x.get("target") or "")
            insn = str(x.get("insn") or "")
            if q_low in tgt.lower() or q_low in insn.lower():
                addr = str(x.get("from_fn_addr") or x.get("from_addr") or "")
                fn_name = str(x.get("from_fn") or addr)
                key = (addr, tgt[:80])
                if addr and key not in seen:
                    seen.add(key)
                    matches.append(
                        {
                            "address": addr,
                            "name": fn_name,
                            "match": tgt[:140] or insn[:140],
                            "kind": "xref",
                        }
                    )
                    if len(matches) >= max_results:
                        return {"query": q, "count": len(matches), "matches": matches}
    except Exception:
        pass

    # Full raw binary ASCII + UTF-16LE scan (finds EVERY string anywhere in the binary)
    rem = max_results - len(matches)
    if rem > 0:
        for rh in _scan_raw_binary_strings(path, q, max_hits=rem):
            matches.append(rh)

    # Fallback: if still nothing (e.g. searching a C identifier/API name), scan first 25 functions' pseudo-code
    if not matches:
        try:
            cfg = analyze_cfg(path)
            for fn in cfg.get("functions", [])[:25]:
                if len(matches) >= max_results:
                    break
                addr = fn["address"]
                dec = decompile_function(path, target_addr=int(addr, 16))
                for ln in dec.get("pseudo_code", "").splitlines():
                    if q_low in ln.lower():
                        snippet = ln.strip()[:140]
                        key = (addr, snippet[:60])
                        if key not in seen:
                            seen.add(key)
                            matches.append({"address": addr, "name": fn.get("name", addr), "match": snippet, "kind": "method"})
                        break
        except Exception:
            pass

    return {"query": q, "count": len(matches), "matches": matches}
