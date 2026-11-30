"""Lightweight Capstone-based Pseudo-C decompiler for PE, ELF, and Mach-O.

Lifts basic blocks produced by ``sandanalyze.cfg.analyze_cfg`` into readable
IDA-style C pseudo-code with stack variable recovery, PE IAT import resolution,
conditional branch reconstruction, and call lifting.
"""

from __future__ import annotations

import re
from typing import Any

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

from sandanalyze.cfg import analyze_cfg


_COND_OPS = {
    "je": "==",
    "jz": "==",
    "jne": "!=",
    "jnz": "!=",
    "jl": "<",
    "jnge": "<",
    "jle": "<=",
    "jng": "<=",
    "jg": ">",
    "jnle": ">",
    "jge": ">=",
    "jnl": ">=",
    "jb": "<",
    "jc": "<",
    "jnae": "<",
    "jbe": "<=",
    "jna": "<=",
    "ja": ">",
    "jnbe": ">",
    "jae": ">=",
    "jnb": ">=",
    "jnc": ">=",
    "js": "< 0",
    "jns": ">= 0",
    "b.eq": "==",
    "beq": "==",
    "b.ne": "!=",
    "bne": "!=",
    "b.lt": "<",
    "blt": "<",
    "b.le": "<=",
    "ble": "<=",
    "b.gt": ">",
    "bgt": ">",
    "b.ge": ">=",
    "bge": ">=",
    "b.lo": "<",
    "blo": "<",
    "b.hi": ">",
    "bhi": ">",
    "b.ls": "<=",
    "bls": "<=",
    "b.hs": ">=",
    "bhs": ">=",
}

_BIN_OPS = {
    "add": "+=",
    "sub": "-=",
    "and": "&=",
    "or": "|=",
    "xor": "^=",
    "shl": "<<=",
    "sal": "<<=",
    "shr": ">>=",
    "sar": ">>=",
    "imul": "*=",
    "mul": "*=",
    "lsl": "<<=",
    "lsr": ">>=",
    "asr": ">>=",
}


def _build_pe_iat_map(path: str) -> dict[int, str]:
    """Map IAT virtual addresses -> imported API names for PE binaries."""
    iat: dict[int, str] = {}
    if pefile is None:
        return iat
    try:
        pe = pefile.PE(path)
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.address:
                        name = imp.name.decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                        iat[imp.address] = name
    except Exception:
        pass
    return iat


def _split_operands(op_str: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch == "[":
            depth += 1
        elif ch == "]":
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
    locals_set: set[str],
    args_set: set[str],
    iat_map: dict[int, str],
    rip_next: int = 0,
) -> str:
    s = op.strip()
    if s.startswith("#"):
        s = s[1:].strip()

    # RIP-relative memory access: qword ptr [rip + 0x1234]
    m_rip = re.search(r"\[\s*rip\s*([+-])\s*0x([0-9a-fA-F]+)\s*\]", s)
    if m_rip and rip_next:
        sign = 1 if m_rip.group(1) == "+" else -1
        target = rip_next + sign * int(m_rip.group(2), 16)
        if target in iat_map:
            return iat_map[target]
        return f"*(uint64_t *)0x{target:x}"

    # Direct absolute memory access: dword ptr [0x40a100]
    m_abs = re.search(r"(?:(byte|word|dword|qword)\s+ptr\s+)?\[\s*0x([0-9a-fA-F]+)\s*\]", s)
    if m_abs:
        addr = int(m_abs.group(2), 16)
        if addr in iat_map:
            return iat_map[addr]
        ctype = {"byte": "uint8_t", "word": "uint16_t", "dword": "uint32_t", "qword": "uint64_t"}.get(
            m_abs.group(1) or "dword", "uintptr_t"
        )
        return f"*({ctype} *)0x{addr:x}"

    # Stack frame local variable: [rbp - 0x18] / [ebp - 0x8]
    m_loc = re.search(r"\[\s*(?:rbp|ebp)\s*-\s*0x([0-9a-fA-F]+)\s*\]", s)
    if m_loc:
        vname = f"var_{m_loc.group(1).lower()}"
        locals_set.add(vname)
        return vname

    # Stack frame argument: [rbp + 0x10] / [ebp + 0x8]
    m_arg = re.search(r"\[\s*(?:rbp|ebp)\s*\+\s*0x([0-9a-fA-F]+)\s*\]", s)
    if m_arg:
        aname = f"arg_{m_arg.group(1).lower()}"
        args_set.add(aname)
        return aname

    # Stack pointer offset: [rsp + 0x20] / [esp + 0x10]
    m_sp = re.search(r"\[\s*(?:rsp|esp|sp)\s*\+\s*0x([0-9a-fA-F]+)\s*\]", s)
    if m_sp:
        vname = f"stack_{m_sp.group(1).lower()}"
        locals_set.add(vname)
        return vname

    # Generic memory dereference
    m_mem = re.match(r"^(?:(byte|word|dword|qword)\s+ptr\s+)?\[(.+)\]$", s)
    if m_mem:
        inner = m_mem.group(2).strip()
        ctype = {"byte": "uint8_t", "word": "uint16_t", "dword": "uint32_t", "qword": "uint64_t"}.get(
            m_mem.group(1) or "", "uintptr_t"
        )
        return f"*({ctype} *)({inner})"

    return s


def decompile_function(path: str, target_addr: int | None = None) -> dict[str, Any]:
    """Decompile a function (or entry point) into readable C-like pseudo-code."""
    cfg = analyze_cfg(path, target_addr=target_addr)
    arch = cfg.get("arch", "x86_64")
    is_64 = "64" in arch.lower()
    is_arm = arch.lower().startswith("arm")
    ret_reg = "x0" if (is_arm and is_64) else ("r0" if is_arm else ("rax" if is_64 else "eax"))
    ret_type = "int64_t" if is_64 else "int32_t"

    iat_map = _build_pe_iat_map(path)
    fn_map = {f["address"].lower(): f["name"] for f in cfg.get("functions", [])}
    active_fn = cfg.get("active_function") or {"name": "sub_0", "address": "0x0"}
    fn_name = active_fn.get("name", "sub_0")
    blocks = sorted(cfg.get("blocks", []), key=lambda b: int(b["address"], 16))

    locals_set: set[str] = set()
    args_set: set[str] = set()
    body_lines: list[str] = []
    asm_lines: list[dict[str, str]] = []

    # Track jump targets so we only emit labels that are actually jumped to
    jumped_targets: set[str] = set()
    for e in cfg.get("edges", []):
        jumped_targets.add(e["to"].lower())

    for blk in blocks:
        blk_addr = blk["address"].lower()
        if not blk.get("is_entry") and blk_addr in jumped_targets:
            body_lines.append("")
            body_lines.append(f"loc_{blk_addr.replace('0x', '')}:")

        last_cmp: tuple[str, str, str] | None = None  # (op_type, lhs, rhs)
        pushed_args: list[str] = []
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
            m = ins["mnemonic"].lower()
            ops = _split_operands(ins.get("op_str", ""))
            # Estimate next instruction address for RIP-relative resolution
            cur_addr = int(ins["address"], 16)
            next_addr = int(insns[idx + 1]["address"], 16) if idx + 1 < len(insns) else cur_addr + 6

            fmt = lambda o: _format_operand(o, locals_set, args_set, iat_map, next_addr)

            # Skip pure NOPs / alignment padding
            if m in ("nop", "endbr64", "endbr32", "int3"):
                continue

            # Fold standard prologue/epilogue noise
            if m == "push" and ops and ops[0].lower() in ("rbp", "ebp") and idx <= 2 and blk.get("is_entry"):
                continue
            if m == "mov" and len(ops) == 2 and ops[0].lower() in ("rbp", "ebp") and ops[1].lower() in ("rsp", "esp") and idx <= 3:
                continue
            if m == "leave":
                continue

            # Stack allocation
            if m == "sub" and len(ops) == 2 and ops[0].lower() in ("rsp", "esp"):
                body_lines.append(f"  // stack frame: {ops[1]} bytes")
                continue
            if m == "add" and len(ops) == 2 and ops[0].lower() in ("rsp", "esp"):
                pushed_args.clear()
                continue

            # Push / Pop
            if m == "push" and ops:
                val = fmt(ops[0])
                pushed_args.append(val)
                continue
            if m == "pop" and ops:
                continue

            # Comparisons & Tests
            if m in ("cmp", "cmn") and len(ops) >= 2:
                last_cmp = ("cmp", fmt(ops[0]), fmt(ops[1]))
                continue
            if m in ("test", "tst") and len(ops) >= 2:
                last_cmp = ("test", fmt(ops[0]), fmt(ops[1]))
                continue

            # Conditional Jumps
            if m in _COND_OPS:
                target = (ins.get("target") or (ops[-1] if ops else "")).lower()
                lbl = f"loc_{target.replace('0x', '')}" if target.startswith("0x") else target
                cmp_op = _COND_OPS[m]
                if last_cmp:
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
                    cond = f"/* {m} */ flags"
                body_lines.append(f"  if ({cond}) goto {lbl};")
                last_cmp = None
                continue

            if m in ("cbz", "cbnz") and len(ops) >= 2:
                target = (ins.get("target") or ops[-1]).lower()
                lbl = f"loc_{target.replace('0x', '')}" if target.startswith("0x") else target
                cmp_op = "==" if m == "cbz" else "!="
                body_lines.append(f"  if ({fmt(ops[0])} {cmp_op} 0) goto {lbl};")
                continue

            # Unconditional Jump
            if m in ("jmp", "b"):
                target = (ins.get("target") or (ops[0] if ops else "")).lower()
                if target in fn_map:
                    body_lines.append(f"  return {fn_map[target]}(); // tailcall")
                elif target.startswith("0x"):
                    body_lines.append(f"  goto loc_{target.replace('0x', '')};")
                else:
                    body_lines.append(f"  goto {fmt(ops[0]) if ops else 'unknown'};")
                continue

            # Function Calls
            if m in ("call", "bl", "blx", "blr"):
                raw_target = (ins.get("target") or "").lower()
                if raw_target and raw_target in fn_map:
                    callee = fn_map[raw_target]
                elif raw_target and int(raw_target, 16) in iat_map:
                    callee = iat_map[int(raw_target, 16)]
                elif ops:
                    callee = fmt(ops[0])
                    if callee.startswith("0x"):
                        callee = f"sub_{callee[2:]}"
                else:
                    callee = "indirect_call"

                call_args = ", ".join(reversed(pushed_args[-6:])) if pushed_args else ""
                pushed_args.clear()
                body_lines.append(f"  {ret_reg} = {callee}({call_args});")
                continue

            # Returns
            if m in ("ret", "retn", "retf", "bx"):
                body_lines.append(f"  return {ret_reg};")
                continue

            # Moves & LEA
            if m in ("mov", "movzx", "movsx", "movsxd", "movabs", "ldr", "movz", "movk") and len(ops) >= 2:
                dst, src = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = {src};")
                continue
            if m == "str" and len(ops) >= 2:
                src, dst = fmt(ops[0]), fmt(ops[1])
                body_lines.append(f"  {dst} = {src};")
                continue
            if m == "lea" and len(ops) >= 2:
                dst = fmt(ops[0])
                raw_src = ops[1].strip()
                if raw_src.startswith("[") and raw_src.endswith("]"):
                    inner = raw_src[1:-1].strip()
                    m_rip = re.match(r"^rip\s*([+-])\s*0x([0-9a-fA-F]+)$", inner)
                    if m_rip:
                        sign = 1 if m_rip.group(1) == "+" else -1
                        target = next_addr + sign * int(m_rip.group(2), 16)
                        body_lines.append(f"  {dst} = (void *)0x{target:x};")
                    else:
                        body_lines.append(f"  {dst} = &({inner});")
                else:
                    body_lines.append(f"  {dst} = &{fmt(raw_src)};")
                continue

            # Binary arithmetic / bitwise ops
            if m in _BIN_OPS and len(ops) >= 2:
                dst = fmt(ops[0])
                if len(ops) == 3:
                    op_sym = _BIN_OPS[m].rstrip("=")
                    body_lines.append(f"  {dst} = {fmt(ops[1])} {op_sym} {fmt(ops[2])};")
                else:
                    src = fmt(ops[1])
                    if m == "xor" and dst == src:
                        body_lines.append(f"  {dst} = 0;")
                    else:
                        body_lines.append(f"  {dst} {_BIN_OPS[m]} {src};")
                continue

            # Unary ops
            if m == "inc" and ops:
                body_lines.append(f"  {fmt(ops[0])}++;")
                continue
            if m == "dec" and ops:
                body_lines.append(f"  {fmt(ops[0])}--;")
                continue
            if m == "neg" and ops:
                v = fmt(ops[0])
                body_lines.append(f"  {v} = -{v};")
                continue
            if m == "not" and ops:
                v = fmt(ops[0])
                body_lines.append(f"  {v} = ~{v};")
                continue

            # Fallback comment for specialized instructions
            body_lines.append(f"  __asm(\"{ins['mnemonic']} {ins['op_str']}\"); // {ins['address']}")

    # Assemble final C function
    arg_list = ", ".join(f"{ret_type} {a}" for a in sorted(args_set))
    if not arg_list:
        arg_list = "void"

    header = [
        f"// Function: {fn_name} @ {active_fn.get('address', '0x0')} ({arch})",
        f"// Blocks: {len(blocks)} | Instructions: {len(asm_lines)}",
        f"{ret_type} {fn_name}({arg_list}) {{",
    ]
    if locals_set:
        for v in sorted(locals_set):
            header.append(f"  {ret_type} {v};")
        header.append("")

    if not body_lines:
        body_lines.append("  // No decodable instructions in this function.")

    pseudo_c = "\n".join(header + body_lines + ["}"])

    return {
        "arch": arch,
        "active_function": active_fn,
        "functions": cfg.get("functions", []),
        "block_count": len(blocks),
        "instruction_count": len(asm_lines),
        "pseudo_code": pseudo_c,
        "assembly": asm_lines,
    }
