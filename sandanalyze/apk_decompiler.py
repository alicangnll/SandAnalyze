"""Pure-Python JADX & apktool-inspired APK-to-Java Project Decompiler.

Features:
- Binary Android XML (AXML) decoder for ``AndroidManifest.xml`` (apktool-style)
- Full DEX class, field, inheritance, import, and structured Java method
  decompiler with register-to-expression folding & ``new`` constructor fusion
  (JADX-style)
- Interactive virtual project browser + one-click ``.zip`` Java project export
"""

from __future__ import annotations

import io
import os
import re
import struct
import zipfile
from typing import Any

from sandanalyze.dex_analyzer import DexFile, _pretty_type, _read_uleb128, load_all_dex_bytes
from sandanalyze.safe_io import safe_zip_read


def _zip_has(zf: zipfile.ZipFile, name: str) -> bool:
    """Membership test that does not materialize the whole central directory."""
    try:
        zf.getinfo(name)
        return True
    except KeyError:
        return False


# ---------------------------------------------------------------------------
# 1. apktool-style Binary Android XML (AXML) Decoder
# ---------------------------------------------------------------------------
_AXML_ATTR_TYPES = {
    0x01: "ref", 0x03: "str", 0x04: "float", 0x10: "int_dec",
    0x11: "int_hex", 0x12: "bool",
}


def decode_axml(data: bytes) -> str:
    """Decode Android Binary XML (AndroidManifest.xml) into readable XML text."""
    if len(data) < 8:
        return "<!-- Empty AndroidManifest.xml -->"
    if data.lstrip().startswith(b"<"):
        return data.decode("utf-8", errors="replace")

    chunk_type, hdr_size = struct.unpack_from("<HH", data, 0)
    if chunk_type != 0x0003:  # RES_XML_TYPE
        return "<!-- Unsupported binary XML header -->"

    strings: list[str] = []
    ns_map: dict[str, str] = {}
    lines: list[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    indent = 0
    pos = hdr_size

    while pos + 8 <= len(data):
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > len(data):
            break

        if ctype == 0x0001 and pos + 28 <= len(data):  # RES_STRING_POOL_TYPE
            str_count, _style_cnt, flags, str_start, _style_start = struct.unpack_from("<5I", data, pos + 8)
            is_utf8 = bool(flags & (1 << 8))
            offsets_base = pos + 28
            pool_base = pos + str_start
            strings = []
            for i in range(min(str_count, 50000)):
                oo = offsets_base + i * 4
                if oo + 4 > pos + csize:
                    break
                rel = struct.unpack_from("<I", data, oo)[0]
                s_off = pool_base + rel
                if s_off >= len(data):
                    strings.append("")
                    continue
                if is_utf8:
                    # Skip char length (1-2 bytes) + byte length (1-2 bytes)
                    b0 = data[s_off]
                    s_off += 2 if (b0 & 0x80) else 1
                    if s_off >= len(data):
                        strings.append("")
                        continue
                    b1 = data[s_off]
                    if b1 & 0x80 and s_off + 1 < len(data):
                        blen = ((b1 & 0x7F) << 8) | data[s_off + 1]
                        s_off += 2
                    else:
                        blen = b1
                        s_off += 1
                    strings.append(data[s_off : min(len(data), s_off + blen)].decode("utf-8", errors="replace"))
                else:
                    if s_off + 2 > len(data):
                        strings.append("")
                        continue
                    clen = struct.unpack_from("<H", data, s_off)[0]
                    s_off += 2
                    if clen & 0x8000 and s_off + 2 <= len(data):
                        clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", data, s_off)[0]
                        s_off += 2
                    strings.append(data[s_off : min(len(data), s_off + clen * 2)].decode("utf-16le", errors="replace"))

        elif ctype == 0x0100 and pos + 24 <= len(data):  # RES_XML_START_NAMESPACE_TYPE
            prefix_i, uri_i = struct.unpack_from("<II", data, pos + 16)
            prefix = strings[prefix_i] if prefix_i < len(strings) else "ns"
            uri = strings[uri_i] if uri_i < len(strings) else ""
            if uri:
                ns_map[uri] = prefix

        elif ctype == 0x0102 and pos + 36 <= len(data):  # RES_XML_START_ELEMENT_TYPE
            _ns_i, name_i, attr_start, attr_size, attr_cnt = struct.unpack_from("<IIHHH", data, pos + 16)
            tag = strings[name_i] if name_i < len(strings) else "elem"
            attrs: list[str] = []
            if indent == 0:
                for uri, pref in ns_map.items():
                    attrs.append(f'xmlns:{pref}="{uri}"')
            abase = pos + 16 + attr_start
            for i in range(min(attr_cnt, 64)):
                ao = abase + i * attr_size
                if ao + 20 > pos + csize:
                    break
                a_ns, a_name, a_raw, _sz, _res, a_type, a_data = struct.unpack_from("<IIIHBBI", data, ao)
                aname = strings[a_name] if a_name < len(strings) else f"attr_{i}"
                if a_ns != 0xFFFFFFFF and a_ns < len(strings):
                    pref = ns_map.get(strings[a_ns], "android")
                    aname = f"{pref}:{aname}"
                if a_type == 0x03 and a_data < len(strings):
                    aval = strings[a_data]
                elif a_raw != 0xFFFFFFFF and a_raw < len(strings):
                    aval = strings[a_raw]
                elif a_type == 0x12:
                    aval = "true" if a_data != 0 else "false"
                elif a_type == 0x10:
                    aval = str(a_data if a_data < 0x80000000 else a_data - 0x100000000)
                elif a_type == 0x01:
                    aval = f"@0x{a_data:08x}"
                else:
                    aval = f"0x{a_data:x}"
                aval = aval.replace('"', "&quot;")
                attrs.append(f'{aname}="{aval}"')

            pad = "  " * min(indent, 64)  # nesting depth is display-only: never quadratic output
            if attrs:
                lines.append(f"{pad}<{tag} {' '.join(attrs)}>")
            else:
                lines.append(f"{pad}<{tag}>")
            indent = min(indent + 1, 64)

        elif ctype == 0x0103 and pos + 24 <= len(data):  # RES_XML_END_ELEMENT_TYPE
            indent = max(0, indent - 1)
            _ns_i, name_i = struct.unpack_from("<II", data, pos + 16)
            tag = strings[name_i] if name_i < len(strings) else "elem"
            lines.append(f"{'  ' * indent}</{tag}>")

        pos += csize

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 2. JADX-style DEX -> Clean Java Class Decompiler
# ---------------------------------------------------------------------------
def _access_str(flags: int, is_class: bool = False) -> str:
    parts: list[str] = []
    if flags & 0x0001:
        parts.append("public")
    elif flags & 0x0002:
        parts.append("private")
    elif flags & 0x0004:
        parts.append("protected")
    if flags & 0x0008 and not is_class:
        parts.append("static")
    if flags & 0x0010:
        parts.append("final")
    if flags & 0x0020 and not is_class:
        parts.append("synchronized")
    if flags & 0x0100 and not is_class:
        parts.append("native")
    if flags & 0x0400 and not (flags & 0x0200):
        parts.append("abstract")
    return " ".join(parts)


def _full_java_type(desc: str, imports: set[str]) -> str:
    arr = ""
    while desc.startswith("["):
        arr += "[]"
        desc = desc[1:]
    prim = {
        "V": "void", "Z": "boolean", "B": "byte", "S": "short",
        "C": "char", "I": "int", "J": "long", "F": "float", "D": "double",
    }
    if desc in prim:
        return prim[desc] + arr
    if desc.startswith("L") and desc.endswith(";"):
        fqn = desc[1:-1].replace("/", ".")
        if not fqn.startswith("java.lang.") and "." in fqn:
            imports.add(fqn.split("$")[0])
        return fqn.rsplit(".", 1)[-1].replace("$", ".") + arr
    return desc + arr


_JAVA_COND_INV = {
    "==": "!=", "!=": "==",
    "<": ">=", ">=": "<",
    "<=": ">", ">": "<=",
}

_JAVA_CAST_OPS = {
    "int-to-long": "long", "int-to-float": "float", "int-to-double": "double",
    "long-to-int": "int", "long-to-float": "float", "long-to-double": "double",
    "float-to-int": "int", "float-to-long": "long", "float-to-double": "double",
    "double-to-int": "int", "double-to-long": "long", "double-to-float": "float",
    "int-to-byte": "byte", "int-to-char": "char", "int-to-short": "short",
}


def _expand_dalvik_regs(regs_part: str) -> list[str]:
    """Expand both `{v0, v1, v2}` and range syntax `{v0 .. v5}` into individual register names."""
    s = regs_part.strip()
    if not s:
        return []
    m_range = re.match(r"^([vp])(\d+)\s*\.\.\s*([vp])(\d+)$", s)
    if m_range:
        pref, a, _, b = m_range.group(1), int(m_range.group(2)), m_range.group(3), int(m_range.group(4))
        if b >= a and b - a <= 32:
            return [f"{pref}{i}" for i in range(a, b + 1)]
    return [a.strip() for a in s.split(",") if a.strip()]


def _invert_java_cond(cond: str) -> str:
    c = cond.strip()
    m = re.match(r"^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", c)
    if m and "&&" not in c and "||" not in c:
        return f"{m.group(1).strip()} {_JAVA_COND_INV[m.group(2)]} {m.group(3).strip()}"
    if c.startswith("!(") and c.endswith(")"):
        return c[2:-1]
    return f"!({c})"


def _java_braces_balanced(chunk: list[str]) -> bool:
    depth = 0
    for ln in chunk:
        for ch in ln:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    return False
    return depth == 0


def _structure_java_body(body_lines: list[str], label_prefix: str = "L_") -> tuple[list[str], list[dict[str, Any]]]:
    """Structure Dalvik goto/branch spaghetti into clean Java `do/while`, `if/else`, `if`, and early returns."""
    re_lbl = re.compile(rf"^\s*({re.escape(label_prefix)}[0-9a-fA-F]+):\s*(?://.*)?$")
    re_if_goto = re.compile(rf"^(\s*)if \((.+)\) goto ({re.escape(label_prefix)}[0-9a-fA-F]+);(?:\s*//.*)?$")
    re_goto = re.compile(rf"^(\s*)goto ({re.escape(label_prefix)}[0-9a-fA-F]+);(?:\s*//.*)?$")
    re_any_goto = re.compile(rf"\bgoto ({re.escape(label_prefix)}[0-9a-fA-F]+);")

    def count_refs(arr: list[str]) -> dict[str, int]:
        c: dict[str, int] = {}
        for ln in arr:
            for m in re_any_goto.finditer(ln):
                c[m.group(1)] = c.get(m.group(1), 0) + 1
        return c

    lines = list(body_lines)

    # Pre-pass: remove unreferenced labels
    pre_refs = count_refs(lines)
    lines = [ln for ln in lines if not (re_lbl.match(ln) and pre_refs.get(re_lbl.match(ln).group(1), 0) == 0)]

    # Pass 1: Collapse backward jumps into `do { ... } while (cond);` or `while (true) { ... }`
    for _ in range(24):
        changed = False
        label_pos: dict[str, int] = {}
        for idx, ln in enumerate(lines):
            ml = re_lbl.match(ln)
            if ml:
                label_pos[ml.group(1)] = idx
        refs = count_refs(lines)
        for idx, ln in enumerate(lines):
            mig = re_if_goto.match(ln)
            mug = re_goto.match(ln)
            if mig and mig.group(3) in label_pos and label_pos[mig.group(3)] < idx:
                lidx = label_pos[mig.group(3)]
                ind, cond, lbl = mig.group(1), mig.group(2), mig.group(3)
                chunk = lines[lidx + 1 : idx]
                if chunk and _java_braces_balanced(chunk):
                    inner = ["    " + x.lstrip() if x.strip() else "" for x in chunk]
                    # Preserve relative indentation
                    inner = [("    " + x if x.strip() else "") for x in chunk]
                    hdr = [f"{ind}do {{"] if refs.get(lbl, 0) <= 1 else [lines[lidx], f"{ind}do {{"]
                    lines[lidx : idx + 1] = hdr + inner + [f"{ind}}} while ({cond});"]
                    changed = True
                    break
            elif mug and mug.group(2) in label_pos and label_pos[mug.group(2)] < idx:
                lidx = label_pos[mug.group(2)]
                ind, lbl = mug.group(1), mug.group(2)
                chunk = lines[lidx + 1 : idx]
                if chunk and _java_braces_balanced(chunk):
                    inner = [("    " + x if x.strip() else "") for x in chunk]
                    hdr = [f"{ind}while (true) {{"] if refs.get(lbl, 0) <= 1 else [lines[lidx], f"{ind}while (true) {{"]
                    lines[lidx : idx + 1] = hdr + inner + [f"{ind}}}"]
                    changed = True
                    break
        if not changed:
            break

    # Pass 2: Collapse `if (cond) goto L_x; ... goto L_y; L_x: ... L_y:` and `if (cond) goto L_x; ... L_x:`
    for _ in range(48):
        changed = False
        refs = count_refs(lines)
        label_pos = {}
        for idx, ln in enumerate(lines):
            ml = re_lbl.match(ln)
            if ml:
                label_pos[ml.group(1)] = idx
        i = 0
        while i < len(lines):
            mig = re_if_goto.match(lines[i])
            if mig:
                ind, cond, tgt = mig.group(1), mig.group(2), mig.group(3)
                tgt_idx = label_pos.get(tgt)
                if tgt_idx is not None and i + 1 < tgt_idx <= i + 40:
                    mid = lines[i + 1 : tgt_idx]
                    if not any(re_lbl.match(x) for x in mid) and _java_braces_balanced(mid) and refs.get(tgt, 0) == 1:
                        non_empty = [k for k, x in enumerate(mid) if x.strip()]
                        if non_empty:
                            last_k = non_empty[-1]
                            mug = re_goto.match(mid[last_k])
                            if mug:
                                end_lbl = mug.group(2)
                                end_idx = label_pos.get(end_lbl)
                                if end_idx is not None and tgt_idx + 1 < end_idx <= tgt_idx + 40:
                                    else_mid = lines[tgt_idx + 1 : end_idx]
                                    if not any(re_lbl.match(x) for x in else_mid) and _java_braces_balanced(else_mid):
                                        inv = _invert_java_cond(cond)
                                        then_b = ["    " + x for x in mid[:last_k] if x.strip()]
                                        else_b = ["    " + x for x in else_mid if x.strip()]
                                        if not then_b:
                                            repl = [f"{ind}if ({cond}) {{"] + else_b + [f"{ind}}}"]
                                        else:
                                            repl = [f"{ind}if ({inv}) {{"] + then_b + [f"{ind}}} else {{"] + else_b + [f"{ind}}}"]
                                        if refs.get(end_lbl, 0) <= 1:
                                            lines[i : end_idx + 1] = repl
                                        else:
                                            lines[i:end_idx] = repl
                                        changed = True
                                        break
                        inv = _invert_java_cond(cond)
                        stripped = [x for x in mid if x.strip()]
                        if len(stripped) == 1 and re_goto.match(stripped[0]):
                            mug_o = re_goto.match(stripped[0])
                            repl = [f"{ind}if ({inv}) goto {mug_o.group(2)};"]
                        elif not stripped:
                            repl = []
                        else:
                            then_b = ["    " + x for x in stripped]
                            repl = [f"{ind}if ({inv}) {{"] + then_b + [f"{ind}}}"]
                        lines[i : tgt_idx + 1] = repl
                        changed = True
                        break
            i += 1
        if not changed:
            break

    # Pass 3: Inline trivial return/throw labels & prune unreferenced labels
    for _ in range(2):
        term_labels: dict[str, str] = {}
        for idx, ln in enumerate(lines):
            ml = re_lbl.match(ln)
            if ml and idx + 1 < len(lines):
                nxt = lines[idx + 1].strip()
                if nxt.startswith(("return", "throw ")) and nxt.endswith(";"):
                    term_labels[ml.group(1)] = nxt
        if term_labels:
            new_l: list[str] = []
            for ln in lines:
                mug = re_goto.match(ln)
                mig = re_if_goto.match(ln)
                if mug and mug.group(2) in term_labels:
                    new_l.append(f"{mug.group(1)}{term_labels[mug.group(2)]}")
                elif mig and mig.group(3) in term_labels:
                    new_l.append(f"{mig.group(1)}if ({mig.group(2)}) {term_labels[mig.group(3)]}")
                else:
                    new_l.append(ln)
            lines = new_l

        final_refs = count_refs(lines)
        cleaned: list[str] = []
        surviving: list[dict[str, Any]] = []
        skip_dead_term = False
        for ln in lines:
            ml = re_lbl.match(ln)
            if ml:
                lbl = ml.group(1)
                if final_refs.get(lbl, 0) == 0:
                    # If previous statement was already an unconditional return/throw/goto,
                    # the body of this unreferenced label is unreachable dead code!
                    prev_code = next((x.strip() for x in reversed(cleaned) if x.strip() and not x.strip().startswith("//")), "")
                    if prev_code.startswith(("return", "throw ", "goto ")):
                        skip_dead_term = True
                    continue
                skip_dead_term = False
                surviving.append(
                    {
                        "name": lbl,
                        "address": "0x" + lbl[len(label_prefix) :],
                        "is_loop": False,
                    }
                )
                cleaned.append(ln)
                continue
            if skip_dead_term:
                st = ln.strip()
                if not st:
                    continue
                if st.startswith(("return", "throw ")) and st.endswith(";"):
                    continue
                skip_dead_term = False
            cleaned.append(ln)
        lines = cleaned

    # Pass 4: Peephole cleanups:
    #  - `v0 = expr; return v0;` -> `return expr;`
    #  - `v0 = expr; dst = v0;` (when dst is field/static) -> `dst = expr;`
    #  - `v0 = expr; v0 = v0.method(...)` -> `v0 = expr.method(...)`
    re_assign = re.compile(r"^(\s*)(v\d+)\s*=\s*(.+);$")
    for _ in range(3):
        out_p: list[str] = []
        i = 0
        changed = False
        while i < len(lines):
            m1 = re_assign.match(lines[i])
            if m1 and i + 1 < len(lines):
                ind, reg, rhs = m1.group(1), m1.group(2), m1.group(3).strip()
                nxt = lines[i + 1]
                nxt_s = nxt.strip()
                # `v0 = expr; return v0;` -> `return expr;`
                if nxt_s == f"return {reg};" and nxt.startswith(ind):
                    out_p.append(f"{ind}return {rhs};")
                    i += 2
                    changed = True
                    continue
                # `v0 = expr; return v0.foo(...);` -> `return expr.foo(...);`
                if nxt_s.startswith(f"return {reg}.") and nxt.startswith(ind) and len(rhs) <= 45 and not rhs.startswith("("):
                    out_p.append(f"{ind}return {rhs}{nxt_s[len(f'return {reg}'):]}")
                    i += 2
                    changed = True
                    continue
                # `v0 = expr; v0 = v0.foo(...);` -> `v0 = expr.foo(...);`
                m2 = re_assign.match(nxt)
                if m2 and m2.group(2) == reg and m2.group(3).startswith(f"{reg}.") and len(rhs) <= 45 and not rhs.startswith("("):
                    out_p.append(f"{ind}{reg} = {rhs}{m2.group(3)[len(reg):]};")
                    i += 2
                    changed = True
                    continue
            out_p.append(lines[i])
            i += 1
        lines = out_p
        if not changed:
            break

    return lines, surviving


def _decompile_method_java(
    dex: DexFile,
    m: dict[str, Any],
    imports: set[str],
    class_short: str,
) -> list[str]:
    """Decompile one DEX method into clean, JADX-style structured Java lines."""
    flags = m["access_flags"]
    is_static = bool(flags & 0x0008)
    mname = m["name"].rsplit(".", 1)[-1]
    mods = _access_str(flags, is_class=False)
    ret_t = _full_java_type(m["ret_type"], imports)

    # Map Dalvik parameter registers (last `ins_size` registers are `this` + params)
    regs_size = m["regs_size"]
    ins_size = m["ins_size"]
    first_param = max(0, regs_size - ins_size)
    reg_alias: dict[str, str] = {}
    param_names: set[str] = set()
    param_decls: list[str] = []

    cur_reg = first_param
    if not is_static and mname != "<clinit>":
        reg_alias[f"v{cur_reg}"] = "this"
        param_names.add("this")
        cur_reg += 1
    for i, pt in enumerate(m["params"]):
        jt = _full_java_type(pt, imports)
        pname = f"arg{i}"
        param_decls.append(f"{jt} {pname}")
        reg_alias[f"v{cur_reg}"] = pname
        param_names.add(pname)
        cur_reg += 2 if pt in ("J", "D") else 1

    # Method header
    if mname == "<clinit>":
        sig_line = "    static {"
    elif mname == "<init>":
        sig_line = f"    {(mods + ' ') if mods else ''}{class_short}({', '.join(param_decls)}) {{"
    else:
        sig_line = f"    {(mods + ' ') if mods else ''}{ret_t} {mname}({', '.join(param_decls)}) {{"

    insns = dex.disassemble_method(m, max_insns=320)
    if not insns:
        return [sig_line, "    }"]

    if_map = {
        "if-eq": "==", "if-ne": "!=", "if-lt": "<", "if-ge": ">=", "if-gt": ">", "if-le": "<=",
        "if-eqz": "== 0", "if-nez": "!= 0", "if-ltz": "< 0", "if-gez": ">= 0", "if-gtz": "> 0", "if-lez": "<= 0",
    }
    bin_map = {
        "add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%",
        "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>",
    }

    jumped_addrs = {i["target_int"] for i in insns if i.get("target_int") is not None}
    # ONLY pure constants/class literals are cached in `const_expr` — NEVER side-effecting `new` or method calls!
    const_expr: dict[str, str] = {}
    pending_new: dict[str, str] = {}
    last_call_expr = ""
    body: list[str] = []

    def rname(r: str) -> str:
        r = r.strip()
        return reg_alias.get(r, r)

    def rval(r: str) -> str:
        r = r.strip()
        if r in const_expr:
            return const_expr[r]
        return reg_alias.get(r, r)

    def invalidate(r: str) -> None:
        const_expr.pop(r.strip(), None)

    for idx, ins in enumerate(insns):
        if idx > 0 and ins["addr_int"] in jumped_addrs:
            const_expr.clear()
            body.append(f"      L_{ins['addr_int']:x}:")

        op = ins["mnemonic"]
        op_s = ins["op_str"]

        if op == "nop":
            continue
        if op == "return-void":
            if idx < len(insns) - 1:
                body.append("        return;")
            continue
        if op.startswith("return"):
            rv = rval(op_s)
            if rv == "0" and m["ret_type"].startswith(("L", "[")):
                rv = "null"
            elif m["ret_type"] == "Z":
                if rv == "0":
                    rv = "false"
                elif rv in ("1", "0x1"):
                    rv = "true"
            body.append(f"        return {rv};")
            continue
        if op == "throw":
            body.append(f"        throw {rval(op_s)};")
            continue
        if op.startswith("goto"):
            lbl = f"L_{ins['target_int']:x}" if ins.get("target_int") is not None else op_s
            body.append(f"        goto {lbl};")
            continue
        if op in if_map:
            parts = [p.strip() for p in op_s.split(",")]
            lbl = f"L_{ins['target_int']:x}" if ins.get("target_int") is not None else parts[-1]
            if len(parts) == 3:
                body.append(f"        if ({rval(parts[0])} {if_map[op]} {rval(parts[1])}) goto {lbl};")
            else:
                body.append(f"        if ({rval(parts[0])} {if_map[op]}) goto {lbl};")
            continue
        if op.startswith("const"):
            dst, _, val = op_s.partition(",")
            dst_k = dst.strip()
            v = val.strip()
            if op == "const-class":
                v = f"{_full_java_type(v, imports)}.class"
            elif re.match(r"^-?0x[0-9a-fA-F]+$", v):
                iv = int(v, 16)
                if -256 <= iv <= 255:
                    v = str(iv)
            const_expr[dst_k] = v
            # Only suppress emitting `dst = v;` if the VERY NEXT instruction directly consumes `dst_k`
            # and `dst_k` is not read again after that (prevents deleting live init like `v0 = 0;`).
            next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
            next_op = next_ins["mnemonic"] if next_ins else ""
            next_ops = next_ins["op_str"] if next_ins else ""
            next_uses_dst = bool(re.search(rf"\b{re.escape(dst_k)}\b", next_ops))
            later_uses = any(
                re.search(rf"\b{re.escape(dst_k)}\b", x["op_str"])
                for x in insns[idx + 2 : idx + 10]
            )
            single_use_consumer = (
                next_uses_dst
                and not later_uses
                and next_op.startswith(("invoke", "sput", "iput", "aput", "return", "if-", "new-array"))
            )
            if not single_use_consumer:
                body.append(f"        {rname(dst_k)} = {v};")
            continue
        if op == "new-instance":
            dst, _, typ = op_s.partition(",")
            dst_k = dst.strip()
            invalidate(dst_k)
            pending_new[dst_k] = _full_java_type(typ.strip(), imports)
            continue
        if op == "new-array":
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                arr_t = _full_java_type(parts[2], imports).removesuffix("[]")
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} = new {arr_t}[{rval(parts[1])}];")
            continue
        if op == "array-length":
            dst, _, arr = op_s.partition(",")
            invalidate(dst)
            body.append(f"        {rname(dst)} = {rval(arr)}.length;")
            continue
        if op == "check-cast":
            dst, _, typ = op_s.partition(",")
            dst_k = dst.strip()
            jt = _full_java_type(typ.strip(), imports)
            val_s = rval(dst_k)
            invalidate(dst_k)
            body.append(f"        {rname(dst_k)} = ({jt}) {val_s};")
            continue
        if op == "instance-of":
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                jt = _full_java_type(parts[2], imports)
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} = ({rval(parts[1])} instanceof {jt});")
            continue
        if op.startswith("move-result"):
            dst = op_s.strip()
            invalidate(dst)
            if last_call_expr:
                next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
                next_op = next_ins["mnemonic"] if next_ins else ""
                next_ops = next_ins["op_str"].strip() if next_ins else ""
                # Single-use immediate return/throw folding: `return Foo.bar();`
                if next_op.startswith("return") and next_ops == dst:
                    const_expr[dst] = last_call_expr
                elif next_op == "throw" and next_ops == dst:
                    const_expr[dst] = last_call_expr
                else:
                    body.append(f"        {rname(dst)} = {last_call_expr};")
                last_call_expr = ""
            continue
        if op == "move-exception":
            dst = op_s.strip()
            invalidate(dst)
            dn = rname(dst)
            body.append("        // catch (Throwable)")
            if dn in param_names:
                body.append(f"        {dn} = caughtException;")
            else:
                body.append(f"        Throwable {dn} = caughtException;")
            continue
        if op.startswith("move"):
            dst, _, src = op_s.partition(",")
            src_v = rval(src)
            invalidate(dst)
            body.append(f"        {rname(dst)} = {src_v};")
            continue
        if op.startswith("iget"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                fname = parts[2].split("->")[-1].split(":")[0]
                obj_v = rval(parts[1])
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} = {obj_v}.{fname};")
            continue
        if op.startswith("iput"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                fname = parts[2].split("->")[-1].split(":")[0]
                body.append(f"        {rval(parts[1])}.{fname} = {rval(parts[0])};")
            continue
        if op.startswith("sget"):
            dst, _, fld = op_s.partition(",")
            cls_f = fld.strip().split("->")
            cname = _full_java_type(cls_f[0], imports) if len(cls_f) > 1 else ""
            fname = cls_f[-1].split(":")[0]
            invalidate(dst)
            body.append(f"        {rname(dst)} = {cname}.{fname};")
            continue
        if op.startswith("sput"):
            src, _, fld = op_s.partition(",")
            cls_f = fld.strip().split("->")
            cname = _full_java_type(cls_f[0], imports) if len(cls_f) > 1 else ""
            fname = cls_f[-1].split(":")[0]
            body.append(f"        {cname}.{fname} = {rval(src)};")
            continue
        if op.startswith("aget"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                arr_v, idx_v = rval(parts[1]), rval(parts[2])
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} = {arr_v}[{idx_v}];")
            continue
        if op.startswith("aput"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                body.append(f"        {rval(parts[1])}[{rval(parts[2])}] = {rval(parts[0])};")
            continue
        if op.startswith("invoke"):
            brace_end = op_s.find("}")
            regs_part = op_s[1:brace_end].strip() if op_s.startswith("{") and brace_end != -1 else ""
            sig_part = op_s[brace_end + 1 :].lstrip(", ").strip() if brace_end != -1 else op_s
            cls_m = sig_part.split("->")
            cname = _full_java_type(cls_m[0], imports) if len(cls_m) > 1 else ""
            callee = cls_m[-1].split("(")[0]
            raw_args = _expand_dalvik_regs(regs_part)

            # Constructor fusion: new-instance + invoke-direct <init> -> new ClassName(args)
            if callee == "<init>" and raw_args:
                obj_reg = raw_args[0]
                ctor_args = ", ".join(rval(a) for a in raw_args[1:])
                if obj_reg in pending_new:
                    cls_new = pending_new.pop(obj_reg)
                    expr = f"new {cls_new}({ctor_args})"
                    invalidate(obj_reg)
                    next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
                    next_op = next_ins["mnemonic"] if next_ins else ""
                    next_ops = next_ins["op_str"].strip() if next_ins else ""
                    # Single-use immediate `throw new Foo(...)` / `return new Foo(...)`
                    if next_op in ("throw", "return-object") and next_ops == obj_reg:
                        const_expr[obj_reg] = expr
                    else:
                        body.append(f"        {rname(obj_reg)} = {expr};")
                elif rname(obj_reg) == "this":
                    body.append(f"        super({ctor_args});")
                else:
                    invalidate(obj_reg)
                    body.append(f"        {rname(obj_reg)} = new {cname}({ctor_args});")
                continue

            if op.startswith("invoke-static"):
                call_expr = f"{cname}.{callee}({', '.join(rval(a) for a in raw_args)})"
            elif raw_args:
                call_expr = f"{rval(raw_args[0])}.{callee}({', '.join(rval(a) for a in raw_args[1:])})"
            else:
                call_expr = f"{cname}.{callee}()"

            next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
            if next_op.startswith("move-result"):
                last_call_expr = call_expr
            else:
                body.append(f"        {call_expr};")
            continue
        if op in _JAVA_CAST_OPS:
            dst, _, src = op_s.partition(",")
            sv = rval(src)
            invalidate(dst)
            body.append(f"        {rname(dst)} = ({_JAVA_CAST_OPS[op]}) {sv};")
            continue
        if op.startswith(("cmp-", "cmpl-", "cmpg-")):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                a_v, b_v = rval(parts[1]), rval(parts[2])
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} = ({a_v} == {b_v}) ? 0 : (({a_v} < {b_v}) ? -1 : 1);")
            continue
        if op.startswith("neg-"):
            dst, _, src = op_s.partition(",")
            sv = rval(src)
            invalidate(dst)
            body.append(f"        {rname(dst)} = -{sv};")
            continue
        if op.startswith("not-"):
            dst, _, src = op_s.partition(",")
            sv = rval(src)
            invalidate(dst)
            body.append(f"        {rname(dst)} = ~{sv};")
            continue
        if op == "monitor-enter":
            body.append(f"        // monitor-enter ({rval(op_s)})")
            continue
        if op == "monitor-exit":
            body.append(f"        // monitor-exit ({rval(op_s)})")
            continue
        if op in ("packed-switch", "sparse-switch"):
            reg_s = op_s.split(",")[0].strip()
            body.append(f"        // switch ({rval(reg_s)})")
            continue
        if op == "fill-array-data":
            reg_s = op_s.split(",")[0].strip()
            body.append(f"        // fill-array-data({rval(reg_s)})")
            continue
        if any(op.startswith(k + "-") for k in bin_map):
            sym = bin_map[op.split("-", 1)[0]]
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                a_v, b_v = rval(parts[1]), rval(parts[2])
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} = {a_v} {sym} {b_v};")
            elif len(parts) == 2:
                b_v = rval(parts[1])
                invalidate(parts[0])
                body.append(f"        {rname(parts[0])} {sym}= {b_v};")
            continue

    body, _ = _structure_java_body(body, label_prefix="L_")
    return [sig_line] + body + ["    }"]


def _parse_full_classes(dex: DexFile, max_classes: int = 4000) -> list[dict[str, Any]]:
    """Parse all class_defs with fields, superclasses, and methods for Java generation."""
    methods_by_class: dict[str, list[dict[str, Any]]] = {}
    for m in dex.defined_methods:
        cls_fqn = m["full_name"].rsplit(".", 1)[0]
        methods_by_class.setdefault(cls_fqn, []).append(m)

    classes: list[dict[str, Any]] = []
    for i in range(min(dex.class_defs_size, 10000)):
        off = dex.class_defs_off + i * 32
        if off + 32 > len(dex.data):
            break
        cidx, access, super_idx, _ifaces, _src, _ann, class_data_off, _sval = struct.unpack_from("<8I", dex.data, off)
        desc = dex.types[cidx] if cidx < len(dex.types) else ""
        if not (desc.startswith("L") and desc.endswith(";")):
            continue
        fqn = desc[1:-1].replace("/", ".")
        pkg = fqn.rsplit(".", 1)[0] if "." in fqn else ""
        short = fqn.rsplit(".", 1)[-1]
        super_desc = dex.types[super_idx] if super_idx != 0xFFFFFFFF and super_idx < len(dex.types) else ""

        # Parse class fields from class_data_item
        fields: list[tuple[int, str, str]] = []
        if class_data_off and class_data_off < len(dex.data):
            p = class_data_off
            sf, p = _read_uleb128(dex.data, p)
            ifd, p = _read_uleb128(dex.data, p)
            _, p = _read_uleb128(dex.data, p)
            _, p = _read_uleb128(dex.data, p)
            for cnt in (sf, ifd):
                fid = 0
                for _ in range(cnt):
                    diff, p = _read_uleb128(dex.data, p)
                    facc, p = _read_uleb128(dex.data, p)
                    fid += diff
                    if fid < len(dex.fields):
                        fstr = dex.fields[fid]
                        fpart = fstr.split("->")[-1]
                        fname, _, ftype = fpart.partition(":")
                        fields.append((facc, ftype, fname))

        classes.append(
            {
                "fqn": fqn,
                "package": pkg,
                "short": short,
                "file_path": f"sources/{fqn.replace('.', '/')}.java",
                "access": access,
                "super_desc": super_desc,
                "fields": fields,
                "methods": methods_by_class.get(fqn, []),
            }
        )

    # Prioritize app classes with actual methods over framework classes and empty interfaces
    classes.sort(
        key=lambda c: (
            1 if c["fqn"].startswith(("android.", "androidx.", "kotlin.", "kotlinx.", "java.", "com.google.")) else 0,
            0 if c["methods"] else 1,
            c["fqn"],
        )
    )
    return classes[:max_classes]


def _render_java_class(dex: DexFile, cls: dict[str, Any]) -> str:
    imports: set[str] = set()
    body_blocks: list[str] = []

    for facc, ftype, fname in cls["fields"]:
        mods = _access_str(facc, is_class=False)
        jt = _full_java_type(ftype, imports)
        body_blocks.append(f"    {(mods + ' ') if mods else ''}{jt} {fname};")

    if body_blocks and cls["methods"]:
        body_blocks.append("")

    for m in cls["methods"]:
        body_blocks.extend(_decompile_method_java(dex, m, imports, cls["short"].replace("$", "_")))
        body_blocks.append("")

    mods = _access_str(cls["access"], is_class=True)
    kind = "interface" if (cls["access"] & 0x0200) else ("enum" if (cls["access"] & 0x4000) else "class")
    ext_clause = ""
    if cls["super_desc"] and cls["super_desc"] != "Ljava/lang/Object;" and kind == "class":
        ext_clause = f" extends {_full_java_type(cls['super_desc'], imports)}"

    lines: list[str] = []
    if cls["package"]:
        lines.append(f"package {cls['package']};")
        lines.append("")
    clean_imports = sorted(imp for imp in imports if not imp.startswith(cls["package"] + ".") or imp.count(".") > cls["package"].count(".") + 1)
    if clean_imports:
        for imp in clean_imports:
            lines.append(f"import {imp};")
        lines.append("")

    lines.append(f"{(mods + ' ') if mods else ''}{kind} {cls['short'].replace('$', '_')}{ext_clause} {{")
    lines.extend(body_blocks)
    lines.append("}")
    return "\n".join(lines)


def decompile_apk_project(path: str, selected_file: str | None = None) -> dict[str, Any]:
    """Decompile an APK or DEX into a virtual Java project tree + selected file source."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    files_index: list[dict[str, Any]] = []
    manifest_xml: str | None = None

    with open(path, "rb") as f:
        magic = f.read(4)

    if magic == b"PK\x03\x04":
        with zipfile.ZipFile(path, "r") as zf:
            if _zip_has(zf, "AndroidManifest.xml"):
                manifest_xml = decode_axml(safe_zip_read(zf, "AndroidManifest.xml", max_bytes=16 * 1024 * 1024))
                files_index.append({"path": "AndroidManifest.xml", "kind": "xml", "methods": 0})

    all_dex = load_all_dex_bytes(path)
    if not all_dex:
        raise ValueError("No *.dex found inside file")

    cls_by_path: dict[str, tuple[DexFile, dict[str, Any]]] = {}
    total_methods = 0
    for _dname, dex_bytes in all_dex:
        try:
            dex = DexFile(dex_bytes)
        except Exception:
            continue
        for c in _parse_full_classes(dex, max_classes=10000):
            if c["file_path"] not in cls_by_path:
                cls_by_path[c["file_path"]] = (dex, c)
                total_methods += len(c["methods"])
                files_index.append({"path": c["file_path"], "kind": "java", "methods": len(c["methods"])})

    ordered_paths = list(cls_by_path.keys())
    target = selected_file
    if not target or (target != "AndroidManifest.xml" and target not in cls_by_path):
        # Prefer first class with actual methods over empty interfaces
        with_methods = [p for p in ordered_paths if cls_by_path[p][1]["methods"]]
        target = with_methods[0] if with_methods else (ordered_paths[0] if ordered_paths else ("AndroidManifest.xml" if manifest_xml else ""))

    if target == "AndroidManifest.xml" and manifest_xml is not None:
        source = manifest_xml
        lang = "xml"
    elif target in cls_by_path:
        dex_inst, cls_obj = cls_by_path[target]
        source = _render_java_class(dex_inst, cls_obj)
        lang = "java"
    else:
        source = "// No decompilable Java classes found."
        lang = "java"

    return {
        "filename": os.path.basename(path),
        "dex_count": len(all_dex),
        "class_count": len(cls_by_path),
        "method_count": total_methods,
        "files": files_index,
        "active_file": target,
        "language": lang,
        "source": source,
    }


def export_apk_java_zip(path: str) -> tuple[str, bytes]:
    """Export the full decompiled APK Java project (Manifest + all .java from all DEXes) as a ZIP."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    base = os.path.splitext(os.path.basename(path))[0]
    buf = io.BytesIO()
    seen_paths: set[str] = set()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        with open(path, "rb") as f:
            magic = f.read(4)
        if magic == b"PK\x03\x04":
            with zipfile.ZipFile(path, "r") as in_zf:
                if _zip_has(in_zf, "AndroidManifest.xml"):
                    out_zf.writestr("AndroidManifest.xml", decode_axml(safe_zip_read(in_zf, "AndroidManifest.xml", max_bytes=16 * 1024 * 1024)))
        for _dname, dex_bytes in load_all_dex_bytes(path):
            try:
                dex = DexFile(dex_bytes)
            except Exception:
                continue
            for cls in _parse_full_classes(dex, max_classes=4000):
                if cls["file_path"] in seen_paths:
                    continue
                seen_paths.add(cls["file_path"])
                out_zf.writestr(cls["file_path"], _render_java_class(dex, cls))
    return f"{base}_java_src.zip", buf.getvalue()
