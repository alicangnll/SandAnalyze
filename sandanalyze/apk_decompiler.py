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
import struct
import zipfile
from typing import Any

from sandanalyze.dex_analyzer import DexFile, _pretty_type, _read_uleb128, load_all_dex_bytes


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

            pad = "  " * indent
            if attrs:
                lines.append(f"{pad}<{tag} {' '.join(attrs)}>")
            else:
                lines.append(f"{pad}<{tag}>")
            indent += 1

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


def _decompile_method_java(
    dex: DexFile,
    m: dict[str, Any],
    imports: set[str],
    class_short: str,
) -> list[str]:
    """Decompile one DEX method into clean, JADX-style Java lines."""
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
    param_decls: list[str] = []

    cur_reg = first_param
    if not is_static and mname != "<clinit>":
        reg_alias[f"v{cur_reg}"] = "this"
        cur_reg += 1
    for i, pt in enumerate(m["params"]):
        jt = _full_java_type(pt, imports)
        pname = f"arg{i}"
        param_decls.append(f"{jt} {pname}")
        reg_alias[f"v{cur_reg}"] = pname
        cur_reg += 2 if pt in ("J", "D") else 1

    # Method header
    if mname == "<clinit>":
        sig_line = "    static {"
    elif mname == "<init>":
        sig_line = f"    {(mods + ' ') if mods else ''}{class_short}({', '.join(param_decls)}) {{"
    else:
        sig_line = f"    {(mods + ' ') if mods else ''}{ret_t} {mname}({', '.join(param_decls)}) {{"

    insns = dex.disassemble_method(m, max_insns=220)
    if not insns:
        return [sig_line, "    }"]

    # Lightweight per-block expression folding (JADX-style SSA inline)
    if_map = {
        "if-eq": "==", "if-ne": "!=", "if-lt": "<", "if-ge": ">=", "if-gt": ">", "if-le": "<=",
        "if-eqz": "== 0", "if-nez": "!= 0", "if-ltz": "< 0", "if-gez": ">= 0", "if-gtz": "> 0", "if-lez": "<= 0",
    }
    bin_map = {
        "add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%",
        "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>",
    }

    jumped_addrs = {i["target_int"] for i in insns if i.get("target_int") is not None}
    reg_expr: dict[str, str] = {}
    pending_new: dict[str, str] = {}
    last_call_expr = ""
    body: list[str] = []

    def rname(r: str) -> str:
        r = r.strip()
        return reg_alias.get(r, r)

    def rval(r: str) -> str:
        r = r.strip()
        if r in reg_expr:
            return reg_expr[r]
        return reg_alias.get(r, r)

    for idx, ins in enumerate(insns):
        if idx > 0 and ins["addr_int"] in jumped_addrs:
            reg_expr.clear()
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
            body.append(f"        return {rval(op_s)};")
            continue
        if op == "throw":
            body.append(f"        throw {rval(op_s)};")
            continue
        if op.startswith("goto"):
            lbl = f"L_{ins['target_int']:x}" if ins.get("target_int") else op_s
            body.append(f"        goto {lbl};")
            continue
        if op in if_map:
            parts = [p.strip() for p in op_s.split(",")]
            lbl = f"L_{ins['target_int']:x}" if ins.get("target_int") else parts[-1]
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
            reg_expr[dst_k] = v
            # Emit explicit assignment only if not immediately consumed
            next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
            if not (next_op.startswith(("invoke", "sput", "iput", "aput", "return", "if-", "new-array"))):
                body.append(f"        {rname(dst_k)} = {v};")
            continue
        if op == "new-instance":
            dst, _, typ = op_s.partition(",")
            pending_new[dst.strip()] = _full_java_type(typ.strip(), imports)
            continue
        if op == "new-array":
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                arr_t = _full_java_type(parts[2], imports).removesuffix("[]")
                expr = f"new {arr_t}[{rval(parts[1])}]"
                reg_expr[parts[0]] = expr
                body.append(f"        {rname(parts[0])} = {expr};")
            continue
        if op == "array-length":
            dst, _, arr = op_s.partition(",")
            expr = f"{rval(arr)}.length"
            reg_expr[dst.strip()] = expr
            body.append(f"        {rname(dst)} = {expr};")
            continue
        if op == "check-cast":
            dst, _, typ = op_s.partition(",")
            jt = _full_java_type(typ.strip(), imports)
            expr = f"({jt}) {rval(dst)}"
            reg_expr[dst.strip()] = expr
            continue
        if op == "instance-of":
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                jt = _full_java_type(parts[2], imports)
                body.append(f"        {rname(parts[0])} = {rval(parts[1])} instanceof {jt};")
            continue
        if op.startswith("move-result"):
            dst = op_s.strip()
            if last_call_expr:
                reg_expr[dst] = last_call_expr
                next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
                if not next_op.startswith(("sput", "iput", "return")):
                    body.append(f"        {rname(dst)} = {last_call_expr};")
                last_call_expr = ""
            continue
        if op == "move-exception":
            body.append(f"        Exception {rname(op_s)} = caughtException;")
            continue
        if op.startswith("move"):
            dst, _, src = op_s.partition(",")
            body.append(f"        {rname(dst)} = {rval(src)};")
            continue
        if op.startswith("iget"):
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                fname = parts[2].split("->")[-1].split(":")[0]
                expr = f"{rval(parts[1])}.{fname}"
                reg_expr[parts[0]] = expr
                next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
                if not next_op.startswith(("invoke", "return", "if-")):
                    body.append(f"        {rname(parts[0])} = {expr};")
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
            expr = f"{cname}.{fname}"
            reg_expr[dst.strip()] = expr
            next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
            if not next_op.startswith(("invoke", "return", "array-length")):
                body.append(f"        {rname(dst)} = {expr};")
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
                expr = f"{rval(parts[1])}[{rval(parts[2])}]"
                reg_expr[parts[0]] = expr
                body.append(f"        {rname(parts[0])} = {expr};")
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
            raw_args = [a.strip() for a in regs_part.split(",") if a.strip()]

            # Constructor fusion: new-instance + invoke-direct <init> -> new ClassName(args)
            if callee == "<init>" and raw_args:
                obj_reg = raw_args[0]
                ctor_args = ", ".join(rval(a) for a in raw_args[1:])
                if obj_reg in pending_new:
                    cls_new = pending_new.pop(obj_reg)
                    expr = f"new {cls_new}({ctor_args})"
                    reg_expr[obj_reg] = expr
                    next_op = insns[idx + 1]["mnemonic"] if idx + 1 < len(insns) else ""
                    if not next_op.startswith(("sput", "iput", "return")):
                        body.append(f"        {rname(obj_reg)} = {expr};")
                elif rname(obj_reg) == "this":
                    body.append(f"        super({ctor_args});")
                else:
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
        if any(op.startswith(k + "-") for k in bin_map):
            sym = bin_map[op.split("-", 1)[0]]
            parts = [p.strip() for p in op_s.split(",")]
            if len(parts) == 3:
                body.append(f"        {rname(parts[0])} = {rval(parts[1])} {sym} {rval(parts[2])};")
            elif len(parts) == 2:
                body.append(f"        {rname(parts[0])} {sym}= {rval(parts[1])};")
            continue

    return [sig_line] + body + ["    }"]


def _parse_full_classes(dex: DexFile, max_classes: int = 120) -> list[dict[str, Any]]:
    """Parse all class_defs with fields, superclasses, and methods for Java generation."""
    methods_by_class: dict[str, list[dict[str, Any]]] = {}
    for m in dex.defined_methods:
        cls_fqn = m["full_name"].rsplit(".", 1)[0]
        methods_by_class.setdefault(cls_fqn, []).append(m)

    classes: list[dict[str, Any]] = []
    for i in range(min(dex.class_defs_size, 2000)):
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
        if len(classes) >= max_classes:
            break

    # Prioritize app classes over framework classes
    classes.sort(key=lambda c: (1 if c["fqn"].startswith(("android.", "androidx.", "kotlin.", "java.")) else 0, c["fqn"]))
    return classes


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
            if "AndroidManifest.xml" in zf.namelist():
                manifest_xml = decode_axml(zf.read("AndroidManifest.xml"))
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
        for c in _parse_full_classes(dex, max_classes=150):
            if c["file_path"] not in cls_by_path:
                cls_by_path[c["file_path"]] = (dex, c)
                total_methods += len(c["methods"])
                files_index.append({"path": c["file_path"], "kind": "java", "methods": len(c["methods"])})

    ordered_paths = list(cls_by_path.keys())
    target = selected_file
    if not target or (target != "AndroidManifest.xml" and target not in cls_by_path):
        target = ordered_paths[0] if ordered_paths else ("AndroidManifest.xml" if manifest_xml else "")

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
                if "AndroidManifest.xml" in in_zf.namelist():
                    out_zf.writestr("AndroidManifest.xml", decode_axml(in_zf.read("AndroidManifest.xml")))
        for _dname, dex_bytes in load_all_dex_bytes(path):
            try:
                dex = DexFile(dex_bytes)
            except Exception:
                continue
            for cls in _parse_full_classes(dex, max_classes=300):
                if cls["file_path"] in seen_paths:
                    continue
                seen_paths.add(cls["file_path"])
                out_zf.writestr(cls["file_path"], _render_java_class(dex, cls))
    return f"{base}_java_src.zip", buf.getvalue()
