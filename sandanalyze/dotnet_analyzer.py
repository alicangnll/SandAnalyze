"""Pure-Python .NET (C# / CLR / ECMA-335) Metadata & CIL/IL Disassembler.

Zero external dependencies beyond `pefile` (optional fallback included):
  - Parses IMAGE_COR20_HEADER (Data Directory #14)
  - Parses BSJB CLI Metadata Root & Streams (#~, #-, #Strings, #US, #Blob, #GUID)
  - Decodes Metadata Tables: Module, TypeRef, TypeDef, Field, MethodDef, MemberRef, Assembly, AssemblyRef
  - Extracts all #US (UTF-16LE user strings) and #Strings identifiers
  - Disassembles CIL/IL method bodies (Tiny & Fat headers) with inline token/string resolution
"""

from __future__ import annotations

import struct
from typing import Any

# Common single-byte CIL opcodes: opcode -> (mnemonic, operand_kind)
# operand_kind: none, i8, i32, i64, f32, f64, br8, br32, tok, var8, switch
_CIL_1BYTE: dict[int, tuple[str, str]] = {
    0x00: ("nop", "none"), 0x01: ("break", "none"),
    0x02: ("ldarg.0", "none"), 0x03: ("ldarg.1", "none"), 0x04: ("ldarg.2", "none"), 0x05: ("ldarg.3", "none"),
    0x06: ("ldloc.0", "none"), 0x07: ("ldloc.1", "none"), 0x08: ("ldloc.2", "none"), 0x09: ("ldloc.3", "none"),
    0x0A: ("stloc.0", "none"), 0x0B: ("stloc.1", "none"), 0x0C: ("stloc.2", "none"), 0x0D: ("stloc.3", "none"),
    0x0E: ("ldarg.s", "var8"), 0x0F: ("ldarga.s", "var8"), 0x10: ("starg.s", "var8"),
    0x11: ("ldloc.s", "var8"), 0x12: ("ldloca.s", "var8"), 0x13: ("stloc.s", "var8"),
    0x14: ("ldnull", "none"), 0x15: ("ldc.i4.m1", "none"),
    0x16: ("ldc.i4.0", "none"), 0x17: ("ldc.i4.1", "none"), 0x18: ("ldc.i4.2", "none"), 0x19: ("ldc.i4.3", "none"),
    0x1A: ("ldc.i4.4", "none"), 0x1B: ("ldc.i4.5", "none"), 0x1C: ("ldc.i4.6", "none"), 0x1D: ("ldc.i4.7", "none"),
    0x1E: ("ldc.i4.8", "none"), 0x1F: ("ldc.i4.s", "i8"), 0x20: ("ldc.i4", "i32"), 0x21: ("ldc.i8", "i64"),
    0x22: ("ldc.r4", "f32"), 0x23: ("ldc.r8", "f64"),
    0x25: ("dup", "none"), 0x26: ("pop", "none"), 0x27: ("jmp", "tok"), 0x28: ("call", "tok"),
    0x29: ("calli", "tok"), 0x2A: ("ret", "none"),
    0x2B: ("br.s", "br8"), 0x2C: ("brfalse.s", "br8"), 0x2D: ("brtrue.s", "br8"),
    0x2E: ("beq.s", "br8"), 0x2F: ("bge.s", "br8"), 0x30: ("bgt.s", "br8"), 0x31: ("ble.s", "br8"),
    0x32: ("blt.s", "br8"), 0x33: ("bne.un.s", "br8"), 0x34: ("bge.un.s", "br8"), 0x35: ("bgt.un.s", "br8"),
    0x36: ("ble.un.s", "br8"), 0x37: ("blt.un.s", "br8"),
    0x38: ("br", "br32"), 0x39: ("brfalse", "br32"), 0x3A: ("brtrue", "br32"),
    0x3B: ("beq", "br32"), 0x3C: ("bge", "br32"), 0x3D: ("bgt", "br32"), 0x3E: ("ble", "br32"),
    0x3F: ("blt", "br32"), 0x40: ("bne.un", "br32"), 0x41: ("bge.un", "br32"), 0x42: ("bgt.un", "br32"),
    0x43: ("ble.un", "br32"), 0x44: ("blt.un", "br32"), 0x45: ("switch", "switch"),
    0x58: ("add", "none"), 0x59: ("sub", "none"), 0x5A: ("mul", "none"), 0x5B: ("div", "none"),
    0x5C: ("div.un", "none"), 0x5D: ("rem", "none"), 0x5E: ("rem.un", "none"),
    0x5F: ("and", "none"), 0x60: ("or", "none"), 0x61: ("xor", "none"),
    0x62: ("shl", "none"), 0x63: ("shr", "none"), 0x64: ("shr.un", "none"),
    0x65: ("neg", "none"), 0x66: ("not", "none"),
    0x67: ("conv.i1", "none"), 0x68: ("conv.i2", "none"), 0x69: ("conv.i4", "none"), 0x6A: ("conv.i8", "none"),
    0x6B: ("conv.r4", "none"), 0x6C: ("conv.r8", "none"), 0x6D: ("conv.u4", "none"), 0x6E: ("conv.u8", "none"),
    0x6F: ("callvirt", "tok"), 0x70: ("cpobj", "tok"), 0x71: ("ldobj", "tok"), 0x72: ("ldstr", "tok"),
    0x73: ("newobj", "tok"), 0x74: ("castclass", "tok"), 0x75: ("isinst", "tok"),
    0x79: ("unbox", "tok"), 0x7A: ("throw", "none"),
    0x7B: ("ldfld", "tok"), 0x7C: ("ldflda", "tok"), 0x7D: ("stfld", "tok"),
    0x7E: ("ldsfld", "tok"), 0x7F: ("ldsflda", "tok"), 0x80: ("stsfld", "tok"),
    0x8C: ("box", "tok"), 0x8D: ("newarr", "tok"), 0x8E: ("ldlen", "none"),
    0x8F: ("ldelema", "tok"), 0x90: ("ldelem.i1", "none"), 0x91: ("ldelem.u1", "none"),
    0x94: ("ldelem.i4", "none"), 0x9A: ("ldelem.ref", "none"),
    0x9C: ("stelem.i1", "none"), 0x9E: ("stelem.i4", "none"), 0xA2: ("stelem.ref", "none"),
    0xD0: ("ldtoken", "tok"), 0xDC: ("endfinally", "none"),
    0xDD: ("leave", "br32"), 0xDE: ("leave.s", "br8"),
}

_CIL_2BYTE: dict[int, tuple[str, str]] = {
    0x00: ("arglist", "none"), 0x01: ("ceq", "none"), 0x02: ("cgt", "none"),
    0x03: ("cgt.un", "none"), 0x04: ("clt", "none"), 0x05: ("clt.un", "none"),
    0x06: ("ldftn", "tok"), 0x07: ("ldvirtftn", "tok"),
    0x09: ("ldarg", "i16"), 0x0C: ("ldloc", "i16"), 0x0E: ("stloc", "i16"),
    0x14: ("tail.", "none"), 0x15: ("initobj", "tok"), 0x16: ("constrained.", "tok"),
    0x1A: ("rethrow", "none"), 0x1C: ("sizeof", "tok"),
}

_COR20_FLAGS = [
    (0x00000001, "ILONLY"),
    (0x00000002, "32BITREQUIRED"),
    (0x00000004, "IL_LIBRARY"),
    (0x00000008, "STRONGNAMESIGNED"),
    (0x00000010, "NATIVE_ENTRYPOINT"),
    (0x00010000, "TRACKDEBUGDATA"),
    (0x00020000, "32BITPREFERRED"),
]


def _read_cstr(blob: bytes, idx: int) -> str:
    if idx <= 0 or idx >= len(blob):
        return ""
    end = blob.find(b"\x00", idx)
    if end == -1:
        end = min(len(blob), idx + 256)
    return blob[idx:end].decode("utf-8", errors="replace")


def _read_compressed_uint(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        return 0, pos
    b0 = data[pos]
    if (b0 & 0x80) == 0:
        return b0, pos + 1
    if (b0 & 0xC0) == 0x80 and pos + 1 < len(data):
        return ((b0 & 0x3F) << 8) | data[pos + 1], pos + 2
    if (b0 & 0xE0) == 0xC0 and pos + 3 < len(data):
        val = ((b0 & 0x1F) << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]
        return val, pos + 4
    return 0, pos + 1


def _parse_us_heap(us_data: bytes, max_items: int = 400) -> dict[int, str]:
    """Decode ECMA-335 #US (User Strings) heap into {offset: utf16_string}."""
    out: dict[int, str] = {}
    pos = 1  # byte 0 is always 0x00
    while pos < len(us_data) and len(out) < max_items:
        start = pos
        length, next_pos = _read_compressed_uint(us_data, pos)
        if length == 0 or next_pos + length > len(us_data):
            pos = max(pos + 1, next_pos + max(length, 1))
            continue
        raw = us_data[next_pos : next_pos + length]
        # Last byte is terminal flag byte; UTF-16LE chars are raw[:-1]
        char_bytes = raw[:-1] if len(raw) % 2 == 1 else raw
        try:
            text = char_bytes.decode("utf-16le", errors="replace")
            if text:
                out[start] = text
        except Exception:
            pass
        pos = next_pos + length
    return out


def _rva_to_offset(pe: Any, rva: int) -> int | None:
    try:
        return pe.get_offset_from_rva(rva)
    except Exception:
        return None


def _coded_index_size(counts: dict[int, int], tables: tuple[int, ...], tag_bits: int) -> int:
    max_rows = max((counts.get(t, 0) for t in tables), default=0)
    return 2 if max_rows < (1 << (16 - tag_bits)) else 4


def _disassemble_cil(
    code: bytes,
    us_map: dict[int, str],
    token_map: dict[int, str],
    max_insns: int = 80,
) -> list[dict[str, str]]:
    insns: list[dict[str, str]] = []
    pos = 0
    n = len(code)
    while pos < n and len(insns) < max_insns:
        off = pos
        op = code[pos]
        pos += 1
        if op == 0xFE and pos < n:
            op2 = code[pos]
            pos += 1
            mnem, kind = _CIL_2BYTE.get(op2, (f"fe_{op2:02x}", "none"))
        else:
            mnem, kind = _CIL_1BYTE.get(op, (f"op_{op:02x}", "none"))

        operand = ""
        if kind == "i8" and pos + 1 <= n:
            v = struct.unpack_from("<b", code, pos)[0]
            pos += 1
            operand = str(v)
        elif kind == "var8" and pos + 1 <= n:
            v = code[pos]
            pos += 1
            operand = str(v)
        elif kind == "i16" and pos + 2 <= n:
            v = struct.unpack_from("<H", code, pos)[0]
            pos += 2
            operand = str(v)
        elif kind == "i32" and pos + 4 <= n:
            v = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            operand = f"0x{v & 0xFFFFFFFF:x} ({v})"
        elif kind == "i64" and pos + 8 <= n:
            v = struct.unpack_from("<q", code, pos)[0]
            pos += 8
            operand = hex(v)
        elif kind == "f32" and pos + 4 <= n:
            v = struct.unpack_from("<f", code, pos)[0]
            pos += 4
            operand = f"{v:.4g}"
        elif kind == "f64" and pos + 8 <= n:
            v = struct.unpack_from("<d", code, pos)[0]
            pos += 8
            operand = f"{v:.6g}"
        elif kind == "br8" and pos + 1 <= n:
            rel = struct.unpack_from("<b", code, pos)[0]
            pos += 1
            operand = f"IL_{pos + rel:04x}"
        elif kind == "br32" and pos + 4 <= n:
            rel = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            operand = f"IL_{pos + rel:04x}"
        elif kind == "tok" and pos + 4 <= n:
            tok = struct.unpack_from("<I", code, pos)[0]
            pos += 4
            tbl = (tok >> 24) & 0xFF
            rid = tok & 0x00FFFFFF
            if tbl == 0x70 and rid in us_map:
                s = us_map[rid].replace("\n", "\\n").replace("\r", "\\r")
                operand = f'"{s[:80]}"'
            elif tok in token_map:
                operand = token_map[tok]
            else:
                operand = f"0x{tok:08x}"
        elif kind == "switch" and pos + 4 <= n:
            cnt = struct.unpack_from("<I", code, pos)[0]
            pos += 4
            skip = min(cnt, 64) * 4
            pos = min(n, pos + skip)
            operand = f"({cnt} targets)"

        insns.append({
            "offset": f"IL_{off:04x}",
            "mnemonic": mnem,
            "operand": operand,
        })
    return insns


def inspect_dotnet(path: str, pe: Any | None = None) -> dict[str, Any] | None:
    """Inspect a Windows PE for .NET (CLR / ECMA-335) metadata, types, methods, strings, and CIL IL."""
    try:
        if pe is None:
            import pefile
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
    except Exception:
        return None

    try:
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dirs) <= 14 or dirs[14].VirtualAddress == 0 or dirs[14].Size < 72:
            return None
        clr_rva = dirs[14].VirtualAddress
        with open(path, "rb") as f:
            data = f.read()
        clr_off = _rva_to_offset(pe, clr_rva)
        if clr_off is None or clr_off + 72 > len(data):
            return None

        # IMAGE_COR20_HEADER (72 bytes)
        cb, maj_rt, min_rt, meta_rva, meta_size, flags, ep_token = struct.unpack_from("<IHHIIII", data, clr_off)
        if cb < 72 or meta_rva == 0:
            return None

        flag_names = [name for bit, name in _COR20_FLAGS if flags & bit]
        meta_off = _rva_to_offset(pe, meta_rva)
        if meta_off is None or meta_off + 20 > len(data):
            return None

        # Metadata Root (BSJB = 0x424A5342)
        sig, maj_md, min_md, _res, ver_len = struct.unpack_from("<IHHII", data, meta_off)
        if sig != 0x424A5342:
            return None
        ver_str = data[meta_off + 16 : meta_off + 16 + ver_len].rstrip(b"\x00").decode("utf-8", errors="replace")
        ver_padded = (ver_len + 3) & ~3
        pos = meta_off + 16 + ver_padded
        if pos + 4 > len(data):
            return None
        _md_flags, num_streams = struct.unpack_from("<HH", data, pos)
        pos += 4

        streams: dict[str, bytes] = {}
        stream_info: list[dict[str, Any]] = []
        for _ in range(min(num_streams, 32)):
            if pos + 8 > len(data):
                break
            s_off, s_size = struct.unpack_from("<II", data, pos)
            pos += 8
            nul = data.find(b"\x00", pos, min(len(data), pos + 64))
            if nul == -1:
                break
            s_name = data[pos:nul].decode("ascii", errors="replace")
            name_len = ((nul - pos + 1) + 3) & ~3
            pos += name_len
            abs_off = meta_off + s_off
            if abs_off + s_size <= len(data):
                streams[s_name] = data[abs_off : abs_off + s_size]
                stream_info.append({"name": s_name, "offset": f"0x{abs_off:x}", "size": s_size})

        strings_heap = streams.get("#Strings", b"")
        us_heap = streams.get("#US", b"")
        us_map = _parse_us_heap(us_heap)

        # Parse #~ or #- metadata tables
        tables_raw = streams.get("#~") or streams.get("#-") or b""
        types_list: list[dict[str, Any]] = []
        type_refs: list[str] = []
        methods_list: list[dict[str, Any]] = []
        member_refs: list[str] = []
        assembly_refs: list[str] = []
        assembly_name = ""
        token_map: dict[int, str] = {}

        if len(tables_raw) >= 24:
            _r0, _mj, _mn, heap_sizes, _r1, valid_mask, _sorted_mask = struct.unpack_from("<IBBBBQQ", tables_raw, 0)
            str_sz = 4 if (heap_sizes & 0x01) else 2
            guid_sz = 4 if (heap_sizes & 0x02) else 2
            blob_sz = 4 if (heap_sizes & 0x04) else 2

            tpos = 24
            row_counts: dict[int, int] = {}
            for tid in range(64):
                if (valid_mask >> tid) & 1:
                    if tpos + 4 > len(tables_raw):
                        break
                    row_counts[tid] = struct.unpack_from("<I", tables_raw, tpos)[0]
                    tpos += 4

            def _u(buf: bytes, o: int, sz: int) -> int:
                return struct.unpack_from("<I" if sz == 4 else "<H", buf, o)[0]

            # Coded index sizes needed for core tables (0x00..0x23)
            res_scope_sz = _coded_index_size(row_counts, (0x00, 0x1A, 0x23, 0x01), 2)
            tdor_sz = _coded_index_size(row_counts, (0x02, 0x01, 0x1B), 2)
            fld_idx_sz = 2 if row_counts.get(0x04, 0) < 65536 else 4
            mtd_idx_sz = 2 if row_counts.get(0x06, 0) < 65536 else 4
            prm_idx_sz = 2 if row_counts.get(0x08, 0) < 65536 else 4
            tdef_idx_sz = 2 if row_counts.get(0x02, 0) < 65536 else 4
            mref_par_sz = _coded_index_size(row_counts, (0x02, 0x01, 0x1A, 0x06, 0x1B), 3)
            has_const_sz = _coded_index_size(row_counts, (0x04, 0x08, 0x17), 2)
            has_ca_sz = _coded_index_size(row_counts, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28), 5)
            ca_type_sz = _coded_index_size(row_counts, (0x06, 0x0A), 3)
            has_fm_sz = _coded_index_size(row_counts, (0x04, 0x08), 1)
            has_ds_sz = _coded_index_size(row_counts, (0x02, 0x06, 0x20), 2)
            has_sem_sz = _coded_index_size(row_counts, (0x14, 0x17), 1)
            mdor_sz = _coded_index_size(row_counts, (0x06, 0x0A), 1)
            impl_sz = _coded_index_size(row_counts, (0x26, 0x23, 0x27), 2)
            evt_idx_sz = 2 if row_counts.get(0x14, 0) < 65536 else 4
            prop_idx_sz = 2 if row_counts.get(0x17, 0) < 65536 else 4

            row_sizes: dict[int, int] = {
                0x00: 2 + str_sz + guid_sz * 3,
                0x01: res_scope_sz + str_sz * 2,
                0x02: 4 + str_sz * 2 + tdor_sz + fld_idx_sz + mtd_idx_sz,
                0x03: fld_idx_sz,
                0x04: 2 + str_sz + blob_sz,
                0x05: mtd_idx_sz,
                0x06: 4 + 2 + 2 + str_sz + blob_sz + prm_idx_sz,
                0x07: prm_idx_sz,
                0x08: 2 + 2 + str_sz,
                0x09: tdef_idx_sz + tdor_sz,
                0x0A: mref_par_sz + str_sz + blob_sz,
                0x0B: 2 + has_const_sz + blob_sz,
                0x0C: has_ca_sz + ca_type_sz + blob_sz,
                0x0D: has_fm_sz + blob_sz,
                0x0E: 2 + has_ds_sz + blob_sz,
                0x0F: 2 + 4 + tdef_idx_sz,
                0x10: 4 + fld_idx_sz,
                0x11: blob_sz,
                0x12: tdef_idx_sz + evt_idx_sz,
                0x13: evt_idx_sz,
                0x14: 2 + str_sz + tdor_sz,
                0x15: tdef_idx_sz + prop_idx_sz,
                0x16: prop_idx_sz,
                0x17: 2 + str_sz + blob_sz,
                0x18: 2 + mtd_idx_sz + has_sem_sz,
                0x19: tdef_idx_sz + mdor_sz * 2,
                0x1A: str_sz,
                0x1B: blob_sz,
                0x1C: 2 + mdor_sz + str_sz + (2 if row_counts.get(0x1A, 0) < 65536 else 4),
                0x1D: 4 + fld_idx_sz,
                0x20: 4 + 2 * 4 + 4 + blob_sz + str_sz * 2,
                0x21: 4,
                0x22: 4 * 3,
                0x23: 2 * 4 + 4 + blob_sz + str_sz * 2 + blob_sz,
                0x24: 4 + (2 if row_counts.get(0x23, 0) < 65536 else 4),
                0x25: 4 * 3 + (2 if row_counts.get(0x23, 0) < 65536 else 4),
                0x26: 4 + str_sz + blob_sz,
                0x27: 4 + 4 + str_sz * 2 + impl_sz,
                0x28: 4 + 4 + str_sz + impl_sz,
                0x29: tdef_idx_sz * 2,
            }

            # Walk tables in order up to 0x23
            for tid in sorted(row_counts.keys()):
                cnt = row_counts[tid]
                rsz = row_sizes.get(tid)
                if rsz is None or tpos + cnt * rsz > len(tables_raw):
                    break

                if tid == 0x01:  # TypeRef
                    for r in range(min(cnt, 100000)):  # row counts are attacker-controlled
                        ro = tpos + r * rsz
                        nm = _read_cstr(strings_heap, _u(tables_raw, ro + res_scope_sz, str_sz))
                        ns = _read_cstr(strings_heap, _u(tables_raw, ro + res_scope_sz + str_sz, str_sz))
                        full = f"{ns}.{nm}" if ns else nm
                        if full:
                            token_map[(0x01 << 24) | (r + 1)] = full
                            if len(type_refs) < 200:
                                type_refs.append(full)
                elif tid == 0x02:  # TypeDef
                    for r in range(min(cnt, 100000)):  # row counts are attacker-controlled
                        ro = tpos + r * rsz
                        nm = _read_cstr(strings_heap, _u(tables_raw, ro + 4, str_sz))
                        ns = _read_cstr(strings_heap, _u(tables_raw, ro + 4 + str_sz, str_sz))
                        full = f"{ns}.{nm}" if ns else nm
                        if full:
                            token_map[(0x02 << 24) | (r + 1)] = full
                            if len(types_list) < 200:
                                types_list.append({"token": f"0x{(0x02 << 24) | (r + 1):08x}", "name": full})
                elif tid == 0x06:  # MethodDef
                    for r in range(min(cnt, 100000)):  # row counts are attacker-controlled
                        ro = tpos + r * rsz
                        m_rva = struct.unpack_from("<I", tables_raw, ro)[0]
                        nm = _read_cstr(strings_heap, _u(tables_raw, ro + 8, str_sz))
                        tok = (0x06 << 24) | (r + 1)
                        token_map[tok] = nm or f"Method_{r + 1}"
                        if len(methods_list) < 160:
                            methods_list.append({
                                "token": f"0x{tok:08x}",
                                "name": nm or f"Method_{r + 1}",
                                "rva": f"0x{m_rva:x}",
                                "rva_int": m_rva,
                                "is_entry": tok == ep_token,
                            })
                elif tid == 0x0A:  # MemberRef
                    for r in range(min(cnt, 100000)):  # row counts are attacker-controlled
                        ro = tpos + r * rsz
                        nm = _read_cstr(strings_heap, _u(tables_raw, ro + mref_par_sz, str_sz))
                        if nm:
                            token_map[(0x0A << 24) | (r + 1)] = nm
                            if len(member_refs) < 250:
                                member_refs.append(nm)
                elif tid == 0x20 and cnt >= 1:  # Assembly
                    ro = tpos
                    assembly_name = _read_cstr(strings_heap, _u(tables_raw, ro + 16 + blob_sz, str_sz))
                elif tid == 0x23:  # AssemblyRef
                    for r in range(min(cnt, 100000)):  # row counts are attacker-controlled
                        ro = tpos + r * rsz
                        maj, minv, bld, rev = struct.unpack_from("<HHHH", tables_raw, ro)
                        nm = _read_cstr(strings_heap, _u(tables_raw, ro + 12 + blob_sz, str_sz))
                        if nm and len(assembly_refs) < 60:
                            assembly_refs.append(f"{nm} ({maj}.{minv}.{bld}.{rev})")

                tpos += cnt * rsz

        # Disassemble CIL IL bodies for up to 40 methods with non-zero RVA
        disassembled_count = 0
        for m in methods_list:
            m_rva = m.pop("rva_int", 0)
            m["il"] = []
            if m_rva == 0 or disassembled_count >= 40:
                continue
            m_off = _rva_to_offset(pe, m_rva)
            if m_off is None or m_off >= len(data):
                continue
            hdr_b = data[m_off]
            fmt = hdr_b & 0x03
            il_bytes = b""
            if fmt == 0x02:  # Tiny header: upper 6 bits = code size
                code_sz = hdr_b >> 2
                il_bytes = data[m_off + 1 : m_off + 1 + code_sz]
            elif fmt == 0x03 and m_off + 12 <= len(data):  # Fat header (12 bytes)
                _f, _maxstack, code_sz, _loc_sig = struct.unpack_from("<HHII", data, m_off)
                if 0 < code_sz <= 65536:
                    il_bytes = data[m_off + 12 : m_off + 12 + code_sz]
            if il_bytes:
                m["il"] = _disassemble_cil(il_bytes, us_map, token_map, max_insns=60)
                m["il_size"] = len(il_bytes)
                disassembled_count += 1

        return {
            "is_dotnet": True,
            "assembly_name": assembly_name or "Unknown",
            "runtime_version": ver_str,
            "clr_version": f"{maj_rt}.{min_rt}",
            "flags": flag_names,
            "entry_point_token": f"0x{ep_token:08x}",
            "entry_point_name": token_map.get(ep_token, ""),
            "streams": stream_info,
            "assembly_refs": assembly_refs,
            "types": types_list,
            "type_refs": type_refs,
            "methods": methods_list,
            "member_refs": member_refs,
            "user_strings": list(us_map.values())[:200],
            "counts": {
                "types": len(types_list),
                "methods": len(methods_list),
                "type_refs": len(type_refs),
                "member_refs": len(member_refs),
                "user_strings": len(us_map),
                "assembly_refs": len(assembly_refs),
            },
        }
    except Exception:
        return None
