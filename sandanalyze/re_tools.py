"""Reverse-engineering toolkit: Xrefs, Global Call Graph, Hex/ASM Patcher,
Binary Diff, UPX Unpack / Embedded Payload Carver, and Persistent Annotations.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
from collections import defaultdict, deque
from typing import Any

from sandanalyze.cfg import _classify_insn, _extract_code_image, _get_capstone, _parse_imm_target, analyze_cfg
from sandanalyze.decompiler import _load_pe_context, _try_read_string_at
from sandanalyze.inspector import inspect_binary


# ---------------------------------------------------------------------------
# 1. Persistent Annotations & Function Renames Store
# ---------------------------------------------------------------------------
class AnnotationsStore:
    """Disk-backed per-binary function renames, address comments, bookmarks & notes."""

    def __init__(self, base_dir: str) -> None:
        self.dir = os.path.join(base_dir, "annotations")
        os.makedirs(self.dir, exist_ok=True)
        # Notes belong to a case workspace: the same file name in two cases never shares them.
        self.active_case = "default"

    def _path(self, filename: str) -> str:
        safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", os.path.basename(filename))
        case = str(self.active_case or "default")
        if case == "default":  # the default workspace keeps the original flat layout
            return os.path.join(self.dir, f"{safe}.json")
        case_dir = re.sub(r"[^a-zA-Z0-9_-]+", "_", case).strip("_") or "case"
        return os.path.join(self.dir, "cases", case_dir, f"{safe}.json")

    def get(self, filename: str) -> dict[str, Any]:
        p = self._path(filename)
        if not os.path.isfile(p):
            return {"filename": filename, "renames": {}, "comments": {}, "bookmarks": [], "notes": ""}
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            return {
                "filename": filename,
                "renames": data.get("renames") or {},
                "comments": data.get("comments") or {},
                "bookmarks": data.get("bookmarks") or [],
                "notes": data.get("notes") or "",
            }
        except Exception:
            return {"filename": filename, "renames": {}, "comments": {}, "bookmarks": [], "notes": ""}

    def save(self, filename: str, payload: dict[str, Any]) -> dict[str, Any]:
        cur = self.get(filename)
        if "renames" in payload and isinstance(payload["renames"], dict):
            cleaned: dict[str, str] = {}
            for k, v in payload["renames"].items():
                addr = k.strip().lower()
                name = str(v).strip()
                if addr and name:
                    cleaned[addr] = name
            cur["renames"] = cleaned
        if "rename_one" in payload and isinstance(payload["rename_one"], dict):
            addr = str(payload["rename_one"].get("address", "")).strip().lower()
            name = str(payload["rename_one"].get("name", "")).strip()
            if addr:
                if name:
                    cur["renames"][addr] = name
                else:
                    cur["renames"].pop(addr, None)
        if "comments" in payload and isinstance(payload["comments"], dict):
            cur["comments"] = {str(k).strip().lower(): str(v) for k, v in payload["comments"].items() if str(v).strip()}
        if "bookmarks" in payload and isinstance(payload["bookmarks"], list):
            cur["bookmarks"] = payload["bookmarks"][:200]
        if "notes" in payload:
            cur["notes"] = str(payload["notes"] or "")
        target = self._path(filename)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            json.dump(cur, f, indent=2)
        return cur


# ---------------------------------------------------------------------------
# 2. Cross-References (Xrefs)
# ---------------------------------------------------------------------------
def analyze_xrefs(path: str, renames: dict[str, str] | None = None) -> dict[str, Any]:
    """Scan code section for function call, IAT API, and string cross-references."""
    renames = {k.lower(): v for k, v in (renames or {}).items()}
    code, base_va, entry_va, arch = _extract_code_image(path)
    md = _get_capstone(arch)
    if md is None or not code:
        return {"arch": arch, "count": 0, "xrefs": []}

    is_pe, iat_map, mapped, image_base = _load_pe_context(path)
    cfg_meta = analyze_cfg(path)
    fn_list = cfg_meta.get("functions", [])
    fn_addrs = sorted(int(f["address"], 16) for f in fn_list)
    fn_name_by_addr: dict[int, str] = {}
    for f in fn_list:
        a = int(f["address"], 16)
        fn_name_by_addr[a] = renames.get(f["address"].lower(), f["name"])

    def owning_fn(addr: int) -> tuple[str, str]:
        owner = fn_addrs[0] if fn_addrs else entry_va
        for fa in fn_addrs:
            if fa <= addr:
                owner = fa
            else:
                break
        return f"0x{owner:x}", fn_name_by_addr.get(owner, f"sub_{owner:x}")

    xrefs: list[dict[str, str]] = []
    seen: set[tuple[int, str, str]] = set()
    scan_bytes = code[:98304]

    for insn in md.disasm(scan_bytes, base_va):
        if len(xrefs) >= 400:
            break
        kind = _classify_insn(insn.mnemonic, arch, insn.op_str)
        op_s = insn.op_str
        next_va = insn.address + insn.size

        # 1. Direct call to internal function
        if kind == "call":
            tgt = _parse_imm_target(op_s)
            if tgt is not None:
                from_fa, from_fn = owning_fn(insn.address)
                to_hex = f"0x{tgt:x}"
                if tgt in iat_map:
                    key = (insn.address, "api", iat_map[tgt])
                    if key not in seen:
                        seen.add(key)
                        xrefs.append({
                            "type": "api", "from": f"0x{insn.address:x}", "from_fn": from_fn,
                            "from_fn_addr": from_fa, "to": to_hex, "target": iat_map[tgt],
                            "insn": f"{insn.mnemonic} {op_s}",
                        })
                elif base_va <= tgt < base_va + len(code):
                    tname = fn_name_by_addr.get(tgt, renames.get(to_hex, f"sub_{tgt:x}"))
                    key = (insn.address, "call", to_hex)
                    if key not in seen:
                        seen.add(key)
                        xrefs.append({
                            "type": "call", "from": f"0x{insn.address:x}", "from_fn": from_fn,
                            "from_fn_addr": from_fa, "to": to_hex, "target": tname,
                            "insn": f"{insn.mnemonic} {op_s}",
                        })

        # 2. Indirect RIP-relative or absolute IAT / String references
        if is_pe:
            m_rip = re.search(r"\[\s*rip\s*([+-])\s*0x([0-9a-fA-F]+)\s*\]", op_s, re.I)
            cand_va = None
            if m_rip:
                sign = 1 if m_rip.group(1) == "+" else -1
                cand_va = next_va + sign * int(m_rip.group(2), 16)
            else:
                m_abs = re.search(r"0x([0-9a-fA-F]{5,})", op_s)
                if m_abs:
                    cand_va = int(m_abs.group(1), 16)

            if cand_va is not None:
                from_fa, from_fn = owning_fn(insn.address)
                if cand_va in iat_map:
                    key = (insn.address, "api", iat_map[cand_va])
                    if key not in seen:
                        seen.add(key)
                        xrefs.append({
                            "type": "api", "from": f"0x{insn.address:x}", "from_fn": from_fn,
                            "from_fn_addr": from_fa, "to": f"0x{cand_va:x}", "target": iat_map[cand_va],
                            "insn": f"{insn.mnemonic} {op_s}",
                        })
                else:
                    lit = _try_read_string_at(cand_va, mapped, image_base)
                    if lit:
                        key = (insn.address, "string", lit)
                        if key not in seen:
                            seen.add(key)
                            xrefs.append({
                                "type": "string", "from": f"0x{insn.address:x}", "from_fn": from_fn,
                                "from_fn_addr": from_fa, "to": f"0x{cand_va:x}", "target": lit,
                                "insn": f"{insn.mnemonic} {op_s}",
                            })

    return {"arch": arch, "count": len(xrefs), "xrefs": xrefs}


# ---------------------------------------------------------------------------
# 3. Global Call Graph
# ---------------------------------------------------------------------------
def build_call_graph(path: str, renames: dict[str, str] | None = None) -> dict[str, Any]:
    """Build a layered global function-to-function Call Graph."""
    renames = {k.lower(): v for k, v in (renames or {}).items()}
    code, base_va, entry_va, arch = _extract_code_image(path)
    md = _get_capstone(arch)
    if md is None or not code:
        return {"arch": arch, "nodes": [], "edges": []}

    cfg_meta = analyze_cfg(path)
    fn_list = cfg_meta.get("functions", [])[:60]
    fn_addrs = sorted(int(f["address"], 16) for f in fn_list)
    fn_set = set(fn_addrs)
    fn_names: dict[int, str] = {
        int(f["address"], 16): renames.get(f["address"].lower(), f["name"]) for f in fn_list
    }

    adj: dict[int, set[int]] = defaultdict(set)
    in_deg: dict[int, int] = defaultdict(int)
    edge_counts: dict[tuple[int, int], int] = defaultdict(int)

    for idx, fa in enumerate(fn_addrs):
        next_fa = fn_addrs[idx + 1] if idx + 1 < len(fn_addrs) else min(base_va + len(code), fa + 4096)
        span = min(4096, max(64, next_fa - fa))
        off = fa - base_va
        if off < 0 or off >= len(code):
            continue
        for insn in md.disasm(code[off : off + span], fa):
            kind = _classify_insn(insn.mnemonic, arch, insn.op_str)
            if kind == "call":
                tgt = _parse_imm_target(insn.op_str)
                if tgt in fn_set and tgt != fa:
                    if tgt not in adj[fa]:
                        adj[fa].add(tgt)
                        in_deg[tgt] += 1
                    edge_counts[(fa, tgt)] += 1
            if kind == "ret" and insn.address > fa + 8:
                break

    # BFS layering from entry_va (or root functions with in_deg == 0)
    layers: dict[int, int] = {}
    q: deque[int] = deque()
    roots = [entry_va] if entry_va in fn_set else []
    roots += [a for a in fn_addrs if in_deg[a] == 0 and a not in roots]
    if not roots and fn_addrs:
        roots = [fn_addrs[0]]

    for r in roots:
        if r not in layers:
            layers[r] = 0
            q.append(r)
    while q:
        u = q.popleft()
        for v in sorted(adj[u]):
            if v not in layers:
                layers[v] = layers[u] + 1
                q.append(v)
    for a in fn_addrs:
        if a not in layers:
            layers[a] = max(layers.values(), default=0) + 1

    by_layer: dict[int, list[int]] = defaultdict(list)
    for a, lv in layers.items():
        by_layer[lv].append(a)

    node_w, node_h = 188, 48
    gap_x, gap_y = 32, 62
    nodes: list[dict[str, Any]] = []
    for lv in sorted(by_layer):
        row = sorted(by_layer[lv])
        row_w = len(row) * node_w + max(0, len(row) - 1) * gap_x
        start_x = max(24, int((900 - row_w) / 2))
        for i, a in enumerate(row):
            nodes.append(
                {
                    "id": f"fn_{a:x}",
                    "address": f"0x{a:x}",
                    "name": fn_names.get(a, f"sub_{a:x}"),
                    "is_entry": a == entry_va,
                    "in_degree": in_deg[a],
                    "out_degree": len(adj[a]),
                    "x": start_x + i * (node_w + gap_x),
                    "y": 28 + lv * (node_h + gap_y),
                    "width": node_w,
                    "height": node_h,
                }
            )

    edges = [
        {"from": f"fn_{u:x}", "to": f"fn_{v:x}", "count": cnt}
        for (u, v), cnt in edge_counts.items()
    ]
    return {"arch": arch, "node_count": len(nodes), "edge_count": len(edges), "nodes": nodes, "edges": edges}


# ---------------------------------------------------------------------------
# 4. Hex / NOP Binary Patcher
# ---------------------------------------------------------------------------
def patch_binary(
    path: str,
    patches: list[dict[str, Any]],
    uploads_dir: str,
    out_filename: str | None = None,
) -> dict[str, Any]:
    """Apply hex or NOP patches to a binary and save a new patched copy into uploads/."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")
    if not patches:
        raise ValueError("No patches provided")

    with open(path, "rb") as f:
        buf = bytearray(f.read())

    applied: list[dict[str, Any]] = []
    for p in patches:
        off_raw = str(p.get("offset", "")).strip()
        if not off_raw:
            raise ValueError("Patch offset is required")
        offset = int(off_raw, 0)
        if offset < 0 or offset >= len(buf):
            raise ValueError(f"Offset 0x{offset:x} out of range (file size 0x{len(buf):x})")

        if p.get("nop_count"):
            cnt = int(p["nop_count"])
            if cnt <= 0 or cnt > 4096:
                raise ValueError("NOP count must be between 1 and 4096")
            new_bytes = bytes([0x90] * cnt)
        else:
            hex_clean = re.sub(r"[^0-9a-fA-F]", "", str(p.get("hex", "")))
            if not hex_clean or len(hex_clean) % 2 != 0:
                raise ValueError("Patch hex must contain an even number of hex digits")
            new_bytes = bytes.fromhex(hex_clean)

        if offset + len(new_bytes) > len(buf):
            raise ValueError(f"Patch at 0x{offset:x} ({len(new_bytes)} bytes) exceeds file size")

        before = bytes(buf[offset : offset + len(new_bytes)])
        buf[offset : offset + len(new_bytes)] = new_bytes
        applied.append(
            {
                "offset": f"0x{offset:08x}",
                "length": len(new_bytes),
                "before": before.hex(" "),
                "after": new_bytes.hex(" "),
            }
        )

    base, ext = os.path.splitext(os.path.basename(path))
    safe_out = re.sub(r"[^a-zA-Z0-9_.-]+", "_", out_filename or f"{base}_patched{ext}")
    if not safe_out:
        safe_out = f"{base}_patched.bin"
    dst = os.path.join(uploads_dir, safe_out)
    with open(dst, "wb") as f:
        f.write(buf)

    return {
        "filename": safe_out,
        "size": len(buf),
        "applied": applied,
        "message": f"Applied {len(applied)} patch(es) -> {safe_out}",
    }


# ---------------------------------------------------------------------------
# 5. Binary Diff
# ---------------------------------------------------------------------------
def diff_binaries(path_a: str, path_b: str) -> dict[str, Any]:
    """Compare two binaries structurally (metadata, sections, imports, strings)."""
    a = inspect_binary(path_a)
    b = inspect_binary(path_b)

    sec_a = {s["name"]: s for s in a.get("sections", [])}
    sec_b = {s["name"]: s for s in b.get("sections", [])}
    all_sec_names = list(dict.fromkeys(list(sec_a.keys()) + list(sec_b.keys())))
    section_diff = []
    for name in all_sec_names:
        sa, sb = sec_a.get(name), sec_b.get(name)
        if sa and not sb:
            status = "removed"
        elif sb and not sa:
            status = "added"
        elif sa["raw_size"] != sb["raw_size"] or sa["virtual_size"] != sb["virtual_size"] or abs(sa["entropy"] - sb["entropy"]) > 0.05:
            status = "changed"
        else:
            status = "same"
        section_diff.append(
            {
                "name": name,
                "status": status,
                "a_size": sa["raw_size"] if sa else None,
                "b_size": sb["raw_size"] if sb else None,
                "a_entropy": sa["entropy"] if sa else None,
                "b_entropy": sb["entropy"] if sb else None,
            }
        )

    imp_a = {f"{g['dll']}!{fn}" for g in a.get("imports", []) for fn in g.get("functions", [])}
    imp_b = {f"{g['dll']}!{fn}" for g in b.get("imports", []) for fn in g.get("functions", [])}

    str_a = set(a.get("strings", []))
    str_b = set(b.get("strings", []))

    return {
        "a": {
            "filename": a["filename"], "format": a["format"], "arch": a["arch"],
            "size": a["size"], "entropy": a["entropy"], "sha256": a["hashes"]["sha256"],
            "imphash": a.get("imphash", ""),
        },
        "b": {
            "filename": b["filename"], "format": b["format"], "arch": b["arch"],
            "size": b["size"], "entropy": b["entropy"], "sha256": b["hashes"]["sha256"],
            "imphash": b.get("imphash", ""),
        },
        "size_delta": b["size"] - a["size"],
        "entropy_delta": round(b["entropy"] - a["entropy"], 4),
        "sections": section_diff,
        "imports": {
            "common_count": len(imp_a & imp_b),
            "only_a": sorted(imp_a - imp_b)[:80],
            "only_b": sorted(imp_b - imp_a)[:80],
        },
        "strings": {
            "common_count": len(str_a & str_b),
            "only_a": sorted(str_a - str_b)[:80],
            "only_b": sorted(str_b - str_a)[:80],
        },
    }


# ---------------------------------------------------------------------------
# 6. Auto-Unpack (UPX) & Embedded Payload Carver (PE / ELF / ZIP)
# ---------------------------------------------------------------------------
def unpack_or_carve(path: str, uploads_dir: str, action: str = "carve") -> dict[str, Any]:
    """Unpack UPX binaries or carve embedded PE/ELF/ZIP payloads into uploads/."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    base, ext = os.path.splitext(os.path.basename(path))

    if action == "upx":
        from sandanalyze.upx_unpacker import unpack_upx_bytes

        with open(path, "rb") as rf:
            raw_data = rf.read()

        unpacked_bytes, meta = unpack_upx_bytes(raw_data)
        out_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{base}_unpacked{ext or '.bin'}")
        dst = os.path.join(uploads_dir, out_name)
        with open(dst, "wb") as wf:
            wf.write(unpacked_bytes)
        return {
            "action": "upx",
            "meta": meta,
            "extracted": [{"filename": out_name, "type": meta.get("engine", "UPX Unpacked"), "size": len(unpacked_bytes), "offset": "0x0"}],
            "message": f"UPX unpacked ({meta.get('engine', 'built-in')}) -> {out_name}",
        }

    # Carve embedded valid PE / ELF / ZIP payloads starting after offset 0x40
    with open(path, "rb") as f:
        data = f.read()

    carved: list[dict[str, Any]] = []
    pos = 0x40
    while pos < len(data) - 64 and len(carved) < 8:
        mz_pos = data.find(b"MZ", pos)
        if mz_pos == -1:
            break
        if mz_pos + 0x40 < len(data):
            e_lfanew = struct.unpack_from("<I", data, mz_pos + 0x3C)[0]
            if 0x40 <= e_lfanew < 0x1000 and mz_pos + e_lfanew + 24 < len(data):
                if data[mz_pos + e_lfanew : mz_pos + e_lfanew + 4] == b"PE\x00\x00":
                    # Estimate embedded PE size from its section headers
                    _, num_sec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, mz_pos + e_lfanew + 4)
                    sec_off = mz_pos + e_lfanew + 24 + opt_size
                    end_rel = e_lfanew + 24 + opt_size + num_sec * 40
                    for i in range(min(num_sec, 32)):
                        so = sec_off + i * 40
                        if so + 40 > len(data):
                            break
                        _, _, _, rsize, rptr = struct.unpack_from("<8sIIII", data, so)
                        end_rel = max(end_rel, rptr + rsize)
                    blob = data[mz_pos : min(len(data), mz_pos + end_rel)]
                    if len(blob) >= 512:
                        out_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{base}_carved_pe_{mz_pos:x}.exe")
                        dst = os.path.join(uploads_dir, out_name)
                        with open(dst, "wb") as wf:
                            wf.write(blob)
                        carved.append({"filename": out_name, "type": "Carved PE/MZ", "size": len(blob), "offset": f"0x{mz_pos:08x}"})
                        pos = mz_pos + len(blob)
                        continue
        pos = mz_pos + 2

    # Also check for embedded ZIP archives
    zpos = 0x40
    while zpos < len(data) - 64 and len(carved) < 10:
        pk = data.find(b"PK\x03\x04", zpos)
        if pk == -1:
            break
        eocd = data.find(b"PK\x05\x06", pk)
        if eocd != -1 and eocd + 22 <= len(data):
            blob = data[pk : eocd + 22]
            if len(blob) >= 128:
                out_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{base}_carved_zip_{pk:x}.zip")
                dst = os.path.join(uploads_dir, out_name)
                with open(dst, "wb") as wf:
                    wf.write(blob)
                carved.append({"filename": out_name, "type": "Carved ZIP", "size": len(blob), "offset": f"0x{pk:08x}"})
                zpos = eocd + 22
                continue
        zpos = pk + 4

    return {
        "action": "carve",
        "extracted": carved,
        "message": f"Carved {len(carved)} embedded payload(s) into samples" if carved else "No embedded PE/ZIP payloads found.",
    }
