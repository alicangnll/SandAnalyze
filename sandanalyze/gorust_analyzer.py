"""Pure-Python Go (.gopclntab) & Rust Binary Analyzer (Zero External Dependencies).

Supports:
  - Go 1.2 through Go 1.24+ `.gopclntab` parsing (magics 0xFFFFFFFB, 0xFFFFFFFA, 0xFFFFFFF0, 0xFFFFFFF1)
  - Go toolchain version & buildinfo extraction (`go1.X.Y`, packages, function table)
  - Rust toolchain version (`rustc/X.Y.Z`), Cargo crate dependencies, source paths, panic strings
  - Pure-Python Rust legacy (`_ZN...E`) symbol demangler for CFG & Decompiler function naming
"""

from __future__ import annotations

import re
import struct
from typing import Any

_GO_MAGICS = {
    b"\xf1\xff\xff\xff": ("1.20+", "<"),
    b"\xf0\xff\xff\xff": ("1.18-1.19", "<"),
    b"\xfa\xff\xff\xff": ("1.16-1.17", "<"),
    b"\xfb\xff\xff\xff": ("1.2-1.15", "<"),
    b"\xff\xff\xff\xf1": ("1.20+", ">"),
    b"\xff\xff\xff\xf0": ("1.18-1.19", ">"),
    b"\xff\xff\xff\xfa": ("1.16-1.17", ">"),
    b"\xff\xff\xff\xfb": ("1.2-1.15", ">"),
}

_RUST_ESCAPES = {
    "$SP$": "@", "$BP$": "*", "$RF$": "&", "$LT$": "<", "$GT$": ">",
    "$LP$": "(", "$RP$": ")", "$C$": ",", "$u20$": " ", "$u27$": "'",
    "$u3b$": ";", "$u5b$": "[", "$u5d$": "]", "$u7b$": "{", "$u7d$": "}",
    "$u7e$": "~", "$u22$": '"', "$u3d$": "=", "$u2b$": "+", "$u2d$": "-",
}


def demangle_rust_symbol(sym: str) -> str:
    """Demangle legacy Rust `_ZN...E` symbols into readable `crate::mod::fn` names."""
    s = sym.strip()
    if s.startswith("__ZN"):
        s = s[1:]
    if not (s.startswith("_ZN") and s.endswith("E")):
        return sym
    pos = 3
    end = len(s) - 1
    parts: list[str] = []
    while pos < end:
        digits = ""
        while pos < end and s[pos].isdigit():
            digits += s[pos]
            pos += 1
        if not digits:
            return sym
        length = int(digits)
        if pos + length > end:
            return sym
        seg = s[pos : pos + length]
        pos += length
        for k, v in _RUST_ESCAPES.items():
            seg = seg.replace(k, v)
        seg = seg.replace("..", "::")
        parts.append(seg)
    # Drop trailing Rust hash segment like `h9a8b7c6d5e4f3a2b`
    if len(parts) > 1 and re.match(r"^h[0-9a-f]{16}$", parts[-1]):
        parts.pop()
    return "::".join(parts) if parts else sym


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + 512))
    if end == -1:
        end = min(len(buf), off + 256)
    return buf[off:end].decode("utf-8", errors="replace")


def _parse_gopclntab(data: bytes, max_funcs: int = 2000) -> dict[str, Any] | None:
    """Locate and parse Go `.gopclntab` structure inside raw PE/ELF/Mach-O bytes."""
    for magic, (ver_hint, endian) in _GO_MAGICS.items():
        pos = 0
        checked = 0
        while True:
            if checked >= 64:  # a binary stuffed with fake magic must not cost quadratic time
                break
            off = data.find(magic, pos)
            if off == -1:
                break
            pos = off + 4
            checked += 1
            if off + 64 > len(data):
                continue
            pad1, pad2, min_lc, ptr_sz = struct.unpack_from("BBBB", data, off + 4)
            if pad1 != 0 or pad2 != 0 or min_lc not in (1, 2, 4) or ptr_sz not in (4, 8):
                continue

            uptr = f"{endian}Q" if ptr_sz == 8 else f"{endian}I"
            tbl = data[off : off + (4 * 1024 * 1024)]
            funcs: list[dict[str, Any]] = []

            try:
                if ver_hint in ("1.20+", "1.18-1.19"):
                    # Header layout (Go 1.18+):
                    # 0: magic(4), 4: pad(2), minLC(1), ptrSize(1)
                    # 8: nfunc, 8+p: nfiles, 8+2p: textStart, 8+3p: funcnameOffset,
                    # 8+4p: cuOffset, 8+5p: filetabOffset, 8+6p: pctabOffset, 8+7p: pclnOffset
                    nfunc = struct.unpack_from(uptr, tbl, 8)[0]
                    text_start = struct.unpack_from(uptr, tbl, 8 + 2 * ptr_sz)[0]
                    funcname_off = struct.unpack_from(uptr, tbl, 8 + 3 * ptr_sz)[0]
                    pcln_off = struct.unpack_from(uptr, tbl, 8 + 7 * ptr_sz)[0]

                    if not (1 <= nfunc <= 500000) or funcname_off >= len(tbl) or pcln_off >= len(tbl):
                        continue

                    # Functab entries are pairs of uint32 (entryoff, funcoff)
                    ftab_pos = pcln_off
                    for i in range(min(nfunc, max_funcs)):
                        eo = ftab_pos + i * 8
                        if eo + 8 > len(tbl):
                            break
                        entry_off, func_off = struct.unpack_from(f"{endian}II", tbl, eo)
                        finfo_pos = pcln_off + func_off
                        if finfo_pos + 8 > len(tbl):
                            continue
                        # _func struct: entryOff(4), nameOff(4)
                        _, name_off = struct.unpack_from(f"{endian}II", tbl, finfo_pos)
                        name = _read_cstr(tbl, funcname_off + name_off)
                        if name and all(32 <= ord(c) < 127 for c in name[:32]):
                            va = text_start + entry_off
                            funcs.append({"name": name, "address": f"0x{va:x}", "addr_int": va})

                elif ver_hint == "1.16-1.17":
                    nfunc = struct.unpack_from(uptr, tbl, 8)[0]
                    funcname_off = struct.unpack_from(uptr, tbl, 8 + 2 * ptr_sz)[0]
                    pcln_off = struct.unpack_from(uptr, tbl, 8 + 6 * ptr_sz)[0]
                    if not (1 <= nfunc <= 500000) or funcname_off >= len(tbl) or pcln_off >= len(tbl):
                        continue
                    ent_sz = ptr_sz * 2
                    for i in range(min(nfunc, max_funcs)):
                        eo = pcln_off + i * ent_sz
                        if eo + ent_sz > len(tbl):
                            break
                        va, func_off = struct.unpack_from(f"{uptr}{uptr[-1]}", tbl, eo)
                        finfo_pos = pcln_off + func_off
                        if finfo_pos + ptr_sz + 4 > len(tbl):
                            continue
                        name_off = struct.unpack_from(f"{endian}i", tbl, finfo_pos + ptr_sz)[0]
                        name = _read_cstr(tbl, funcname_off + name_off)
                        if name and all(32 <= ord(c) < 127 for c in name[:32]):
                            funcs.append({"name": name, "address": f"0x{va:x}", "addr_int": va})

                else:  # Go 1.2 - 1.15
                    nfunc = struct.unpack_from(uptr, tbl, 8)[0]
                    if not (1 <= nfunc <= 500000):
                        continue
                    ftab_pos = 8 + ptr_sz
                    ent_sz = ptr_sz * 2
                    for i in range(min(nfunc, max_funcs)):
                        eo = ftab_pos + i * ent_sz
                        if eo + ent_sz > len(tbl):
                            break
                        va, func_off = struct.unpack_from(f"{uptr}{uptr[-1]}", tbl, eo)
                        if func_off + ptr_sz + 4 > len(tbl):
                            continue
                        name_off = struct.unpack_from(f"{endian}i", tbl, func_off + ptr_sz)[0]
                        name = _read_cstr(tbl, name_off)
                        if name and all(32 <= ord(c) < 127 for c in name[:32]):
                            funcs.append({"name": name, "address": f"0x{va:x}", "addr_int": va})
            except Exception:
                continue

            if funcs:
                return {
                    "pclntab_offset": f"0x{off:x}",
                    "pclntab_version": ver_hint,
                    "ptr_size": ptr_sz * 8,
                    "total_functions": nfunc,
                    "functions": funcs,
                }
    return None


def inspect_go_rust(path: str) -> dict[str, Any] | None:
    """Detect and analyze Go (.gopclntab / buildinfo) and Rust (rustc / crates / demangled symbols)."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception:
        return None

    go_info: dict[str, Any] | None = None
    rust_info: dict[str, Any] | None = None

    # --- 1. Go Detection & .gopclntab Parsing ---
    pcln = _parse_gopclntab(data)
    go_ver_match = re.search(rb"go1\.\d+(?:\.\d+)?(?:rc\d+|beta\d+)?", data)
    has_go_buildinfo = b"\xff Go buildinf:" in data

    if pcln or has_go_buildinfo or (go_ver_match and b"runtime." in data):
        go_ver = go_ver_match.group(0).decode("ascii", errors="replace") if go_ver_match else "unknown"
        funcs = pcln["functions"] if pcln else []
        pkgs: dict[str, int] = {}
        user_funcs: list[dict[str, str]] = []
        for fn in funcs:
            nm = fn["name"]
            pkg = nm.split(".")[0] if "." in nm else nm
            pkgs[pkg] = pkgs.get(pkg, 0) + 1
            if pkg == "main" or ("/" in pkg and not pkg.startswith(("runtime", "internal", "syscall", "reflect", "sync"))):
                if len(user_funcs) < 200:
                    user_funcs.append({"name": nm, "address": fn["address"]})
        top_pkgs = sorted(pkgs.items(), key=lambda kv: -kv[1])[:40]
        go_info = {
            "detected": True,
            "go_version": go_ver,
            "has_buildinfo": has_go_buildinfo,
            "pclntab_offset": pcln["pclntab_offset"] if pcln else None,
            "pclntab_version": pcln["pclntab_version"] if pcln else None,
            "total_functions": pcln["total_functions"] if pcln else 0,
            "user_functions": user_funcs,
            "all_functions": [{"name": fn["name"], "address": fn["address"]} for fn in funcs[:300]],
            "packages": [{"name": k, "count": v} for k, v in top_pkgs],
        }

    # --- 2. Rust Detection, Crates, Panic Paths & Demangled Symbols ---
    rustc_match = re.search(rb"rustc[/ ](\d+\.\d+\.\d+[^\x00\r\n\"' ]{0,24})", data)
    crate_matches = re.findall(rb"\.cargo[/\\]registry[/\\]src[/\\][^/\\\x00]+[/\\]([A-Za-z0-9_.-]+-\d+\.\d+[^/\\\x00]*)", data)
    src_paths = re.findall(rb"(?:library[/\\](?:core|std|alloc)|src)[/\\][A-Za-z0-9_./\\-]+\.rs(?::\d+)?", data)
    mangled_syms = re.findall(rb"_ZN[0-9A-Za-z_$]{6,180}E", data)

    is_rust = bool(rustc_match or crate_matches or (b"rust_panic" in data) or (b"core::panicking" in data) or (len(mangled_syms) >= 3 and b".rs" in data))
    if is_rust:
        crates = sorted({c.decode("utf-8", errors="replace") for c in crate_matches})[:100]
        paths_clean = sorted({p.decode("utf-8", errors="replace") for p in src_paths})[:80]
        demangled = []
        seen_d: set[str] = set()
        for ms in mangled_syms[:300]:
            raw_s = ms.decode("ascii", errors="replace")
            dm = demangle_rust_symbol(raw_s)
            if dm != raw_s and dm not in seen_d:
                seen_d.add(dm)
                demangled.append({"mangled": raw_s, "demangled": dm})
                if len(demangled) >= 150:
                    break
        rust_info = {
            "detected": True,
            "rustc_version": rustc_match.group(1).decode("ascii", errors="replace") if rustc_match else "unknown",
            "crates": crates,
            "source_paths": paths_clean,
            "demangled_symbols": demangled,
            "counts": {
                "crates": len(crates),
                "source_paths": len(paths_clean),
                "demangled_symbols": len(demangled),
            },
        }

    if not go_info and not rust_info:
        return None

    return {
        "language": "Go" if go_info and not rust_info else ("Rust" if rust_info and not go_info else "Go + Rust"),
        "go": go_info,
        "rust": rust_info,
    }


def extract_go_functions(path: str) -> dict[int, str]:
    """Return {va_int: func_name} from Go `.gopclntab` for CFG & Decompiler enrichment."""
    try:
        with open(path, "rb") as f:
            data = f.read()
        pcln = _parse_gopclntab(data, max_funcs=5000)
        if not pcln:
            return {}
        return {fn["addr_int"]: fn["name"] for fn in pcln["functions"] if fn.get("addr_int")}
    except Exception:
        return {}
