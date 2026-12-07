"""Light-weight structural facts about a binary for the focused analyzers.

`inspect_binary` parses everything and is the right tool for the workbench. An analyzer that
only needs symbol names, section layout and strings should not pay for entropy profiles,
fingerprints and decompilation on every call, and must still behave on multi-gigabyte dumps. So
this module reads just enough of PE, ELF and Mach-O to:

* map file offsets to virtual addresses (``sections``),
* list imported and exported symbol names (``imports``, ``exports``),
* extract ASCII and UTF-16LE strings together with their file offset, within a budget.

Everything is bounded: a file larger than ``MAX_PARSE_BYTES`` is treated as raw bytes (no
symbols, no section mapping) and string extraction stops at a fixed number of matches.
"""

from __future__ import annotations

import os
import re
import struct
import zipfile
from typing import Any, Iterator

try:
    import pefile  # type: ignore
except ImportError:  # pragma: no cover
    pefile = None

MiB = 1024 * 1024
MAX_PARSE_BYTES = 64 * MiB
MAX_SECTIONS = 4096
MAX_SYMBOLS = 400_000
MAX_STRINGS = 400_000
MAX_NATIVE_LIBS = 16
NATIVE_LIB_BYTES = 16 * MiB

# sh_type
SHT_SYMTAB, SHT_DYNAMIC, SHT_DYNSYM, SHT_NOBITS = 2, 6, 11, 8
STB_GLOBAL, STB_WEAK = 1, 2
SHN_UNDEF, SHN_LORESERVE = 0, 0xFF00
DT_NEEDED = 1

ELF_MACHINES = {3: "x86", 62: "x86_64", 40: "arm", 183: "arm64", 8: "mips", 20: "powerpc", 21: "powerpc64", 243: "riscv", 2: "sparc"}
PE_MACHINES = {0x014C: "x86", 0x8664: "x86_64", 0x01C0: "arm", 0xAA64: "arm64", 0x01C4: "arm64ec", 0x0200: "arm64ec"}


def read_prefix(path: str, max_bytes: int) -> tuple[bytes, bool]:
    """The first `max_bytes` of the file, and whether the file is larger than that."""
    with open(path, "rb") as f:
        data = f.read(max_bytes)
    return data, os.path.getsize(path) > len(data)


def _u16(data: bytes, off: int, e: str = "<") -> int:
    return struct.unpack_from(e + "H", data, off)[0]


def _u32(data: bytes, off: int, e: str = "<") -> int:
    return struct.unpack_from(e + "I", data, off)[0]


def _u64(data: bytes, off: int, e: str = "<") -> int:
    return struct.unpack_from(e + "Q", data, off)[0]


def _cstr(buf: bytes, index: int) -> str:
    if index < 0 or index >= len(buf):
        return ""
    end = buf.find(b"\x00", index)
    return buf[index : end if end >= 0 else None].decode("latin-1", "replace")


def is_android_app(data: bytes) -> bool:
    """An APK (ZIP holding classes.dex) or a bare DEX file."""
    if data[:4] == b"dex\n":
        return True
    head = data[: 4 * MiB]
    return data[:4] == b"PK\x03\x04" and (b"classes.dex" in head or b"AndroidManifest.xml" in head)


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------


def _pe_facts(data: bytes) -> dict[str, Any] | None:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    machine, section_count = struct.unpack_from("<HH", data, e_lfanew + 4)
    optional_size = _u16(data, e_lfanew + 20)
    optional = e_lfanew + 24
    bits = 64 if _u16(data, optional) == 0x20B else 32
    image_base = _u64(data, optional + 24) if bits == 64 else _u32(data, optional + 28)

    sections: list[dict[str, Any]] = []
    table = optional + optional_size
    for index in range(min(section_count, 256)):
        off = table + 40 * index
        if off + 40 > len(data):
            break
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", data, off + 8)
        characteristics = _u32(data, off + 36)
        sections.append(
            {
                "name": data[off : off + 8].rstrip(b"\x00").decode("latin-1"),
                "offset": raw_offset,
                "size": raw_size,
                "virtual_size": virtual_size,
                "vaddr": image_base + rva,
                "exec": bool(characteristics & 0x20000000),
            }
        )

    imports: list[str] = []
    modules: list[str] = []
    exports: list[str] = []
    if pefile is not None:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            try:
                directories = [pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"], pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
                pe.parse_data_directories(directories=directories)
                for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []:
                    modules.append(entry.dll.decode("latin-1") if isinstance(entry.dll, bytes) else str(entry.dll))
                    for imported in entry.imports:
                        imports.append(imported.name.decode("latin-1") if imported.name else f"ordinal_{imported.ordinal}")
                for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", None) or []:
                    if symbol.name:
                        exports.append(symbol.name.decode("latin-1"))
            finally:
                pe.close()
        except Exception:
            pass

    return {"format": "pe", "arch": PE_MACHINES.get(machine, "unknown"), "bits": bits, "sections": sections, "imports": imports, "import_modules": modules, "exports": exports}


# ---------------------------------------------------------------------------
# ELF
# ---------------------------------------------------------------------------


def _elf_facts(data: bytes) -> dict[str, Any] | None:
    if data[:4] != b"\x7fELF" or len(data) < 52:
        return None
    is64 = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    machine = _u16(data, 18, e)
    if is64:
        section_offset, entry_size, section_count, name_index = (
            _u64(data, 40, e),
            _u16(data, 58, e),
            _u16(data, 60, e),
            _u16(data, 62, e),
        )
    else:
        section_offset, entry_size, section_count, name_index = (
            _u32(data, 32, e),
            _u16(data, 46, e),
            _u16(data, 48, e),
            _u16(data, 50, e),
        )
    arch = ELF_MACHINES.get(machine, "unknown")
    if arch in ("mips", "riscv") and is64:
        arch += "64"
    facts: dict[str, Any] = {"format": "elf", "arch": arch, "bits": 64 if is64 else 32, "sections": [], "imports": [], "import_modules": [], "exports": []}
    if not section_offset or not entry_size:
        return facts

    headers = []
    for index in range(min(section_count, MAX_SECTIONS)):
        off = section_offset + entry_size * index
        if off + entry_size > len(data):
            break
        if is64:
            name, kind, flags, addr, offset, size, link = struct.unpack_from(e + "IIQQQQI", data, off)
            entsize = _u64(data, off + 56, e)
        else:
            name, kind, flags, addr, offset, size, link = struct.unpack_from(e + "7I", data, off)
            entsize = _u32(data, off + 36, e)
        headers.append((name, kind, flags, addr, offset, size, link, entsize))

    names = b""
    if name_index < len(headers):
        header = headers[name_index]
        names = data[header[4] : header[4] + header[5]]

    for name, kind, flags, addr, offset, size, _link, _entsize in headers:
        if kind == SHT_NOBITS or not size or offset >= len(data):  # the null entry has no size
            continue
        facts["sections"].append({"name": _cstr(names, name), "offset": offset, "size": min(size, len(data) - offset), "vaddr": addr, "exec": bool(flags & 0x4)})

    # Needed libraries, for the module list.
    for _name, kind, _flags, _addr, offset, size, link, entsize in headers:
        if kind != SHT_DYNAMIC or link >= len(headers):
            continue
        strings = data[headers[link][4] : headers[link][4] + headers[link][5]]
        width = 16 if is64 else 8
        entsize = entsize or width
        for pos in range(offset, min(offset + size, len(data)) - width + 1, entsize):
            if is64:
                tag, value = struct.unpack_from(e + "qQ", data, pos)
            else:
                tag, value = struct.unpack_from(e + "iI", data, pos)
            if tag == 0:
                break
            if tag == DT_NEEDED:
                facts["import_modules"].append(_cstr(strings, value))

    # Dynamic symbols: undefined globals are imports, defined globals are exports.
    symbol_tables = [h for h in headers if h[1] == SHT_DYNSYM] or [h for h in headers if h[1] == SHT_SYMTAB]
    for _name, _kind, _flags, _addr, offset, size, link, entsize in symbol_tables:
        if link >= len(headers):
            continue
        strings = data[headers[link][4] : headers[link][4] + headers[link][5]]
        width = entsize or (24 if is64 else 16)
        if width < (24 if is64 else 16):
            continue
        for pos in range(offset, min(offset + size, len(data)) - width + 1, width):
            if len(facts["imports"]) + len(facts["exports"]) >= MAX_SYMBOLS:
                break
            if is64:
                name, info, _other, shndx = struct.unpack_from(e + "IBBH", data, pos)
            else:
                name, info, shndx = _u32(data, pos, e), data[pos + 12], _u16(data, pos + 14, e)
            if (info >> 4) not in (STB_GLOBAL, STB_WEAK) or not name:
                continue
            symbol = _cstr(strings, name)
            if not symbol:
                continue
            if shndx == SHN_UNDEF:
                facts["imports"].append(symbol)
            elif not SHN_LORESERVE <= shndx <= 0xFFFF:
                facts["exports"].append(symbol)
    return facts


# ---------------------------------------------------------------------------
# Mach-O
# ---------------------------------------------------------------------------

LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB = 0x1, 0x19, 0x2
LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_EXPORTS_TRIE, LC_CHAINED_FIXUPS = 0x22, 0x80000022, 0x80000033, 0x80000034
# magic -> (struct byte-order prefix, bits)
MACHO_MAGICS = {b"\xfe\xed\xfa\xce": (">", 32), b"\xce\xfa\xed\xfe": ("<", 32), b"\xfe\xed\xfa\xcf": (">", 64), b"\xcf\xfa\xed\xfe": ("<", 64)}


def macho_arch(cputype: int) -> tuple[str, int]:
    """(architecture name, bits) of a Mach-O CPU type."""
    kind, wide = cputype & 0x00FFFFFF, bool(cputype & 0x01000000)
    table = {7: ("x86", "x86_64"), 12: ("arm", "arm64"), 18: ("powerpc", "powerpc64")}
    narrow, broad = table.get(kind, ("unknown", "unknown"))
    return (broad, 64) if wide else (narrow, 32)


FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def macho_slices(data: bytes) -> list[dict[str, Any]]:
    """The architecture slices of a Mach-O: one for a thin file, several for a universal binary."""
    magic = data[:4]
    if magic in FAT_MAGICS:
        wide = magic == b"\xca\xfe\xba\xbf"
        count = _u32(data, 4, ">")
        if not 0 < count <= 64:
            return []
        entry = 32 if wide else 20
        slices = []
        for index in range(count):
            cputype, _cpusubtype = struct.unpack_from(">ii", data, 8 + entry * index)
            if wide:
                offset, size = struct.unpack_from(">QQ", data, 8 + entry * index + 8)
            else:
                offset, size = struct.unpack_from(">II", data, 8 + entry * index + 8)
            arch, bits = macho_arch(cputype)
            slices.append({"arch": arch, "bits": bits, "cputype": cputype, "offset": offset, "size": size})
        return slices
    if magic in MACHO_MAGICS:
        cputype = _s32(data, 4, MACHO_MAGICS[magic][0])
        arch, bits = macho_arch(cputype)
        return [{"arch": arch, "bits": bits, "cputype": cputype, "offset": 0, "size": len(data)}]
    return []


def _s32(data: bytes, off: int, e: str = "<") -> int:
    return struct.unpack_from(e + "i", data, off)[0]


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    """LEB128 value at `pos` and the position just after it."""
    value = shift = 0
    while pos < len(data) and shift < 63:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("unterminated ULEB128")


def _chained_import_names(data: bytes, start: int, endian: str) -> list[str]:
    """Imported symbol names from an LC_DYLD_CHAINED_FIXUPS blob.

    Linkers of the chained-fixups era record imports by string offset and leave no undefined
    entry in the symbol table, so the classic nlist reader sees nothing.
    """
    if start + 28 > len(data):
        return []
    _version, _starts, imports_offset, _symbols, count, imports_format, _symbols_format = struct.unpack_from(endian + "7I", data, start)
    if imports_format not in (1, 2, 3):
        return []
    width = 8 if imports_format == 2 else 4
    count = min(count, MAX_SYMBOLS)
    # The string pool follows the imports array; each name_offset is relative to the pool.
    pool = start + imports_offset + width * count
    names: list[str] = []
    for index in range(count):
        pos = start + imports_offset + width * index
        if pos + 4 > len(data):
            break
        word = _u32(data, pos, endian)
        name = _cstr(data, pool + (word >> 16 if imports_format == 3 else word >> 9))
        if name:
            names.append(name[1:] if name.startswith("_") else name)
    return names


def _export_trie_names(data: bytes, start: int, size: int) -> list[str]:
    """Exported symbol names from the prefix-compressed export trie (LC_DYLD_EXPORTS_TRIE / export_off)."""
    names: list[str] = []
    pending = [(0, "")]
    seen: set[int] = set()
    end = start + size
    while pending and len(names) < MAX_SYMBOLS:
        offset, prefix = pending.pop()
        if offset in seen or start + offset >= end:
            continue
        seen.add(offset)
        try:
            terminal, pos = _uleb(data, start + offset)
            if terminal:
                flags, _after_flags = _uleb(data, pos)
                if not flags & 0x08:  # a re-export names a symbol of another library
                    names.append(prefix)
            count = data[pos + terminal]
            pos += terminal + 1
            for _ in range(count):
                terminator = data.find(b"\x00", pos, end)
                if terminator < 0:
                    raise ValueError("unterminated edge")
                edge = data[pos:terminator].decode("latin-1", "replace")
                child, pos = _uleb(data, terminator + 1)
                pending.append((child, prefix + edge))
        except (ValueError, IndexError):
            continue
    return [name[1:] if name.startswith("_") else name for name in names if name]


def _macho_facts(data: bytes, base: int = 0) -> dict[str, Any] | None:
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):  # universal binary: analyse its first slice
        count = _u32(data, 4, ">")
        if count == 0 or count > 64:
            return None
        wide = magic == b"\xca\xfe\xba\xbf"
        if wide:
            _cputype, _subtype, offset, size = struct.unpack_from(">iiQQ", data, 8)
        else:
            _cputype, _subtype, offset, size = struct.unpack_from(">iiII", data, 8)
        if offset + size > len(data) or size < 16:
            return None
        return _macho_facts(data[offset : offset + size], base=base + offset)
    if magic not in MACHO_MAGICS:
        return None
    endian, bits = MACHO_MAGICS[magic]
    if len(data) < (32 if bits == 64 else 28):
        return None
    arch, _ = macho_arch(_s32(data, 4, endian))
    command_count, commands_size = _u32(data, 16, endian), _u32(data, 20, endian)
    sections: list[dict[str, Any]] = []
    symtab = None
    trie = fixups = None
    pos, header_size = 32 if bits == 64 else 28, 0
    for _ in range(min(command_count, 4096)):
        if pos + 8 > len(data) or header_size > commands_size:
            break
        command, command_size = _u32(data, pos, endian), _u32(data, pos + 4, endian)
        if command_size < 8 or pos + command_size > len(data):
            break
        if command == LC_SYMTAB and command_size >= 24:
            symtab = struct.unpack_from(endian + "IIII", data, pos + 8)
        elif command == LC_CHAINED_FIXUPS and command_size >= 16:
            fixups = struct.unpack_from(endian + "II", data, pos + 8)
        elif command == LC_EXPORTS_TRIE and command_size >= 16:
            trie = struct.unpack_from(endian + "II", data, pos + 8)
        elif command in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY) and command_size >= 48 and trie is None:
            trie = struct.unpack_from(endian + "II", data, pos + 40)
        elif command in (LC_SEGMENT, LC_SEGMENT_64):
            wide = command == LC_SEGMENT_64
            if wide:
                _maxprot, initprot, count = struct.unpack_from(endian + "iiI", data, pos + 56)
                first, entry_size = pos + 72, 80
            else:
                _maxprot, initprot, count = struct.unpack_from(endian + "iiI", data, pos + 40)
                first, entry_size = pos + 56, 68
            for index in range(min(count, 1024)):
                off = first + entry_size * index
                if off + entry_size > pos + command_size:
                    break
                addr, size = (_u64(data, off + 32, endian), _u64(data, off + 40, endian)) if wide else (_u32(data, off + 32, endian), _u32(data, off + 36, endian))
                offset, flags = _u32(data, off + (48 if wide else 40), endian), _u32(data, off + (64 if wide else 56), endian)
                sections.append(
                    {
                        "name": _cstr(data[off + 16 : off + 32], 0) + "," + _cstr(data[off : off + 16], 0),
                        "offset": base + offset,
                        "size": size,
                        "vaddr": addr,
                        "exec": bool(flags & 0x80000400 or initprot & 0x4),
                    }
                )
        header_size += command_size
        pos += command_size

    imports: list[str] = []
    exports: list[str] = []
    if fixups:
        offset, _size = fixups
        imports.extend(_chained_import_names(data, offset, endian))
    if trie:
        offset, size = trie
        exports.extend(_export_trie_names(data, offset, size))
    if symtab:
        symbol_offset, count, string_offset, string_size = symtab
        width = 16 if bits == 64 else 12
        for index in range(min(count, MAX_SYMBOLS)):
            off = symbol_offset + width * index
            if off + width > string_offset or off + width > len(data):
                break
            name_index, kind = _u32(data, off, endian), data[off + 4]
            if not kind & 0x01:  # not external: local symbol
                continue
            name = _cstr(data[string_offset : string_offset + string_size], name_index)
            name = name[1:] if name.startswith("_") else name
            if name:
                (imports if kind & 0x0E == 0 else exports).append(name)

    return {"format": "macho", "arch": arch, "bits": bits, "sections": sections, "imports": list(dict.fromkeys(imports)), "import_modules": [], "exports": list(dict.fromkeys(exports))}


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


# What a truncated or hostile file can provoke in a parser. Programming errors (NameError,
# AttributeError, ...) are not on the list on purpose: they must surface, not pass for "raw".
_MALFORMED = (struct.error, IndexError, ValueError, TypeError, OverflowError, ZeroDivisionError)


def parse_binary(data: bytes) -> dict[str, Any]:
    """Format, architecture, sections and symbol names of `data`; a raw blob yields empty lists."""
    for parser in (_pe_facts, _elf_facts, _macho_facts):
        try:
            facts = parser(data)
        except _MALFORMED:
            facts = None
        if facts:
            return facts
    return {"format": "raw", "arch": "unknown", "bits": None, "sections": [], "imports": [], "import_modules": [], "exports": []}


def iter_strings(data: bytes, min_len: int = 4, max_strings: int = MAX_STRINGS) -> Iterator[tuple[int, str]]:
    """ASCII and UTF-16LE printable runs of at least `min_len` characters with their file offset."""
    count = 0
    for pattern, encoding in ((rb"[\x20-\x7e]{%d,}" % min_len, "ascii"), (rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, "utf-16le")):
        for match in re.finditer(pattern, data):
            yield match.start(), match.group().decode(encoding)
            count += 1
            if count >= max_strings:
                return


def _add_apk_native_symbols(path: str, facts: dict[str, Any]) -> None:
    """Merge the symbols of the native libraries bundled in an APK.

    The libraries are deflated inside the archive, so a byte scan of the APK never sees them.
    """
    try:
        from sandanalyze.safe_io import assert_bounded_zip, safe_zip_read

        assert_bounded_zip(path)
        with zipfile.ZipFile(path) as archive:
            libraries = [info for info in archive.infolist() if info.filename.startswith("lib/") and info.filename.endswith(".so")]
            facts["native_libraries"] = [info.filename for info in libraries]
            imports, exports = set(facts["imports"]), set(facts["exports"])
            for info in libraries[:MAX_NATIVE_LIBS]:
                try:
                    library = parse_binary(safe_zip_read(archive, info.filename, max_bytes=NATIVE_LIB_BYTES))
                except Exception:
                    continue
                imports.update(library["imports"])
                exports.update(library["exports"])
            facts["imports"], facts["exports"] = sorted(imports), sorted(exports)
    except Exception:
        pass


def binary_facts(path: str, max_mb: int = 64) -> dict[str, Any]:
    """Everything the focused analyzers need about one file, read once within a byte budget."""
    limit = max(1, int(max_mb)) * MiB
    data, truncated = read_prefix(path, limit)
    size = os.path.getsize(path)
    parsed = len(data) <= MAX_PARSE_BYTES and size <= MAX_PARSE_BYTES
    facts = parse_binary(data) if parsed else parse_binary(b"")
    android_app = parsed and is_android_app(data)
    facts["native_libraries"] = []
    if android_app and not truncated:
        _add_apk_native_symbols(path, facts)
    return {
        **facts,
        "data": data,
        "size": size,
        "truncated": truncated,
        "parsed": parsed,
        "android_app": android_app,
    }


_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{3,127}")


def android_identifier_strings(data: bytes) -> list[str]:
    """Bare Java / JNI identifiers of a DEX or APK.

    Every identifier in the DEX string table is a class, method or field name that the code
    defines or references, which is what a symbol table is for native code.
    """
    return sorted({value for _offset, value in iter_strings(data) if _IDENTIFIER_RE.fullmatch(value)})


def map_offset(sections: list[dict[str, Any]], offset: int) -> tuple[int | None, str]:
    """Virtual address and section name of a file offset; (None, "") outside every section.

    Where sections overlap (Mach-O segments also list their sections) the smallest, most
    specific one wins.
    """
    best: dict[str, Any] | None = None
    for section in sections:
        start = section.get("offset", 0)
        if start <= offset < start + section.get("size", 0) and (best is None or section.get("size", 0) < best.get("size", 0)):
            best = section
    if best is None:
        return None, ""
    return int(best.get("vaddr", 0)) + (offset - int(best.get("offset", 0))), str(best.get("name") or "")


def api_callers(path: str, max_bytes: int = 128 * MiB, per_api: int = 6) -> dict[str, list[dict[str, Any]]]:
    """Functions that call each imported API through the import table (PE only).

    Uses the workbench's cross-reference scanner, so it covers the same first part of the code
    section as `get_xrefs`; the absence of a caller there is not proof that the API is unused.
    """
    if os.path.getsize(path) > max_bytes:
        return {}
    try:
        from sandanalyze.re_tools import analyze_xrefs

        xrefs = analyze_xrefs(path).get("xrefs", [])
    except Exception:
        return {}
    callers: dict[str, list[dict[str, Any]]] = {}
    for xref in xrefs:
        if xref.get("type") != "api" or not xref.get("target"):
            continue
        entry = callers.setdefault(str(xref["target"]), [])
        if len(entry) < per_api and not any(c["function"] == xref.get("from_fn") for c in entry):
            entry.append({"address": xref.get("from_fn_addr") or xref.get("from"), "function": xref.get("from_fn") or "", "callsite": xref.get("from")})
    return callers
