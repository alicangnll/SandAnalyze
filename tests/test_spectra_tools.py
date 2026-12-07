"""Tests for the analyzers ported from Spectra and the light binary reader they share.

Crypto constant detection, library fingerprinting, SSL pinning detection, API capability / ATT&CK
mapping and the dangerous-call audit all read their facts through `sandanalyze.binary_facts`.
The PE, ELF and Mach-O inputs are built here byte by byte, so the suite needs no real binary.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
import uuid
from unittest import mock

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from sandanalyze import mcp_server  # noqa: E402
from sandanalyze.ai_agent import EFFECTFUL_TOOLS  # noqa: E402
from sandanalyze.api_catalogs import (  # noqa: E402
    ANTI_DEBUG_APIS,
    DANGEROUS_FUNCTIONS,
    SUSPICIOUS_APIS,
    analyze_capabilities,
    audit_dangerous_calls,
    classify_api,
    map_observed_apis,
    scan_anti_debug_instructions,
)
from sandanalyze.binary_facts import (  # noqa: E402
    binary_facts,
    iter_strings,
    map_offset,
    parse_binary,
)
from sandanalyze.crypto_detect import analyze_crypto_constants, detect_crypto_constants  # noqa: E402
from sandanalyze.lib_fingerprint import fingerprint_libraries, fingerprint_libraries_in_file  # noqa: E402
from sandanalyze.ssl_pinning import (  # noqa: E402
    analyze_pinning_facts,
    classify_pin_string,
    detect_ssl_pinning,
    interception_techniques,
    match_verify_import,
)

NEW_TOOLS = ("detect_crypto_constants", "fingerprint_libraries", "detect_ssl_pinning", "analyze_capabilities", "audit_dangerous_calls")

AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")


# ---------------------------------------------------------------------------
# Hand-built binaries
# ---------------------------------------------------------------------------


def build_elf(is64: bool = True, undefined=("strcpy",), defined=("main",), machine: int = 62, needed=b"libc.so.6") -> bytes:
    """A minimal ELF with one executable section, a dynamic symbol table and DT_NEEDED."""
    order = "<"
    names = b"\x00.text\x00.dynstr\x00.dynsym\x00.dynamic\x00.shstrtab\x00"
    symbol_names = list(undefined) + list(defined)
    strings = b"\x00" + b"\x00".join(name.encode() for name in symbol_names) + b"\x00" + needed + b"\x00"
    string_index = {}
    position = 1
    for name in symbol_names + [needed.decode()]:
        string_index[name] = position
        position += len(name) + 1

    code = b"\x90\xc3"
    symbol_count = len(undefined) + len(defined)
    symbol_size = (24 if is64 else 16) * (symbol_count + 1)
    text_offset = 0x400
    strings_offset = text_offset + len(code)
    symbols_offset = strings_offset + len(strings)
    dynamic_offset = symbols_offset + symbol_size
    dynamic_size = 32 if is64 else 16
    names_offset = dynamic_offset + dynamic_size
    section_offset = names_offset + len(names)
    header_size = 64 if is64 else 52
    entry_size = 64 if is64 else 40

    data = bytearray(section_offset + entry_size * 6)
    struct.pack_into("4sBBB", data, 0, b"\x7fELF", 2 if is64 else 1, 1, 1)  # e_ident: class, little-endian, version
    struct.pack_into(order + "HHI", data, 16, 2, machine, 1)  # ET_EXEC
    struct.pack_into(order + ("Q" if is64 else "I"), data, 24, 0x1000)  # e_entry
    struct.pack_into(order + ("Q" if is64 else "I"), data, 40 if is64 else 32, section_offset)  # e_shoff
    struct.pack_into(order + "HHHHHH", data, 52 if is64 else 40, header_size, 0, 0, entry_size, 6, 5)
    data[text_offset : text_offset + len(code)] = code
    data[strings_offset : strings_offset + len(strings)] = strings
    data[names_offset : names_offset + len(names)] = names
    if is64:
        struct.pack_into(order + "QQ", data, dynamic_offset, 1, string_index[needed.decode()])  # DT_NEEDED
    else:
        struct.pack_into(order + "II", data, dynamic_offset, 1, string_index[needed.decode()])

    position = symbols_offset + (24 if is64 else 16)  # index 0 is the null symbol
    for index, name in enumerate(list(undefined) + list(defined)):
        st_info, shndx = (0x11, 0) if index < len(undefined) else (0x12, 1)
        if is64:
            struct.pack_into(order + "IBBHQ", data, position, string_index[name], st_info, 0, shndx, 0x1000 if shndx else 0)
        else:
            struct.pack_into(order + "IIIBBH", data, position, string_index[name], 0x1000 if shndx else 0, 0, st_info, 0, shndx)
        position += 24 if is64 else 16

    text_name = names.index(b".text")
    sections = [
        (0, 0, 0, 0, 0, 0, 0),
        (text_name, 1, 0x6, 0x1000, text_offset, len(code), 0),
        (names.index(b".dynstr"), 3, 0, 0, strings_offset, len(strings), 0),
        (names.index(b".dynsym"), 11, 2, 0, symbols_offset, symbol_size, 2),
        (names.index(b".dynamic"), 6, 3, 0, dynamic_offset, dynamic_size, 2),
        (names.index(b".shstrtab"), 3, 0, 0, names_offset, len(names), 0),
    ]
    for index, (name, kind, flags, addr, offset, size, link) in enumerate(sections):
        base = section_offset + entry_size * index
        if is64:
            struct.pack_into(order + "IIQQQQI", data, base, name, kind, flags, addr, offset, size, link)
            struct.pack_into(order + "QQ", data, base + 48, 0, 24)  # sh_addralign, sh_entsize
        else:
            struct.pack_into(order + "7I", data, base, name, kind, flags, addr, offset, size, link)
            struct.pack_into(order + "II", data, base + 32, 0, 16)
    return bytes(data)


def build_macho(undefined=("puts",), defined=("main",), cputype: int = 0x0100000C, imports_by_fixups: bool = False) -> bytes:
    """A minimal 64-bit little-endian Mach-O with one code section and its symbols.

    With `imports_by_fixups` the imports live in an LC_DYLD_CHAINED_FIXUPS blob, the way current
    Apple linkers record them, and the symbol table holds only the local and exported symbols.
    """
    data = bytearray(0x4000)
    data[:4] = b"\xcf\xfa\xed\xfe"
    commands = [72 + 80, 24] + ([16] if imports_by_fixups else [])
    struct.pack_into("<iiIIIII", data, 4, cputype, 0, 2, len(commands), sum(commands), 0, 0)
    # LC_SEGMENT_64 "__TEXT" with one section "__text" at file offset 0x1000.
    struct.pack_into("<II", data, 32, 0x19, 72 + 80)
    data[40:56] = b"__TEXT".ljust(16, b"\x00")
    struct.pack_into("<QQQQiiI", data, 56, 0x100000000, 0x4000, 0, 0x4000, 5, 5, 1)
    struct.pack_into("<I", data, 100, 0)
    data[104:120] = b"__text".ljust(16, b"\x00")
    data[120:136] = b"__TEXT".ljust(16, b"\x00")
    struct.pack_into("<QQIIIIIIII", data, 136, 0x100001000, 4, 0x1000, 0, 0, 0, 0x80000400, 0, 0, 0)
    data[0x1000 : 0x1004] = b"\xc0\x03\x5f\xd6"  # ret

    # String table and nlist_64 entries at 0x2000.
    names = ["_" + name for name in list(undefined) + list(defined) if not (imports_by_fixups and name in undefined)] + ["_private"]
    strings = bytearray(b"\x00")
    string_index = {}
    for name in names:
        string_index[name] = len(strings)
        strings += name.encode() + b"\x00"
    table_offset = 0x2000
    string_offset = table_offset + 16 * (len(names) + 1)
    data[string_offset : string_offset + len(strings)] = strings
    for index, name in enumerate(names, start=1):
        imported = name[1:] in undefined
        kind = 0x01 if imported else 0x0F if name != "_private" else 0x0E
        struct.pack_into("<IBBHQ", data, table_offset + 16 * index, string_index[name], kind, 1 if not imported else 0, 0, 0x1000 if kind == 0x0F else 0)
    struct.pack_into("<IIIIII", data, 184, 0x2, 24, table_offset, len(names) + 1, string_offset, len(strings))

    if imports_by_fixups:
        count = len(undefined)
        pool = bytearray()
        words = []
        for ordinal, name in enumerate(undefined, start=1):
            words.append(ordinal | (len(pool) << 9))
            pool += b"_" + name.encode() + b"\x00"
        blob = struct.pack("<7I", 0, 0x20, 0x1C, 0x1C + 4 * count, count, 1, 0) + struct.pack(f"<{count}I", *words) + pool
        struct.pack_into("<IIII", data, 208, 0x80000034, 16, 0x3000, len(blob))
        data[0x3000 : 0x3000 + len(blob)] = blob
    return bytes(data)


def wrap_fat(slice_bytes: bytes, cputype: int = 0x0100000C) -> bytes:
    """A universal binary holding `slice_bytes` as its only slice at file offset 0x4000."""
    data = bytearray(0x4000 + len(slice_bytes))
    struct.pack_into(">II", data, 0, 0xCAFEBABE, 1)
    struct.pack_into(">iiIII", data, 8, cputype, 0, 0x4000, len(slice_bytes), 12)
    data[0x4000 :] = slice_bytes
    return bytes(data)


def write_sample(testcase: unittest.TestCase, content: bytes, name: str = "sample.bin") -> str:
    """Write `content` into a scratch directory that is removed with the test."""
    holder = testcase.__dict__.setdefault("_scratch", tempfile.TemporaryDirectory())
    if not getattr(testcase, "_scratch_registered", False):
        testcase.addCleanup(holder.cleanup)
        testcase._scratch_registered = True
    path = os.path.join(holder.name, name)
    with open(path, "wb") as f:
        f.write(content)
    return path


# ---------------------------------------------------------------------------
# binary_facts
# ---------------------------------------------------------------------------


class TestBinaryFacts(unittest.TestCase):
    def test_elf64_symbols_sections_and_needed_library(self) -> None:
        facts = parse_binary(build_elf())
        self.assertEqual((facts["format"], facts["arch"], facts["bits"]), ("elf", "x86_64", 64))
        self.assertEqual(facts["imports"], ["strcpy"])
        self.assertEqual(facts["exports"], ["main"])
        self.assertEqual(facts["import_modules"], ["libc.so.6"])
        text = [section for section in facts["sections"] if section["name"] == ".text"]
        self.assertEqual(len(text), 1)
        self.assertTrue(text[0]["exec"])
        self.assertEqual((text[0]["offset"], text[0]["size"], text[0]["vaddr"]), (0x400, 2, 0x1000))

    def test_elf32_is_parsed_as_well(self) -> None:
        facts = parse_binary(build_elf(is64=False, machine=3, undefined=("recv", "socket")))
        self.assertEqual((facts["format"], facts["arch"], facts["bits"]), ("elf", "x86", 32))
        self.assertEqual(facts["imports"], ["recv", "socket"])
        self.assertEqual(facts["exports"], ["main"])

    def test_macho_symbols_from_the_symbol_table(self) -> None:
        facts = parse_binary(build_macho())
        self.assertEqual((facts["format"], facts["arch"], facts["bits"]), ("macho", "arm64", 64))
        self.assertEqual(facts["imports"], ["puts"])
        self.assertEqual(facts["exports"], ["main"])  # the local symbol stays out
        section = facts["sections"][0]
        self.assertEqual((section["name"], section["offset"], section["vaddr"], section["exec"]), ("__TEXT,__text", 0x1000, 0x100001000, True))

    def test_macho_imports_recorded_by_chained_fixups(self) -> None:
        facts = parse_binary(build_macho(undefined=("SecTrustEvaluate", "SSL_CTX_set_custom_verify"), imports_by_fixups=True))
        self.assertEqual(sorted(facts["imports"]), ["SSL_CTX_set_custom_verify", "SecTrustEvaluate"])
        self.assertEqual(facts["exports"], ["main"])

    def test_universal_binary_reads_the_first_slice_with_file_offsets(self) -> None:
        thin = build_macho(undefined=("puts",), imports_by_fixups=True)
        facts = parse_binary(wrap_fat(thin))
        self.assertEqual((facts["format"], facts["imports"], facts["exports"]), ("macho", ["puts"], ["main"]))
        self.assertEqual(facts["sections"][0]["offset"], 0x4000 + 0x1000)

    def test_anything_else_is_raw(self) -> None:
        for blob in (b"", b"MZ" + b"\x00" * 100, b"\x7fELF" + b"\x00" * 20, b"\xca\xfe\xba\xbe\x00\x00\xff\xff" + b"\x00" * 40, b"PK\x03\x04" + os.urandom(64)):
            with self.subTest(blob=blob[:6]):
                facts = parse_binary(blob)
                self.assertEqual(facts["format"], "raw")
                self.assertEqual((facts["sections"], facts["imports"], facts["exports"]), ([], [], []))

    def test_strings_come_with_their_file_offset_in_both_encodings(self) -> None:
        data = b"\x00\x00kernel32.dll\x00\x00" + "WidePin".encode("utf-16le") + b"\x00\x00" + b"abc"
        self.assertEqual(list(iter_strings(data)), [(2, "kernel32.dll"), (16, "WidePin")])
        self.assertEqual(list(iter_strings(data, max_strings=1)), [(2, "kernel32.dll")])

    def test_offset_mapping_prefers_the_smallest_section(self) -> None:
        sections = [
            {"name": "__TEXT", "offset": 0, "size": 0x4000, "vaddr": 0x100000000},
            {"name": "__TEXT,__text", "offset": 0x1000, "size": 0x100, "vaddr": 0x100001000},
        ]
        self.assertEqual(map_offset(sections, 0x1040), (0x100001040, "__TEXT,__text"))
        self.assertEqual(map_offset(sections, 0x2000), (0x100002000, "__TEXT"))
        self.assertEqual(map_offset(sections, 0x8000), (None, ""))

    def test_large_files_are_not_parsed(self) -> None:
        path = write_sample(self, build_elf() + b"\x00" * 512)
        with mock.patch("sandanalyze.binary_facts.MAX_PARSE_BYTES", 256):
            facts = binary_facts(path)
        self.assertEqual((facts["format"], facts["parsed"], facts["imports"]), ("raw", False, []))
        self.assertEqual(facts["size"], len(build_elf()) + 512)


# ---------------------------------------------------------------------------
# Crypto constants
# ---------------------------------------------------------------------------


class TestCryptoConstants(unittest.TestCase):
    def test_tables_and_words_are_found_with_their_address_and_endianess_once(self) -> None:
        sha_k0 = struct.pack("<I", 0x428A2F98)
        sha_iv_be = struct.pack(">I", 0x6A09E667)
        data = b"\x00" * 16 + AES_SBOX + b"\x11" * 8 + sha_k0 + sha_iv_be + struct.pack("<I", 0x428A2F98)
        sections = [{"name": ".rdata", "offset": 0, "size": len(data), "vaddr": 0x140001000}]
        result = analyze_crypto_constants(data, sections)
        found = {algorithm["name"]: algorithm for algorithm in result["algorithms"]}
        self.assertEqual(found["AES"]["confidence"], "high")
        self.assertEqual(found["SHA-256"]["confidence"], "high")  # two distinct words: K[0] and IV
        self.assertEqual(len(found["SHA-256"]["occurrences"]), 3)  # K[0] twice, IV once
        self.assertEqual(found["SHA-256"]["constants_matched"], ["SHA-256 IV h0 (BE 0x6a09e667)", "SHA-256 K[0] (LE 0x428a2f98)"])
        first = found["AES"]["occurrences"][0]
        self.assertEqual((first["file_offset"], first["vaddr"], first["section"]), (16, 0x140001010, ".rdata"))
        self.assertIn("2 algorithm(s) detected", result["summary"])

    def test_the_same_word_in_both_byte_orders_is_not_corroboration(self) -> None:
        tea_delta = struct.pack("<I", 0x9E3779B9) + struct.pack(">I", 0x9E3779B9)
        result = analyze_crypto_constants(tea_delta)
        tea = result["algorithms"][0]
        self.assertEqual(tea["name"], "TEA/XTEA")
        self.assertEqual(tea["confidence"], "medium")
        self.assertEqual(len(tea["occurrences"]), 2)

    def test_repeated_occurrences_are_capped(self) -> None:
        result = analyze_crypto_constants(b"expand 32-byte k" * 40)
        self.assertEqual(len(result["algorithms"][0]["occurrences"]), 8)

    def test_nothing_is_detected_in_plain_data(self) -> None:
        result = analyze_crypto_constants(b"This is an ordinary text without tables.")
        self.assertEqual((result["algorithms"], result["detected"]), ([], []))

    def test_file_layer_reports_the_scan_budget(self) -> None:
        path = write_sample(self, AES_SBOX + b"\x55" * (2 * 1024 * 1024))
        result = detect_crypto_constants(path, max_mb=1)
        self.assertEqual([algorithm["name"] for algorithm in result["algorithms"]], ["AES"])
        self.assertEqual((result["truncated"], result["bytes_scanned"]), (True, 1024 * 1024))
        self.assertIn("Only the first 1 MiB", result["note"])
        self.assertFalse(detect_crypto_constants(path, max_mb=4)["truncated"])


# ---------------------------------------------------------------------------
# Library fingerprint
# ---------------------------------------------------------------------------


class TestLibraryFingerprint(unittest.TestCase):
    def test_version_banners_are_pinned_with_their_evidence(self) -> None:
        result = fingerprint_libraries(
            ["OpenSSL 1.0.2k  26 Jan 2017", "using libcurl/7.81.0 OpenSSL/1.1.1", "zlib version mismatch", "deflate 1.2.11 Copyright",
             "boost_1_76_0/thread", "SQLite 3.34.0", "prefix Lua 5.4.4", "Lua 5.3.6"]
        )
        found = {entry["library"]: entry for entry in result["libraries"]}
        self.assertEqual(sorted(found), ["Boost", "Lua", "OpenSSL", "SQLite", "libcurl", "zlib"])
        self.assertEqual(found["OpenSSL"]["version"], "1.0.2k")
        self.assertEqual(found["libcurl"]["version"], "7.81.0")
        self.assertEqual(found["zlib"]["version"], "1.2.11")
        self.assertEqual(found["Boost"]["version"], "1_76_0")
        self.assertEqual(found["SQLite"]["evidence"], ["SQLite 3.34.0"])
        self.assertEqual(found["Lua"]["evidence"], ["Lua 5.3.6"])  # the anchored pattern skips the longer string
        self.assertEqual((result["total"], result["presence_only"]), (6, []))

    def test_presence_only_when_the_library_has_no_version_banner(self) -> None:
        result = fingerprint_libraries(["linked with BoringSSL", "wolfSSL error"])
        self.assertEqual(result["libraries"], [])
        self.assertEqual(result["presence_only"], ["BoringSSL", "wolfSSL"])

    def test_file_layer_reads_both_string_encodings(self) -> None:
        path = write_sample(self, b"\x00" + b"OpenSSL 3.0.7 1 Nov 2022\x00" + "Go build go1.21.5".encode("utf-16le") + b"\x00")
        result = fingerprint_libraries_in_file(path)
        self.assertEqual([(entry["library"], entry["version"]) for entry in result["libraries"]], [("Go", "1.21.5"), ("OpenSSL", "3.0.7")])
        self.assertIn("check that exact version against known CVEs", result["note"])
        plain = fingerprint_libraries_in_file(write_sample(self, b"nothing here\x00", "plain.bin"))
        self.assertEqual(plain["libraries"], [])
        self.assertEqual(plain["summary"], "No library version banners found")
        self.assertIn("only system shared libraries", plain["note"])


# ---------------------------------------------------------------------------
# SSL pinning
# ---------------------------------------------------------------------------


def fact(symbol: str, callers: list[dict] | None = None) -> dict:
    return {"symbol": symbol, "callers": callers or []}


class TestSslPinning(unittest.TestCase):
    def test_pin_material_shapes(self) -> None:
        self.assertEqual(classify_pin_string("sha256/4jWU6RXvXAUdcqcEB2sHMIsPxd4LXeZkJ3HBIPbQqRjs=")["framework"], "okhttp")
        self.assertEqual(classify_pin_string("-----BEGIN CERTIFICATE-----MIIB...")["detail"], "embedded PEM certificate")
        self.assertEqual(classify_pin_string("pin-sha256=\"Ylh3Lw==\"")["kind"], "pin_material")
        self.assertEqual(classify_pin_string("A" * 64)["kind"], "possible_pin")
        self.assertIsNone(classify_pin_string("GET /api/v1 HTTP/1.1"))

    def test_verify_imports_are_normalized(self) -> None:
        self.assertEqual(match_verify_import("_SecTrustEvaluate"), "sectrust")
        self.assertEqual(match_verify_import("SSL_CTX_set_verify@1.1.1"), "openssl")
        self.assertIsNone(match_verify_import("SecTrustEvaluateAsyncWithError"))
        self.assertIsNone(match_verify_import("socket"))

    def test_high_confidence_for_pin_material_trust_symbols_or_called_pinning_imports(self) -> None:
        caller = [{"address": "0x401000", "name": "sub_401000"}]
        for imports, defined, strings in (
            ([], [], [{"address": 1, "value": "sha256/4jWU6RXvXAUdcqcEB2sHMIsPxd4LXeZkJ3HBIPbQqRjs="}]),
            ([], [{"address": None, "name": "checkServerTrusted"}], []),
            ([fact("SSL_CTX_set_verify", caller)], [], []),
        ):
            with self.subTest(imports=imports, defined=defined, strings=strings):
                result = analyze_pinning_facts(imports, defined, strings)
                self.assertEqual((result["detected"], result["confidence"]), (True, "high"))

    def test_medium_confidence_for_a_pinning_import_nobody_calls_in_the_scanned_code(self) -> None:
        result = analyze_pinning_facts([fact("X509_check_host")], [], [])
        self.assertEqual((result["detected"], result["confidence"], result["frameworks"]), (True, "medium", ["openssl"]))

    def test_a_bare_curl_import_needs_tls_strings_to_count(self) -> None:
        without = analyze_pinning_facts([fact("curl_easy_setopt")], [], [])
        self.assertEqual((without["detected"], without["confidence"], without["frameworks"]), (False, "none", []))
        with_strings = analyze_pinning_facts([fact("curl_easy_setopt")], [], [{"address": 1, "value": "SSL certificate problem"}])
        self.assertEqual((with_strings["detected"], with_strings["confidence"], with_strings["frameworks"]), (True, "low", ["curl"]))

    def test_called_pinning_import_becomes_a_hook_target(self) -> None:
        result = analyze_pinning_facts([fact("SecTrustSetAnchorCertificates", [{"address": "0x100003f00", "name": "sub_100003f00"}])], [], [])
        self.assertEqual(result["hook_targets"], [{"address": "0x100003f00", "name": "sub_100003f00", "reason": "calls SecTrustSetAnchorCertificates"}])
        self.assertTrue(result["functions"][0]["pinning_specific"])

    def test_interception_notes_are_grouped_by_method(self) -> None:
        notes = interception_techniques(["openssl", "okhttp", "ns_url_session", "trust_manager"])
        self.assertEqual([entry["technique"] for entry in notes["objection"]], ["Use objection: ios sslpinning disable"])
        self.assertEqual(notes["frida"][0]["framework"], "okhttp")
        self.assertIn("Hook X509TrustManager.checkServerTrusted", [entry["technique"] for entry in notes["hook"]])
        self.assertEqual(interception_techniques([]), {"frida": [], "objection": [], "patch": [], "config": [], "hook": []})

    def test_file_layer_on_a_macho_that_pins_through_security_framework(self) -> None:
        path = write_sample(self, build_macho(undefined=("SecTrustSetAnchorCertificates",), imports_by_fixups=True))
        result = detect_ssl_pinning(path)
        self.assertEqual((result["confidence"], result["frameworks"]), ("medium", ["sectrust"]))
        self.assertTrue(result["verdict"].startswith("Pinning possible"))
        self.assertEqual(result["findings"][0]["symbol"], "SecTrustSetAnchorCertificates")

    def test_an_apk_that_implements_its_own_trust_manager_is_high_confidence(self) -> None:
        path = write_sample(self, b"PK\x03\x04" + b"\x00" * 60 + b"classes.dex" + b"\x00" * 32 + b"checkServerTrusted\x00Lcom/app/PinTrustManager;\x00")
        result = detect_ssl_pinning(path)
        self.assertEqual((result["confidence"], result["frameworks"]), ("high", ["trust_manager"]))
        self.assertEqual([f["kind"] for f in result["findings"]], ["native_trust_symbol"])


# ---------------------------------------------------------------------------
# API catalogs
# ---------------------------------------------------------------------------


class TestApiCatalogs(unittest.TestCase):
    def test_names_are_normalized_before_lookup(self) -> None:
        self.assertEqual(classify_api("FindFirstFileA")["capability"]["category"], "file_system")
        self.assertEqual(classify_api("strcpy@GLIBC_2.2.5")["dangerous"], DANGEROUS_FUNCTIONS["strcpy"])
        self.assertEqual(classify_api("_SecTrustEvaluate"), {})
        self.assertEqual(classify_api("CreateRemoteThread")["capability"]["severity"], "critical")
        self.assertEqual(classify_api("GetProcAddress")["capability"]["mitre"], "T1014")

    def test_catalogs_are_consistent(self) -> None:
        self.assertEqual((len(SUSPICIOUS_APIS), len(ANTI_DEBUG_APIS)), (82, 18))
        techniques = {"T1055", "T1005", "T1059", "T1547", "T1012", "T1083", "T1071", "T1573", "T1014"}
        for info in SUSPICIOUS_APIS.values():
            self.assertIn(info["severity"], ("critical", "high", "medium", "low"))
            self.assertIn(info["mitre"], techniques)
        self.assertNotIn("T1020", techniques)  # retired technique; crypto APIs map to T1573
        for name in ("lstrcpyA", "lstrcatW", "wsprintfA"):
            self.assertIn(name, DANGEROUS_FUNCTIONS)

    def test_observed_calls_are_grouped_into_capabilities_and_techniques(self) -> None:
        view = map_observed_apis(["VirtualAlloc", "VirtualProtect", "VirtualProtect", "WriteProcessMemory", "Sleep", "IsDebuggerPresent", "NotAnApi"])
        self.assertEqual([capability["category"] for capability in view["capabilities"]], ["process_injection", "memory_manipulation"])
        self.assertEqual(view["capabilities"][0]["apis"], [{"api": "WriteProcessMemory", "count": 1, "callers": [], "severity": "critical", "description": "Writes to remote process memory"}])
        self.assertEqual([(t["id"], t["name"]) for t in view["techniques"]], [("T1055", "Process Injection")])
        self.assertEqual([entry["api"] for entry in view["anti_debug_apis"]], ["IsDebuggerPresent"])
        self.assertEqual(view["observed_apis"], 4)  # VirtualAlloc is not catalogued
        self.assertIn("2 capabilities", view["summary"])
        self.assertIn("Anti-debug APIs: IsDebuggerPresent", view["summary"])

    def test_nothing_catalogued_gives_an_empty_view(self) -> None:
        view = map_observed_apis(["HeapCreate", "TlsAlloc"])
        self.assertEqual((view["capabilities"], view["techniques"], view["anti_debug_apis"]), ([], [], []))
        self.assertEqual(view["summary"], "No catalogued capability or anti-debug API found.")

    def test_x86_anti_debug_instructions_are_counted_and_padding_is_skipped(self) -> None:
        code = (
            b"\x90" b"\x0f\x31"                        # rdtsc
            b"\x0f\x01\x08"                            # sidt [rax]
            b"\x0f\x01\x00"                            # sgdt [rax]
            b"\x0f\x00\xc8"                            # str eax
            b"\xcd\x2d"                                # int 0x2d
            b"\xf1"                                    # icebp
            b"\x90\xcc\xcc\xcc\x90"                    # int 3 padding between functions
            b"\x31\xc0\xcc"                            # xor eax, eax ; a lone int 3
        )
        facts = {"arch": "x86_64", "data": code, "sections": [{"offset": 0, "size": len(code), "vaddr": 0x401000, "exec": True}]}
        result = scan_anti_debug_instructions(facts)
        counts = {name: hit["count"] for name, hit in result["hits"].items()}
        self.assertEqual(counts, {"rdtsc": 1, "sidt": 1, "sgdt": 1, "str": 1, "int 2d": 1, "icebp": 1, "int 3": 1})
        self.assertEqual(result["hits"]["rdtsc"]["addresses"], ["0x401001"])
        self.assertEqual(result["hits"]["int 3"]["addresses"], ["0x401016"])
        self.assertEqual(result["hits"]["sidt"]["severity"], "medium")

    def test_other_architectures_skip_the_instruction_scan(self) -> None:
        result = scan_anti_debug_instructions({"arch": "arm64", "data": b"\x00" * 64, "sections": []})
        self.assertEqual((result["scanned"], result["hits"]), (False, {}))

    def test_static_analysis_and_audit_of_a_hand_built_elf(self) -> None:
        path = write_sample(self, build_elf(undefined=("socket", "connect", "system", "read", "strcpy"), defined=("main",)))
        result = analyze_capabilities(path)
        self.assertEqual(result["format"], "elf")
        self.assertEqual([(c["category"], c["severity"]) for c in result["capabilities"]], [("network", "medium")])
        self.assertEqual([(t["id"], t["name"]) for t in result["techniques"]], [("T1071", "Application Layer Protocol")])
        self.assertIn("Calling functions are resolved for PE files only", result["note"])
        audit = audit_dangerous_calls(path)
        self.assertEqual([sink["api"] for sink in audit["sinks"]], ["system", "strcpy"])
        self.assertEqual([source["api"] for source in audit["sources"]], ["socket", "read"])
        self.assertIn("2 classic bug sinks and 2 input sources", audit["summary"])


# ---------------------------------------------------------------------------
# MCP integration
# ---------------------------------------------------------------------------


class TestMcpIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.mcp = mcp_server.SandAnalyzeMCP(web_app.manager, web_app.qdb_manager, web_app.yara_manager, web_app.annotations_store)
        self.uploads = web_app.manager.uploads_dir

    def _upload(self, content: bytes) -> str:
        name = f"_unit_spectra_{uuid.uuid4().hex[:8]}.bin"
        with open(os.path.join(self.uploads, name), "wb") as f:
            f.write(content)
        self.addCleanup(lambda: os.path.exists(os.path.join(self.uploads, name)) and os.remove(os.path.join(self.uploads, name)))
        return name

    def test_tools_are_registered_and_read_only(self) -> None:
        names = [tool["name"] for tool in mcp_server.MCP_TOOLS]
        for tool in NEW_TOOLS:
            self.assertIn(tool, names)
            spec = next(entry for entry in mcp_server.MCP_TOOLS if entry["name"] == tool)
            self.assertTrue(spec["description"] and spec["inputSchema"]["type"] == "object")
            self.assertNotIn(tool, EFFECTFUL_TOOLS)
        self.assertEqual(len(names), len(set(names)))

    def test_every_tool_answers_through_the_server(self) -> None:
        name = self._upload(build_elf(undefined=("socket", "connect", "system", "puts")))
        for tool in NEW_TOOLS:
            with self.subTest(tool=tool):
                result = self.mcp.call_tool(tool, {"filename": name})
                self.assertFalse(result["isError"], result["data"])
                self.assertTrue(result["data"]["summary"])
        crypto = self.mcp.call_tool("detect_crypto_constants", {"filename": name})["data"]
        self.assertIn("No cryptographic constants detected", crypto["summary"])

    def test_crypto_constants_found_through_the_server(self) -> None:
        name = self._upload(b"\x00" * 32 + AES_SBOX + struct.pack("<I", 0xD76AA478))
        data = self.mcp.call_tool("detect_crypto_constants", {"filename": name})["data"]
        self.assertEqual([(a["name"], a["confidence"]) for a in data["algorithms"]], [("MD5", "medium"), ("AES", "high")])
        self.assertEqual(sorted(entry["file_offset"] for entry in data["detected"]), [32, 48])

    def test_capabilities_can_map_a_sandbox_report(self) -> None:
        report = {"apis": [{"api": "VirtualAlloc"}, {"api": "IsDebuggerPresent"}, {"api": "CreateRemoteThread"}]}
        with mock.patch.object(web_app.manager, "get_job_report", return_value=report):
            data = self.mcp.call_tool("analyze_capabilities", {"job_id": "abc"})["data"]
        self.assertEqual([c["category"] for c in data["capabilities"]], ["process_injection"])
        self.assertEqual([a["api"] for a in data["anti_debug_apis"]], ["IsDebuggerPresent"])
        with mock.patch.object(web_app.manager, "get_job_report", return_value=None):
            missing = self.mcp.call_tool("analyze_capabilities", {"job_id": "later"})
        self.assertTrue(missing["isError"])

    def test_errors_are_reported_not_raised(self) -> None:
        self.assertTrue(self.mcp.call_tool("detect_crypto_constants", {"filename": "no_such_file.bin"})["isError"])
        self.assertTrue(self.mcp.call_tool("analyze_capabilities", {})["isError"])
        self.assertTrue(self.mcp.call_tool("fingerprint_libraries", {"filename": "../etc/passwd"})["isError"])
