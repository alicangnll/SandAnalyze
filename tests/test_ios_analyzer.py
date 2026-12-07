"""Tests for the static iOS analysis: IPA packages, the Mach-O inside them, and the workbench hooks.

The IPA, its executable, the embedded framework, the extension, the code signature and the
provisioning profile are built here byte by byte, so the suite needs no real app.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import datetime
import os
import plistlib
import struct
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from sandanalyze import mcp_server  # noqa: E402
from sandanalyze.inspector import extract_artifact, inspect_binary  # noqa: E402
from sandanalyze.ios_analyzer import analyze_ipa, analyze_macho_binary, parse_code_signature, parse_macho_commands  # noqa: E402

ARM64, X86_64 = 0x0100000C, 0x01000007
MH_EXECUTE, MH_DYLIB = 2, 6
MH_PIE = 0x200000

# arm64: mov x16, #26 ; mov x0, #31 ; svc #0x80  (ptrace(PT_DENY_ATTACH) as a raw system call)
DENY_ATTACH_CODE = b"\x40\x03\x80\xd2" + b"\xe0\x03\x80\xd2" + b"\x01\x00\x1e\xd4"
RET = b"\xc0\x03\x5f\xd6"


# ---------------------------------------------------------------------------
# builders
# ---------------------------------------------------------------------------


def cs_blob(magic: int, body: bytes) -> bytes:
    return struct.pack(">II", magic, 8 + len(body)) + body


def code_directory(identifier: bytes = b"com.example.demo", team: bytes = b"TEAM12345", flags: int = 0x2) -> bytes:
    """A version 0x20900 CodeDirectory (current Apple tooling) with one code slot."""
    identifier_offset = 84  # the CodeDirectory header is 84 bytes long
    team_offset = identifier_offset + len(identifier) + 1
    hash_offset = team_offset + len(team) + 1
    body = (
        struct.pack(">7I", 0x20900, flags, hash_offset, identifier_offset, 0, 1, 0x1000)
        + bytes([32, 2, 0, 12])  # hash size, SHA-256, platform, log2 page size
        + struct.pack(">II", 0, 0)  # spare2, scatter offset
        + struct.pack(">I", team_offset)
        + struct.pack(">II", 0, 0)  # spare3, codeLimit64
        + struct.pack(">QQQ", 0, 0, 0x1)  # exec seg base, limit, flags (main binary)
    )
    return cs_blob(0xFADE0C02, body + identifier + b"\x00" + team + b"\x00" + b"\xab" * 32)


def superblob(entries: list[tuple[int, bytes]]) -> bytes:
    index_size = 8 * len(entries)
    blobs = b"".join(blob for _slot, blob in entries)
    header = struct.pack(">III", 0xFADE0CC0, 12 + index_size + len(blobs), len(entries))
    offset, index = 12 + index_size, b""
    for slot, blob in entries:
        index += struct.pack(">II", slot, offset)
        offset += len(blob)
    return header + index + blobs


def build_ios_macho(
    cputype: int = ARM64,
    platform: int = 2,
    minimum: int = 0x0F0000,
    dylibs: tuple[str, ...] = ("/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Foundation.framework/Foundation"),
    imports: tuple[str, ...] = ("puts",),
    code: bytes = RET,
    strings: bytes = b"Hello from the app\x00",
    entitlements_xml: bytes | None = None,
    signature_flags: int | None = 0x2,
    filetype: int = MH_EXECUTE,
    pie: bool = True,
) -> bytes:
    """A thin 64-bit little-endian Mach-O with a build version, dylibs, a symbol table and a signature."""
    code_offset, strings_offset, symbols_offset, strtab_offset, signature_offset = 0x1000, 0x2000, 0x3000, 0x3100, 0x4000
    names = [b"_" + name.encode() for name in imports] + [b"_main"]
    strtab = bytearray(b"\x00")
    string_index = {}
    for name in names:
        string_index[name] = len(strtab)
        strtab += name + b"\x00"

    def command(cmd: int, body: bytes) -> bytes:
        """A load command: 8-byte header, then the body padded to a multiple of 8 bytes."""
        size = (8 + len(body) + 7) // 8 * 8
        return struct.pack("<II", cmd, size) + body + b"\x00" * (size - 8 - len(body))

    def section(name: bytes, address: int, size: int, offset: int, flags: int) -> bytes:
        head = name.ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00")
        return head + struct.pack("<QQIIIIIIII", address, size, offset, 0, 0, 0, flags, 0, 0, 0)

    signature = b""
    if signature_flags is not None or entitlements_xml is not None:
        entries = []
        if signature_flags is not None:
            entries.append((0, code_directory(flags=signature_flags)))
        if entitlements_xml is not None:
            entries.append((5, cs_blob(0xFADE7171, entitlements_xml)))
        signature = superblob(entries)
    file_size = signature_offset + len(signature)
    # __TEXT holds header, load commands, code and strings; __LINKEDIT holds the signature (as the linker lays it out)
    text = struct.pack("<16sQQQQiiII", b"__TEXT", 0x100000000, 0x8000, 0, signature_offset, 5, 5, 2, 0)
    text += section(b"__text", 0x100001000, len(code), code_offset, 0x80000400) + section(b"__cstring", 0x100002000, len(strings), strings_offset, 0x2)
    linkedit = struct.pack("<16sQQQQiiII", b"__LINKEDIT", 0x100008000, 0x4000, signature_offset, len(signature), 1, 1, 0, 0)
    commands = [command(0x19, text), command(0x19, linkedit)]
    commands.append(command(0x32, struct.pack("<IIII", platform, minimum, 0x110000, 0)))  # LC_BUILD_VERSION
    for path in dylibs:
        commands.append(command(0xC, struct.pack("<5I", 28, 0, 0, 0, 0) + path.encode() + b"\x00"))  # LC_LOAD_DYLIB
    commands.append(command(0x2, struct.pack("<IIII", symbols_offset, len(names) + 1, strtab_offset, len(strtab))))  # LC_SYMTAB (entry 0 is the null symbol)
    commands.append(command(0x1D, struct.pack("<II", signature_offset, len(signature))))  # LC_CODE_SIGNATURE

    data = bytearray(file_size)
    struct.pack_into("<IiiIIIII", data, 0, 0xFEEDFACF, cputype, 0, filetype, len(commands), sum(len(built) for built in commands), MH_PIE if pie else 0, 0)
    position = 32
    for built in commands:
        data[position : position + len(built)] = built
        position += len(built)
    data[code_offset : code_offset + len(code)] = code
    data[strings_offset : strings_offset + len(strings)] = strings
    for index, name in enumerate(names, start=1):
        defined = index > len(imports)  # imported symbols are external undefined, main is defined
        struct.pack_into("<IBBHQ", data, symbols_offset + 16 * index, string_index[name], 0x0F if defined else 0x01, 1 if defined else 0, 0, 0x100001000 if defined else 0)
    data[strtab_offset : strtab_offset + len(strtab)] = strtab
    data[signature_offset : signature_offset + len(signature)] = signature
    return bytes(data)


def fat_binary(slices: list[tuple[int, bytes]]) -> bytes:
    """A universal binary holding `slices` as (cputype, thin Mach-O), each at a 64 KiB step."""
    offsets, position = [], 0x4000
    for _cputype, thin in slices:
        offsets.append(position)
        position += 0x10000
    data = bytearray(position)
    struct.pack_into(">II", data, 0, 0xCAFEBABE, len(slices))
    for index, (cputype, thin) in enumerate(slices):
        struct.pack_into(">iiIII", data, 8 + 20 * index, cputype, 0, offsets[index], len(thin), 14)
        data[offsets[index] : offsets[index] + len(thin)] = thin
    return bytes(data)


def entitlements_xml(**values: object) -> bytes:
    return plistlib.dumps({"application-identifier": "TEAM12345.com.example.demo", **values}, fmt=plistlib.FMT_XML)


def provisioning(*, expires: datetime.datetime = datetime.datetime(2027, 1, 5, 10, 0, 0)) -> bytes:
    """A development provisioning profile: an XML plist wrapped in a CMS envelope."""
    plist = {
        "Name": "iOS Team Provisioning Profile: com.example.demo",
        "UUID": "9F1F2A4B-0000-4000-8000-000000000001",
        "TeamName": "Example GmbH",
        "TeamIdentifier": ["TEAM12345"],
        "AppIDName": "com.example.demo",
        "CreationDate": datetime.datetime(2026, 1, 5, 10, 0, 0),
        "ExpirationDate": expires,
        "ProvisionedDevices": ["00008020-0001", "00008110-0002"],
        "Entitlements": {"application-identifier": "TEAM12345.com.example.demo", "get-task-allow": True, "com.apple.developer.team-identifier": "TEAM12345"},
        "Platform": "iOS",
        "IsXcodeManaged": True,
    }
    body = plistlib.dumps(plist, fmt=plistlib.FMT_XML)
    return b"\x30\x82" + struct.pack(">H", len(body) + 32) + b"\x02\x01\x01" + b"\x00" * 24 + body + b"\x00" * 8


def write_ipa(
    directory: str,
    *,
    executable: bytes | None = None,
    plist_extra: dict | None = None,
    profile: bytes | None = None,
    with_framework: bool = True,
    with_extension: bool = True,
    with_manifest: bool = True,
    name: str = "Demo.ipa",
) -> str:
    """An IPA with one app: Info.plist, executable, framework, extension, privacy manifest, profile."""
    path = os.path.join(directory, name)
    info = {
        "CFBundleIdentifier": "com.example.demo",
        "CFBundleName": "Demo",
        "CFBundleDisplayName": "Demo App",
        "CFBundleExecutable": "Demo",
        "CFBundleShortVersionString": "1.4.2",
        "CFBundleVersion": "91",
        "CFBundlePackageType": "APPL",
        "MinimumOSVersion": "15.0",
        "DTSDKName": "iphoneos17.0",
        "DTPlatformName": "iphoneos",
        "UIDeviceFamily": [1, 2],
        "NSCameraUsageDescription": "Scan documents",
        "NSLocationWhenInUseUsageDescription": "Find nearby offers",
        "NSUserTrackingUsageDescription": "Personalised ads",
        "UIBackgroundModes": ["remote-notification"],
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp", "demo"]}],
        "LSApplicationQueriesSchemes": ["whatsapp", "cydia"],
        **(plist_extra or {}),
    }
    root = "Payload/Demo.app/"
    unsigned = {"entitlements_xml": None, "signature_flags": None}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(root + "Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        if executable is not None:
            archive.writestr(root + "Demo", executable)
        if profile is not None:
            archive.writestr(root + "embedded.mobileprovision", profile)
        if with_framework:
            archive.writestr(root + "Frameworks/TrustKit.framework/TrustKit", build_ios_macho(filetype=MH_DYLIB, dylibs=(), imports=(), **unsigned))
            archive.writestr(root + "Frameworks/TrustKit.framework/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.datadog.TrustKit", "CFBundleShortVersionString": "1.7.0"}))
        if with_extension:
            archive.writestr(root + "PlugIns/Share.appex/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.example.demo.share", "CFBundleDisplayName": "Share", "CFBundleExecutable": "Share", "NSExtension": {"NSExtensionPointIdentifier": "com.apple.share-services"}}))
            archive.writestr(root + "PlugIns/Share.appex/Share", build_ios_macho(dylibs=(), imports=(), **unsigned))
        if with_manifest:
            manifest = {"NSPrivacyTracking": True, "NSPrivacyTrackingDomains": ["ads.example.com"], "NSPrivacyCollectedDataTypes": [{"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeEmailAddress"}], "NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp", "NSPrivacyAccessedAPITypeReasons": ["C617.1"]}]}
            archive.writestr(root + "PrivacyInfo.xcprivacy", plistlib.dumps(manifest))
    return path


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name


def codes(result: dict) -> list[tuple[str, str]]:
    return [(finding["severity"], finding["code"]) for finding in result["findings"]]


# ---------------------------------------------------------------------------
# Mach-O level
# ---------------------------------------------------------------------------


class TestMachoLevel(unittest.TestCase):
    def test_load_commands_of_a_built_binary(self) -> None:
        thin = build_ios_macho(dylibs=("/usr/lib/libSystem.B.dylib",), imports=("ptrace", "sysctl"))
        header = parse_macho_commands(thin)
        self.assertEqual((header["platform"], header["platform_id"], header["minimum_os"], header["sdk"]), ("iOS", 2, "15.0.0", "17.0.0"))
        self.assertEqual([item["path"] for item in header["dylibs"]], ["/usr/lib/libSystem.B.dylib"])
        self.assertEqual((header["filetype"], header["uuid"]), ("executable", ""))
        result = analyze_macho_binary(thin)
        self.assertEqual((result["imports"], result["exports"]), (["ptrace", "sysctl"], ["main"]))
        self.assertEqual((result["security"]["signed"], result["security"]["ad_hoc"], result["security"]["pie"]), (True, True, True))

    def test_code_signature_blobs(self) -> None:
        thin = build_ios_macho(entitlements_xml=entitlements_xml(**{"get-task-allow": True}), signature_flags=0x10002)
        signature_offset, signature_size = parse_macho_commands(thin)["code_signature"].values()
        signature = parse_code_signature(thin, signature_offset, signature_size)
        directory = signature["code_directories"][0]
        self.assertEqual((directory["identifier"], directory["team_id"], directory["hash_type"]), ("com.example.demo", "TEAM12345", "SHA-256"))
        self.assertEqual(directory["flags"], ["ad-hoc", "runtime (hardened runtime)"])
        self.assertEqual(directory["exec_segment_flags"], ["main binary"])
        self.assertEqual(signature["entitlements"]["get-task-allow"], True)
        self.assertFalse(parse_code_signature(thin, 0x1000, 16)["present"])


# ---------------------------------------------------------------------------
# IPA level
# ---------------------------------------------------------------------------


class TestIpa(Scratch):
    def test_identity_permissions_and_findings(self) -> None:
        executable = build_ios_macho(entitlements_xml=entitlements_xml(**{"get-task-allow": True}), strings=b"/Applications/Cydia.app\x00cydia://x\x00https://c2.example.org/gate\x00")
        path = write_ipa(self.dir, executable=executable, plist_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}, profile=provisioning())
        result = analyze_ipa(path)
        self.assertEqual(result["errors"], [])
        self.assertEqual((result["bundle_id"], result["display_name"], result["version"], result["build"]), ("com.example.demo", "Demo App", "1.4.2", "91"))
        self.assertEqual((result["platform"], result["minimum_os"], result["archs"], result["device_family"]), ("iOS", "15.0", ["arm64"], ["iPhone / iPod touch", "iPad"]))
        self.assertEqual([entry["name"] for entry in result["permissions"]], ["Camera", "Location (while in use)", "Tracking across apps and sites (ATT)"])
        self.assertEqual(result["permissions"][0]["purpose"], "Scan documents")
        self.assertEqual((result["url_schemes"], result["query_schemes"], result["background_modes"]), (["demo", "demoapp"], ["whatsapp", "cydia"], ["remote-notification"]))
        self.assertTrue(result["transport_security"]["allows_arbitrary_loads"])
        self.assertEqual((result["entitlements"]["get-task-allow"], result["entitlements_source"]), (True, "code signature"))
        self.assertEqual((result["provisioning"]["team_name"], result["provisioning"]["team_id"]), ("Example GmbH", "TEAM12345"))
        self.assertEqual((result["provisioning"]["distribution"], result["provisioning"]["device_count"], result["provisioning"]["expired"]), ("development", 2, False))
        self.assertEqual(result["distribution"], "development")
        self.assertEqual([framework["name"] for framework in result["frameworks"]], ["TrustKit.framework"])
        self.assertEqual(result["frameworks"][0]["archs"], ["arm64"])
        self.assertEqual((result["extensions"][0]["name"], result["extensions"][0]["point"]), ("Share.appex", "com.apple.share-services"))
        self.assertEqual((result["privacy"]["app"]["tracking"], result["privacy"]["app"]["collected_data_types"]), (True, ["NSPrivacyCollectedDataTypeEmailAddress"]))
        for expected in (("high", "ats_arbitrary_loads"), ("high", "get_task_allow"), ("medium", "ad_hoc"), ("info", "tls_pinning"), ("info", "jailbreak_check")):
            self.assertIn(expected, codes(result))
        self.assertNotIn(("info", "simulator_build"), codes(result))
        self.assertEqual(result["urls"], ["https://c2.example.org/gate"])
        severities = [finding["severity"] for finding in result["findings"]]
        self.assertEqual(severities, sorted(severities, key=("high", "medium", "low", "info").index))
        self.assertIn("Demo App 1.4.2 (com.example.demo): iOS 15.0+", result["summary"])
        self.assertIn("; development. Findings", result["summary"])  # stated by the embedded profile

    def test_distribution_is_inferred_when_no_profile_is_embedded(self) -> None:
        signed = build_ios_macho(signature_flags=0)  # a team signature without CMS and without a profile
        result = analyze_ipa(write_ipa(self.dir, executable=signed, with_framework=False, with_extension=False, with_manifest=False))
        self.assertEqual(result["distribution"], "app store (inferred: signed with a team identifier, no embedded profile)")
        self.assertIn(("medium", "no_stack_canary"), codes(result))
        self.assertTrue(result["security"]["heap_execution_blocked"])  # arm64: enforced by the platform
        adhoc = build_ios_macho(signature_flags=0x2)  # ad-hoc, no profile: re-signed or sideloaded
        self.assertEqual(analyze_ipa(write_ipa(self.dir, executable=adhoc, with_framework=False, with_extension=False, with_manifest=False, name="Sideloaded.ipa"))["distribution"], "ad hoc (re-signed or sideloaded)")

    def test_universal_executable_is_read_through_its_device_slice(self) -> None:
        simulator = build_ios_macho(cputype=X86_64, platform=7, minimum=0x0E0000)
        device = build_ios_macho(imports=("ptrace",))
        result = analyze_ipa(write_ipa(self.dir, executable=fat_binary([(X86_64, simulator), (ARM64, device)])))
        self.assertEqual(result["archs"], ["x86_64", "arm64"])
        self.assertEqual((result["platform"], result["minimum_os"]), ("iOS", "15.0"))
        self.assertEqual(result["imports"], ["ptrace"])
        self.assertEqual(len(result["executable"]["slices"]), 2)
        self.assertNotIn(("info", "simulator_build"), codes(result))

    def test_simulator_only_build_and_expired_profile(self) -> None:
        simulator = build_ios_macho(cputype=X86_64, platform=7)
        result = analyze_ipa(write_ipa(self.dir, executable=simulator, profile=provisioning(expires=datetime.datetime(2020, 1, 1))))
        self.assertIn(("info", "simulator_build"), codes(result))
        self.assertIn(("medium", "profile_expired"), codes(result))
        self.assertTrue(result["provisioning"]["expired"])
        self.assertNotIn(("medium", "no_pie"), codes(result))  # nothing is known about a binary that was not read

    def test_missing_executable_and_missing_bundle(self) -> None:
        result = analyze_ipa(write_ipa(self.dir, executable=None))
        self.assertIn(("high", "no_executable"), codes(result))
        self.assertEqual([code for _severity, code in codes(result) if code.startswith("no_")], ["no_executable"])
        self.assertEqual(result["distribution"], "")
        other = os.path.join(self.dir, "plain.zip")
        with zipfile.ZipFile(other, "w") as archive:
            archive.writestr("readme.txt", "nothing here")
        empty = analyze_ipa(other)
        self.assertTrue(empty["errors"])
        self.assertEqual((empty["findings"], empty["summary"]), ([], "Not an iOS app bundle"))

    def test_jailbreak_and_debug_checks_with_their_addresses(self) -> None:
        strings = b"/Applications/Cydia.app\x00frida-server\x00https://c2.example.org/gate\x00"
        executable = build_ios_macho(imports=("ptrace", "dlsym"), code=DENY_ATTACH_CODE + RET, strings=strings)
        result = analyze_ipa(write_ipa(self.dir, executable=executable))
        found = {(indicator["category"], indicator["title"]) for indicator in result["indicators"]}
        for expected in (("jailbreak_check", "Cydia installed"), ("instrumentation", "Frida server"), ("anti_debug", "ptrace imported (can deny debugger attach)"), ("anti_debug", "PT_DENY_ATTACH issued through a direct system call"), ("dynamic_loading", "dlsym imported (resolves functions at runtime)")):
            self.assertIn(expected, found)
        cydia = next(indicator for indicator in result["indicators"] if indicator["title"] == "Cydia installed")
        self.assertEqual((cydia["vaddr"], cydia["section"]), ("0x100002000", "__TEXT,__cstring"))
        deny = next(indicator for indicator in result["indicators"] if indicator["title"].startswith("PT_DENY_ATTACH"))
        self.assertEqual((deny["vaddr"], deny["offset"]), ("0x100001008", 0x1008))
        self.assertEqual(result["urls"], ["https://c2.example.org/gate"])

    def test_an_oversized_executable_is_read_partially(self) -> None:
        path = write_ipa(self.dir, executable=build_ios_macho())
        with mock.patch("sandanalyze.ios_analyzer.EXECUTABLE_MAX", 0x2000):
            result = analyze_ipa(path)
        self.assertEqual(result["archs"], ["arm64"])  # load commands come from the head of the file
        self.assertTrue(result["executable"]["truncated"])
        self.assertIn("Only the head of the file", result["executable"]["note"])
        self.assertEqual((result["entitlements_source"], result["security"]), ("", {}))

    def test_a_corrupted_executable_does_not_hide_the_package(self) -> None:
        thin = build_ios_macho()
        for label, broken in (("garbage", b"\x00\x7fnot a mach-o at all" * 40), ("truncated", thin[:96]), ("random", os.urandom(4096))):
            with self.subTest(label=label):
                result = analyze_ipa(write_ipa(self.dir, executable=broken, name=f"{label}.ipa"))
                self.assertEqual((result["bundle_id"], result["errors"]), ("com.example.demo", []))
                self.assertIn(("high", "no_executable"), codes(result))
                self.assertNotIn(("medium", "no_pie"), codes(result))  # nothing is known about a binary that could not be read

    def test_a_stripped_signature_is_reported_as_unsigned_not_as_damaged(self) -> None:
        thin = build_ios_macho(entitlements_xml=entitlements_xml())
        header = parse_macho_commands(thin)
        stripped = thin[: header["code_signature"]["offset"]]  # the signature chopped off, as dump tools do
        result = analyze_macho_binary(stripped)
        self.assertNotIn("error", result)
        self.assertEqual((result["security"]["signed"], result["security"]["pie"]), (False, True))
        self.assertEqual(analyze_ipa(write_ipa(self.dir, executable=stripped))["findings"][0]["code"], "unsigned")

    def test_members_are_extractable_in_a_fixed_order(self) -> None:
        executable = build_ios_macho()
        path = write_ipa(self.dir, executable=executable, profile=provisioning())
        result = analyze_ipa(path)
        self.assertEqual([member["kind"] for member in result["members"]], ["executable", "extension", "framework", "privacy manifest", "provisioning profile", "Info.plist"])
        self.assertEqual(extract_artifact(path, kind="ipa_entry", index=0)[1], executable)
        self.assertIn(b"Example GmbH", extract_artifact(path, kind="ipa_entry", index=4)[1])
        with self.assertRaises(ValueError):
            extract_artifact(path, kind="ipa_entry", index=99)


# ---------------------------------------------------------------------------
# workbench integration
# ---------------------------------------------------------------------------


class TestWorkbenchIntegration(Scratch):
    def setUp(self) -> None:
        super().setUp()
        self.mcp = mcp_server.SandAnalyzeMCP(web_app.manager, web_app.qdb_manager, web_app.yara_manager, web_app.annotations_store)

    def _upload(self, content: bytes, name: str) -> str:
        target = os.path.join(web_app.manager.uploads_dir, name)
        with open(target, "wb") as handle:
            handle.write(content)
        self.addCleanup(lambda: os.path.exists(target) and os.remove(target))
        return name

    def test_inspection_recognises_an_ipa(self) -> None:
        executable = build_ios_macho(entitlements_xml=entitlements_xml(), strings=b"https://api.example.org/v1\x00")
        path = write_ipa(self.dir, executable=executable, profile=provisioning())
        report = inspect_binary(path)
        self.assertEqual((report["format"], report["platform_hint"], report["entry_point"]), ("IPA (iOS App)", "ios", "Demo"))
        self.assertEqual(report["ios_info"]["executable"]["path"], "Payload/Demo.app/Demo")
        self.assertEqual(report["ios_info"]["bundle_id"], "com.example.demo")
        self.assertTrue(report["signature"]["signed"])
        self.assertEqual(report["extractables"][0]["kind"], "ipa_entry")
        self.assertIn("https://api.example.org/v1", report["strings"])
        self.assertEqual(report["imports"][0], {"dll": "Linked frameworks and libraries", "functions": ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Foundation.framework/Foundation"]})
        self.assertEqual(report["mitigations"], {"PIE (ASLR)": True, "Stack Canary": False, "Heap Execution Blocked": True, "Hardened Runtime": False})

    def test_bare_ios_macho_gets_the_same_analysis(self) -> None:
        path = os.path.join(self.dir, "Demo")
        with open(path, "wb") as handle:
            handle.write(build_ios_macho(imports=("ptrace",), strings=b"cydia://x\x00", entitlements_xml=entitlements_xml()))
        report = inspect_binary(path)
        self.assertEqual((report["format"], report["platform_hint"]), ("Mach-O", "ios"))
        self.assertEqual(report["ios_info"]["entitlements"]["application-identifier"], "TEAM12345.com.example.demo")
        self.assertEqual({indicator["category"] for indicator in report["ios_info"]["indicators"]}, {"anti_debug", "jailbreak_check"})
        self.assertIn("ptrace", [name for group in report["imports"] for name in group["functions"]])

    def test_a_macos_binary_is_not_an_ios_app(self) -> None:
        path = os.path.join(self.dir, "tool")
        with open(path, "wb") as handle:
            handle.write(build_ios_macho(platform=1))
        report = inspect_binary(path)
        self.assertEqual(report["platform_hint"], "macos")
        self.assertNotIn("ios_info", report)

    def test_mcp_tool(self) -> None:
        with open(write_ipa(self.dir, with_framework=False, with_extension=False, with_manifest=False), "rb") as handle:
            name = self._upload(handle.read(), "_unit_ios_demo.ipa")
        result = self.mcp.call_tool("analyze_ios_app", {"filename": name})
        self.assertFalse(result["isError"], result["data"])
        self.assertEqual((result["data"]["bundle_id"], result["data"]["version"]), ("com.example.demo", "1.4.2"))
        self.assertIn("analyze_ios_app", [tool["name"] for tool in mcp_server.MCP_TOOLS])
        self.assertTrue(self.mcp.call_tool("analyze_ios_app", {"filename": "missing.ipa"})["isError"])
        plain = os.path.join(self.dir, "plain.zip")  # an archive without an app bundle
        with zipfile.ZipFile(plain, "w") as archive:
            archive.writestr("readme.txt", "not an app")
        with open(plain, "rb") as handle:
            self._upload(handle.read(), "_unit_ios_plain.zip")
        not_an_app = self.mcp.call_tool("analyze_ios_app", {"filename": "_unit_ios_plain.zip"})
        self.assertTrue(not_an_app["isError"])
        self.assertIn("No app bundle found", not_an_app["data"]["error"])
