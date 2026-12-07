"""Static analysis of iOS apps: the IPA package, its main executable and what the code reveals.

iOS cannot be emulated in SandAnalyze, so iOS analysis is static. What an analyst needs from an
app can still be read directly from the package and the binary:

* identity and version from ``Info.plist``, the permissions the app declares (the
  ``NS*UsageDescription`` keys), background modes, URL schemes and transport-security exceptions;
* the entitlements signed into the executable, the provisioning profile and the signing
  certificate (development, ad hoc, enterprise or App Store);
* embedded frameworks and extensions;
* from the code: jailbreak, simulator and debugger checks, dynamic-instrumentation defences,
  TLS pinning, binary hardening and the addresses the binary contains.

Everything is read within byte budgets: an IPA is attacker-controlled input like any other
sample. Nothing here proves what the app does at runtime; a permission string shows what the
app declares, an import what it can call.
"""

from __future__ import annotations

import datetime
import os
import plistlib
import re
import struct
import uuid as uuid_module
import zipfile
from typing import Any

try:
    from cryptography import x509  # type: ignore
    from cryptography.hazmat.primitives import hashes as crypto_hashes  # type: ignore
    from cryptography.hazmat.primitives.serialization import pkcs7  # type: ignore
except ImportError:  # pragma: no cover
    x509 = crypto_hashes = pkcs7 = None

from sandanalyze.binary_facts import _macho_facts, macho_slices, map_offset
from sandanalyze.safe_io import assert_bounded_zip, safe_zip_read
from sandanalyze.ssl_pinning import detect_ssl_pinning_in_bytes

MiB = 1024 * 1024
EXECUTABLE_MAX = 128 * MiB  # bytes of the main executable held in memory
EXECUTABLE_PREFIX = 16 * MiB  # what is still read when the executable is larger than that
MEMBER_PREFIX = 512 * 1024  # header region read from frameworks
SMALL_MEMBER_MAX = 32 * MiB  # an extension is analysed whole up to this size
PLIST_MAX = 16 * MiB
MAX_FRAMEWORKS = 200
MAX_EXTENSIONS = 50
MAX_MANIFESTS = 50
MAX_URLS = 60

MH_MAGICS = {b"\xfe\xed\xfa\xce": (">", 32), b"\xce\xfa\xed\xfe": ("<", 32), b"\xfe\xed\xfa\xcf": (">", 64), b"\xcf\xfa\xed\xfe": ("<", 64)}

# load commands
LC_SEGMENT, LC_SEGMENT_64, LC_UUID = 0x1, 0x19, 0x1B
LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB = 0xC, 0xD, 0x18
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB = 0x1D, 0x8000001F, 0x20
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN = {0x1F: 1, 0x25: 2, 0x2F: 3, 0x30: 4}  # macOS, iPhoneOS, tvOS, watchOS

DYLIB_COMMANDS = {
    LC_LOAD_DYLIB: "load",
    LC_LOAD_WEAK_DYLIB: "load (weak)",
    LC_REEXPORT_DYLIB: "re-export",
    LC_LAZY_LOAD_DYLIB: "lazy load",
    LC_LOAD_UPWARD_DYLIB: "load upward",
    LC_ID_DYLIB: "id",
}
PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "macOS (Catalyst)", 7: "iOS Simulator", 8: "tvOS Simulator", 9: "watchOS Simulator", 10: "DriverKit"}
FILETYPES = {1: "object", 2: "executable", 3: "fixed VM shared library", 4: "core", 5: "preload executable", 6: "dynamic library", 7: "dynamic linker", 8: "bundle", 9: "dylib stub", 10: "dSYM companion", 11: "kernel extension", 12: "fileset entry"}

MH_PIE = 0x200000
MH_ALLOW_STACK_EXECUTION = 0x20000
MH_NO_HEAP_EXECUTION = 0x1000000
MH_SIM_SUPPORT = 0x8000000

# code signature
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_ENTITLEMENTS_DER = 0xFADE7172
CS_HASH_TYPES = {1: "SHA-1", 2: "SHA-256", 3: "SHA-256 (truncated)", 4: "SHA-384"}
CS_FLAGS = {
    0x1: "valid", 0x2: "ad-hoc", 0x4: "get-task-allow", 0x8: "installer", 0x100: "hard", 0x200: "kill",
    0x400: "check expiration", 0x800: "restrict", 0x1000: "enforcement", 0x2000: "require library validation",
    0x4000: "force kill", 0x8000: "force hard", 0x10000: "runtime (hardened runtime)",
}
CS_EXECSEG_FLAGS = {
    0x1: "main binary", 0x10: "allow unsigned", 0x20: "deny unsigned", 0x40: "allow JIT", 0x80: "deny JIT",
    0x100: "allow native", 0x200: "deny native", 0x400: "allow debug", 0x800: "deny debug",
}

DEVICE_FAMILIES = {1: "iPhone / iPod touch", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 5: "Mac (Catalyst)", 7: "Apple Vision"}

# Info.plist keys that declare access to a protected resource, and the resource they name.
PERMISSION_KEYS: dict[str, str] = {
    "NSCameraUsageDescription": "Camera",
    "NSMicrophoneUsageDescription": "Microphone",
    "NSPhotoLibraryUsageDescription": "Photo library (read)",
    "NSPhotoLibraryAddUsageDescription": "Photo library (add)",
    "NSLocationWhenInUseUsageDescription": "Location (while in use)",
    "NSLocationAlwaysAndWhenInUseUsageDescription": "Location (always)",
    "NSLocationAlwaysUsageDescription": "Location (always, legacy key)",
    "NSContactsUsageDescription": "Contacts",
    "NSCalendarsUsageDescription": "Calendars",
    "NSCalendarsFullAccessUsageDescription": "Calendars (full access)",
    "NSCalendarsWriteOnlyAccessUsageDescription": "Calendars (write only)",
    "NSRemindersUsageDescription": "Reminders",
    "NSRemindersFullAccessUsageDescription": "Reminders (full access)",
    "NSMotionUsageDescription": "Motion and fitness",
    "NSHealthShareUsageDescription": "Health (read)",
    "NSHealthUpdateUsageDescription": "Health (write)",
    "NSHealthClinicalHealthRecordsShareUsageDescription": "Clinical health records",
    "NSHomeKitUsageDescription": "HomeKit",
    "NSBluetoothAlwaysUsageDescription": "Bluetooth (always)",
    "NSBluetoothPeripheralUsageDescription": "Bluetooth (legacy key)",
    "NSSpeechRecognitionUsageDescription": "Speech recognition",
    "NSLocalNetworkUsageDescription": "Local network",
    "NSUserTrackingUsageDescription": "Tracking across apps and sites (ATT)",
    "NSAppleMusicUsageDescription": "Media library",
    "NSSiriUsageDescription": "Siri",
    "NSFaceIDUsageDescription": "Face ID",
    "NSVideoSubscriberAccountUsageDescription": "TV provider account",
    "NSNearbyInteractionUsageDescription": "Nearby devices (UWB)",
    "NSSystemAdministrationUsageDescription": "System administration (MDM)",
    "NSAudioCaptureUsageDescription": "Audio capture (extensions)",
    "NSScreenCaptureUsageDescription": "Screen capture (extensions)",
    "NSDesktopFolderUsageDescription": "Desktop folder",
    "NSDownloadsFolderUsageDescription": "Downloads folder",
    "NSDocumentsFolderUsageDescription": "Documents folder",
    "NSNetworkVolumesUsageDescription": "Network volumes",
    "NSRemovableVolumesUsageDescription": "Removable volumes",
}

# (category, title, needle). Every needle is matched as a case-sensitive ASCII string of the binary.
STRING_INDICATORS: tuple[tuple[str, str, str], ...] = (
    ("jailbreak_check", "Cydia installed", "/Applications/Cydia.app"),
    ("jailbreak_check", "Sileo installed", "/Applications/Sileo.app"),
    ("jailbreak_check", "Zebra installed", "/Applications/Zebra.app"),
    ("jailbreak_check", "Filza installed", "/Applications/Filza.app"),
    ("jailbreak_check", "Installer installed", "/Applications/Installer.app"),
    ("jailbreak_check", "MobileTerminal installed", "/Applications/MTerminal.app"),
    ("jailbreak_check", "iFile installed", "/Applications/iFile.app"),
    ("jailbreak_check", "MobileSubstrate / CydiaSubstrate", "/Library/MobileSubstrate/MobileSubstrate.dylib"),
    ("jailbreak_check", "MobileSubstrate / CydiaSubstrate", "/usr/lib/MobileSubstrate.dylib"),
    ("jailbreak_check", "MobileSubstrate / CydiaSubstrate", "/usr/lib/libsubstrate.dylib"),
    ("jailbreak_check", "MobileSubstrate / CydiaSubstrate", "MobileSubstrate"),
    ("jailbreak_check", "Shell on the device", "/bin/bash"),
    ("jailbreak_check", "Shell on the device", "/bin/sh"),
    ("jailbreak_check", "OpenSSH server", "/usr/sbin/sshd"),
    ("jailbreak_check", "SSH client", "/usr/bin/ssh"),
    ("jailbreak_check", "OpenSSH configuration", "/etc/ssh/sshd_config"),
    ("jailbreak_check", "SFTP server", "/usr/libexec/sftp-server"),
    ("jailbreak_check", "APT / dpkg package manager", "/private/var/lib/apt"),
    ("jailbreak_check", "APT / dpkg package manager", "/private/var/lib/cydia"),
    ("jailbreak_check", "APT / dpkg package manager", "/private/var/lib/dpkg"),
    ("jailbreak_check", "APT / dpkg package manager", "/var/lib/apt"),
    ("jailbreak_check", "APT / dpkg package manager", "/var/lib/dpkg"),
    ("jailbreak_check", "Stash directory", "/private/var/stash"),
    ("jailbreak_check", "Rootless jailbreak prefix", "/var/jb"),
    ("jailbreak_check", "checkra1n artefact", "/var/checkra1n.d"),
    ("jailbreak_check", "Liberty jailbreak", "/var/Liberty"),
    ("jailbreak_check", "Cydia URL scheme", "cydia://"),
    ("jailbreak_check", "Sileo URL scheme", "sileo://"),
    ("jailbreak_check", "Zebra URL scheme", "zbra://"),
    ("jailbreak_check", "Filza URL scheme", "filza://"),
    ("jailbreak_check", "Cydia bundle identifier", "com.saurik.Cydia"),
    ("instrumentation", "Frida gadget", "FridaGadget"),
    ("instrumentation", "Frida agent", "frida-agent"),
    ("instrumentation", "Frida server", "frida-server"),
    ("instrumentation", "Frida Gum script engine thread", "gum-js-loop"),
    ("instrumentation", "Frida injector", "linjector"),
    ("instrumentation", "Substrate loader", "SubstrateLoader"),
    ("instrumentation", "Substitute loader", "SubstituteLoader"),
    ("instrumentation", "Tweak injection", "TweakInject"),
    ("instrumentation", "Hooker library", "libhooker"),
    ("instrumentation", "Cycript", "cycript"),
    ("instrumentation", "Cycript", "Cycript"),
    ("instrumentation", "SSL Kill Switch", "SSLKillSwitch"),
    ("instrumentation", "Liberty (jailbreak / bypass tool)", "LibertyLite"),
    ("instrumentation", "FlyJB bypass", "FlyJB"),
    ("instrumentation", "Choicy", "Choicy"),
    ("anti_debug", "Debugger attach denial constant", "PT_DENY_ATTACH"),
    ("anti_debug", "Traced-process flag", "P_TRACED"),
    ("anti_debug", "Process table query", "kern.proc"),
    ("anti_debug", "Kernel build check", "kern.osversion"),
    ("simulator_check", "Simulator device name", "iPhone Simulator"),
    ("simulator_check", "Simulator device name", "iPad Simulator"),
    ("webview", "Deprecated UIWebView", "UIWebView"),
)

# symbol -> (category, title)
IMPORT_INDICATORS: dict[str, tuple[str, str]] = {
    "ptrace": ("anti_debug", "ptrace imported (can deny debugger attach)"),
    "sysctl": ("anti_debug", "sysctl imported (process and kernel queries)"),
    "sysctlbyname": ("anti_debug", "sysctlbyname imported (kernel queries)"),
    "task_get_exception_ports": ("anti_debug", "task_get_exception_ports imported (debugger detection)"),
    "csops": ("anti_debug", "csops imported (code-signing status check)"),
    "getppid": ("anti_debug", "getppid imported (parent-process check)"),
    "fork": ("anti_debug", "fork imported (exit-on-debugger check)"),
    "dlopen": ("dynamic_loading", "dlopen imported (loads libraries at runtime)"),
    "dlsym": ("dynamic_loading", "dlsym imported (resolves functions at runtime)"),
}

# arm64: `svc #0x80` preceded by `mov x16, #26` (SYS_ptrace) and `mov x0, #31` (PT_DENY_ATTACH).
ARM64_SVC = b"\x01\x00\x1e\xd4"
ARM64_MOV_X16_26 = b"\x40\x03\x80\xd2"
ARM64_MOV_X0_31 = b"\xe0\x03\x80\xd2"

# Frameworks that exist to pin certificates.
PINNING_FRAMEWORKS = ("trustkit", "sslpinning", "certpinning", "certificatepinner")

_URL_RE = re.compile(rb"https?://[\x21-\x7e]{3,300}")
_URL_NOISE = ("apple.com/DTDs/", "schemas.apple.com/", "www.w3.org/", "schemas.microsoft.com/", "ns.adobe.com/", "xml.org/", "purl.org/", "www.apple.com/", "developer.apple.com/")
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
CATEGORY_TITLES = {
    "jailbreak_check": "Jailbreak checks",
    "simulator_check": "Simulator checks",
    "anti_debug": "Anti-debugging",
    "instrumentation": "Dynamic instrumentation / tweak detection",
    "dynamic_loading": "Dynamic library loading",
    "webview": "Web views",
}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _version(value: int) -> str:
    return f"{value >> 16}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _plain(value: Any) -> Any:
    """Plist values as JSON-serialisable data."""
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        return value.isoformat()
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def _load_plist(raw: bytes | None) -> dict[str, Any]:
    """Top-level dictionary of a binary or XML plist; empty when absent or unreadable."""
    if not raw or len(raw) > PLIST_MAX:
        return {}
    try:
        value = plistlib.loads(raw)
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def _certificate(der: bytes) -> dict[str, Any] | None:
    if x509 is None:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": hex(cert.serial_number),
        "not_before": str(getattr(cert, "not_valid_before_utc", cert.not_valid_before)),
        "not_after": str(getattr(cert, "not_valid_after_utc", cert.not_valid_after)),
        "sha256": cert.fingerprint(crypto_hashes.SHA256()).hex() if crypto_hashes else "",
    }


def _certificates_from_cms(der: bytes) -> list[dict[str, Any]]:
    """X.509 certificates of a CMS / PKCS#7 blob (leaf first)."""
    if pkcs7 is None or not der:
        return []
    try:
        loaded = pkcs7.load_der_pkcs7_certificates(der)
    except Exception:
        return []
    return [details for details in (_certificate_from_object(cert) for cert in loaded) if details]


def _certificate(der: bytes) -> dict[str, Any] | None:
    if x509 is None:
        return None
    try:
        return _certificate_from_object(x509.load_der_x509_certificate(der))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Mach-O
# ---------------------------------------------------------------------------


def _be32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def _string_at(buf: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= limit:
        return ""
    end = buf.find(b"\x00", offset, limit)
    return buf[offset : end if end >= 0 else limit].decode("utf-8", "replace")


def _parse_sections(buf: bytes, command: int, pos: int, endian: str, info: dict[str, Any]) -> None:
    wide = command == LC_SEGMENT_64
    count = struct.unpack_from(endian + "I", buf, pos + (64 if wide else 48))[0]
    first, entry = pos + (72 if wide else 56), 80 if wide else 68
    for index in range(min(count, 1024)):
        off = first + entry * index
        if off + entry > len(buf):
            break
        address, size = struct.unpack_from(endian + ("QQ" if wide else "II"), buf, off + 32)
        offset = struct.unpack_from(endian + "I", buf, off + (48 if wide else 40))[0]
        flags = struct.unpack_from(endian + "I", buf, off + (64 if wide else 56))[0]
        info["sections"].append(
            {
                "name": _string_at(buf, off + 16, off + 32) + "," + _string_at(buf, off, off + 16),
                "address": address,
                "size": size,
                "offset": offset,
                "exec": bool(flags & 0x80000400),
            }
        )


def parse_macho_commands(buf: bytes, base: int = 0) -> dict[str, Any] | None:
    """Load-command level facts of one thin Mach-O whose header starts at ``buf[base]``.

    `buf` may be a prefix of the file; whatever lies beyond it is reported as absent.
    """
    if base + 28 > len(buf) or buf[base : base + 4] not in MH_MAGICS:
        return None
    endian, bits = MH_MAGICS[buf[base : base + 4]]
    cputype, _cpusubtype, filetype, command_count, commands_size, flags = struct.unpack_from(endian + "iiIIII", buf, base + 4)
    header_size = 32 if bits == 64 else 28
    info: dict[str, Any] = {
        "cputype": cputype, "bits": bits, "filetype": FILETYPES.get(filetype, str(filetype)), "flags": flags,
        "uuid": "", "platform": "", "platform_id": None, "minimum_os": "", "sdk": "",
        "dylibs": [], "rpaths": [], "sections": [], "encryption": None, "code_signature": None,
        # set when the file is shorter than its own load commands or segments declare
        "incomplete": False,
    }
    pos, end = base + header_size, min(base + header_size + commands_size, len(buf))
    info["incomplete"] = base + header_size + commands_size > len(buf)
    for _ in range(min(command_count, 8192)):
        if pos + 8 > end:
            info["incomplete"] = True
            break
        command, size = struct.unpack_from(endian + "II", buf, pos)
        if size < 8 or pos + size > end:
            info["incomplete"] = True
            break
        if command in DYLIB_COMMANDS or command == LC_RPATH:
            string = _string_at(buf, pos + struct.unpack_from(endian + "I", buf, pos + 8)[0], pos + size)
            if command == LC_RPATH:
                info["rpaths"].append(string)
            else:
                info["dylibs"].append({"path": string, "kind": DYLIB_COMMANDS[command]})
        elif command == LC_UUID and size >= 24:
            info["uuid"] = str(uuid_module.UUID(bytes=bytes(buf[pos + 8 : pos + 24]))).upper()
        elif command == LC_BUILD_VERSION and size >= 20:
            platform, minimum, sdk, _tools = struct.unpack_from(endian + "IIII", buf, pos + 8)
            info.update(platform_id=platform, platform=PLATFORMS.get(platform, f"platform {platform}"), minimum_os=_version(minimum), sdk=_version(sdk))
        elif command in LC_VERSION_MIN and size >= 16:
            minimum, sdk = struct.unpack_from(endian + "II", buf, pos + 8)
            platform = LC_VERSION_MIN[command]
            info.update(platform_id=platform, platform=PLATFORMS[platform], minimum_os=_version(minimum), sdk=_version(sdk))
        elif command in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and size >= 20:
            crypt_offset, crypt_size, crypt_id, _pad = struct.unpack_from(endian + "IIII", buf, pos + 8)
            info["encryption"] = {"offset": crypt_offset, "size": crypt_size, "crypt_id": crypt_id}
        elif command == LC_CODE_SIGNATURE and size >= 16:
            info["code_signature"] = dict(zip(("offset", "size"), struct.unpack_from(endian + "II", buf, pos + 8)))
        elif command in (LC_SEGMENT, LC_SEGMENT_64):
            _parse_sections(buf, command, pos, endian, info)
            wide = command == LC_SEGMENT_64
            # __LINKEDIT also covers the code signature, which tools strip from decrypted apps: its
            # size is allowed to reach beyond the file, the segments holding code are not.
            if buf[pos + 8 : pos + 24].rstrip(b"\x00") != b"__LINKEDIT":
                file_offset, file_size = struct.unpack_from(endian + ("QQ" if wide else "II"), buf, pos + (40 if wide else 32))
                info["incomplete"] = info["incomplete"] or base + file_offset + file_size > len(buf)
        pos += size
    return info


def _code_directory(data: bytes, start: int, size: int) -> dict[str, Any] | None:
    if size < 44:
        return None
    version, flags = _be32(data, start + 8), _be32(data, start + 12)
    _hash_offset, identifier_offset, _special, code_slots, _code_limit = struct.unpack_from(">5I", data, start + 16)
    _hash_size, hash_type, _platform, page_size = data[start + 36 : start + 40]
    team_offset = _be32(data, start + 48) if version >= 0x20200 and size >= 52 else 0
    exec_flags = struct.unpack_from(">Q", data, start + 76)[0] if version >= 0x20900 and size >= 84 else 0
    return {
        "version": hex(version),
        "flags": [name for bit, name in CS_FLAGS.items() if flags & bit],
        "hash_type": CS_HASH_TYPES.get(hash_type, str(hash_type)),
        "page_size": 1 << page_size if page_size < 32 else page_size,
        "identifier": _string_at(data, start + identifier_offset, start + size),
        "team_id": _string_at(data, start + team_offset, start + size) if team_offset else "",
        "code_slots": code_slots,
        "exec_segment_flags": [name for bit, name in CS_EXECSEG_FLAGS.items() if exec_flags & bit],
    }


def parse_code_signature(data: bytes, start: int, size: int) -> dict[str, Any]:
    """The embedded code signature of a Mach-O: code directories, certificate chain, entitlements."""
    result: dict[str, Any] = {"present": False, "code_directories": [], "certificates": [], "entitlements": {}, "entitlements_der": False, "requirements": False}
    end = min(start + size, len(data))
    if start + 12 > end or start < 0 or _be32(data, start) != CSMAGIC_EMBEDDED_SIGNATURE:
        return result
    length, count = _be32(data, start + 4), _be32(data, start + 8)
    if length < 12 or length > end - start:
        return result
    end = start + length
    result.update(present=True, size=length)
    for index in range(min(count, 64)):
        slot_type, slot_offset = struct.unpack_from(">II", data, start + 12 + 8 * index)
        blob = start + slot_offset
        if blob + 8 > end:
            continue
        magic, blob_size = _be32(data, blob), _be32(data, blob + 4)
        if blob_size < 8 or blob + blob_size > end:
            continue
        if magic == CSMAGIC_CODEDIRECTORY:
            if directory := _code_directory(data, blob, blob_size):
                result["code_directories"].append(directory)
        elif magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
            result["entitlements"] = _load_plist(data[blob + 8 : blob + blob_size])
        elif magic == CSMAGIC_EMBEDDED_ENTITLEMENTS_DER:
            result["entitlements_der"] = True
        elif magic == CSMAGIC_BLOBWRAPPER:
            result["certificates"] = _certificates_from_cms(data[blob + 8 : blob + blob_size])
        elif magic in (CSMAGIC_REQUIREMENTS, 0xFADE0C00):
            result["requirements"] = True
    return result


def _slice_headers(data: bytes) -> list[dict[str, Any]]:
    pieces = []
    for piece in macho_slices(data):
        header = parse_macho_commands(data, piece["offset"])
        if header:
            pieces.append({**piece, "header": header})
    return pieces


def _primary(pieces: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The slice to read in depth: the device arm64 slice of a universal binary where there is one."""
    if not pieces:
        return None
    simulator = {7, 8, 9}
    return min(pieces, key=lambda piece: (0 if piece["arch"] == "arm64" and piece["header"]["platform_id"] not in simulator else 1 if piece["arch"] == "arm64" else 2, piece["offset"]))


def _indicators(blob: bytes, base: int, sections: list[dict[str, Any]], imported: set[str], arch: str) -> list[dict[str, Any]]:
    """Jailbreak, simulator, debugger and instrumentation checks, each with its evidence."""
    found: list[dict[str, Any]] = []
    for category, title, needle in STRING_INDICATORS:
        offset = blob.find(needle.encode())
        if offset < 0:
            continue
        vaddr, section = map_offset(sections, base + offset)
        found.append({"category": category, "title": title, "evidence": needle, "severity": "info", "offset": base + offset, "vaddr": f"0x{vaddr:x}" if vaddr is not None else None, "section": section or None})
    for symbol in sorted(imported):
        if symbol in IMPORT_INDICATORS:
            category, title = IMPORT_INDICATORS[symbol]
            found.append({"category": category, "title": title, "evidence": f"import {symbol}", "severity": "info", "offset": None, "vaddr": None, "section": None})
    if arch == "arm64":  # PT_DENY_ATTACH issued as a raw system call leaves no ptrace import behind.
        for section in sections:
            start_at = section["offset"] - base
            if not section["exec"] or start_at < 0 or start_at >= len(blob):
                continue
            chunk = blob[start_at : start_at + section["size"]]
            position = 0
            while (index := chunk.find(ARM64_SVC, position)) >= 0:
                window = chunk[max(0, index - 128) : index]
                if ARM64_MOV_X16_26 in window and ARM64_MOV_X0_31 in window:
                    found.append({"category": "anti_debug", "title": "PT_DENY_ATTACH issued through a direct system call", "evidence": "svc #0x80 with x16 = 26 (ptrace) and x0 = 31", "severity": "info", "offset": section["offset"] + index, "vaddr": f"0x{section['vaddr'] + index:x}", "section": section["name"]})
                    break
                position = index + 4
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for item in found:
        unique.setdefault((item["category"], item["title"]), item)
    return sorted(unique.values(), key=lambda item: (item["category"], item["title"]))


def _urls(blob: bytes) -> list[str]:
    out: list[str] = []
    for match in _URL_RE.finditer(blob):
        url = match.group().decode("ascii", "replace").rstrip(".,);]}>'\"")
        if url in out or any(noise in url for noise in _URL_NOISE):
            continue
        out.append(url)
        if len(out) >= MAX_URLS:
            break
    return out


def analyze_macho_binary(data: bytes | None, whole: bool = True) -> dict[str, Any]:
    """What one iOS Mach-O reveals. `whole` says whether `data` is the complete file or a head of it."""
    result: dict[str, Any] = {
        "is_macho": False, "truncated": not whole, "slices": [], "archs": [], "platform": "", "platform_id": None,
        "minimum_os": "", "sdk": "", "uuid": "", "filetype": "", "dylibs": [], "rpaths": [], "encryption": None,
        "imports": [], "exports": [], "entitlements": {}, "entitlements_source": "", "code_signature": None,
        "security": {}, "indicators": [], "urls": [], "ssl_pinning": None, "flags": {},
    }
    if not data:
        result["error"] = "executable missing from the package"
        return result
    pieces = _slice_headers(data)
    if not pieces:
        result["error"] = "not a Mach-O"
        return result
    result["is_macho"] = True
    for piece in pieces:
        header = piece["header"]
        result["slices"].append({"arch": piece["arch"], "bits": piece["bits"], **{key: header[key] for key in ("platform", "minimum_os", "sdk", "uuid", "filetype", "encryption")}})
    result["archs"] = list(dict.fromkeys(piece["arch"] for piece in pieces))
    primary = _primary(pieces)
    base, header, flags = primary["offset"], primary["header"], primary["header"]["flags"]
    for key in ("platform", "platform_id", "minimum_os", "sdk", "uuid", "filetype", "encryption", "dylibs", "rpaths"):
        result[key] = header[key]
    result["flags"] = {
        "pie": bool(flags & MH_PIE),
        "no_heap_execution": bool(flags & MH_NO_HEAP_EXECUTION),
        "allow_stack_execution": bool(flags & MH_ALLOW_STACK_EXECUTION),
        "simulator_support": bool(flags & MH_SIM_SUPPORT),
    }
    if not whole:
        result["note"] = "Only the head of the file was read: symbols, code signature and strings are not available."
        return result
    blob = data[base : base + min(primary["size"], len(data) - base)] or data[base:]
    if header["incomplete"]:
        # Hardening facts would be guesses about bytes that are not there.
        result["error"] = "executable is truncated or damaged: its load commands or code segments reach beyond the end of the file"
        return result

    facts = _macho_facts(blob, base=base) or {}
    result["imports"], result["exports"] = facts.get("imports", []), facts.get("exports", [])
    sections = facts.get("sections", [])

    section_entitlements: dict[str, Any] = {}
    for section in sections:
        if section["name"].endswith(",__entitlements") and section["size"] <= PLIST_MAX:
            section_entitlements = _load_plist(blob[section["offset"] - base : section["offset"] - base + section["size"]])
    if header["code_signature"]:
        result["code_signature"] = parse_code_signature(blob, header["code_signature"]["offset"], header["code_signature"]["size"])
    signature = result["code_signature"] or {}
    if signature.get("entitlements"):
        result["entitlements"], result["entitlements_source"] = _plain(signature["entitlements"]), "code signature"
    elif section_entitlements:
        result["entitlements"], result["entitlements_source"] = _plain(section_entitlements), "__entitlements section"
    elif signature.get("entitlements_der"):
        result["entitlements_source"] = "code signature (DER form, not decoded)"

    imported = set(result["imports"])
    dylib_paths = [item["path"].lower() for item in result["dylibs"]]
    directories = signature.get("code_directories") or []
    objective_c = any("objc_msgsend" in name.lower() for name in imported) or any("libobjc" in path for path in dylib_paths)
    result["security"] = {
        "pie": bool(flags & MH_PIE),
        "stack_canary": bool(imported & {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_darwin"}),
        # arm64 and arm processes can never execute heap or stack memory, whatever the header says.
        "heap_execution_blocked": bool(flags & MH_NO_HEAP_EXECUTION) or primary["arch"] in ("arm64", "arm"),
        "stack_execution_allowed": bool(flags & MH_ALLOW_STACK_EXECUTION) and primary["arch"] not in ("arm64", "arm"),
        "encrypted": bool(header["encryption"] and header["encryption"]["crypt_id"]),
        "signed": bool(signature.get("present")),
        "ad_hoc": any("ad-hoc" in directory["flags"] for directory in directories),
        "hardened_runtime": any("runtime (hardened runtime)" in directory["flags"] for directory in directories),
        "swift": any("/swift/" in path or "libswift" in path for path in dylib_paths),
        "objective_c": objective_c,
        # True: ARC runtime calls are imported. False: Objective-C without them (manual memory
        # management). None: not an Objective-C binary.
        "arc": True if any(name.startswith(("objc_retain", "objc_release", "objc_storeStrong", "objc_autorelease")) for name in imported) else (False if objective_c else None),
    }
    result["indicators"] = _indicators(blob, base, sections, imported, primary["arch"])
    result["urls"] = _urls(blob)
    try:
        result["ssl_pinning"] = detect_ssl_pinning_in_bytes(blob)
    except Exception:
        result["ssl_pinning"] = None
    return result


def analyze_ios_binary(path: str) -> dict[str, Any]:
    """`analyze_macho_binary` over a bare iOS Mach-O file, with findings."""
    with open(path, "rb") as handle:
        data = handle.read(EXECUTABLE_MAX + 1)
    truncated = len(data) > EXECUTABLE_MAX
    result = analyze_macho_binary(data[:EXECUTABLE_MAX], whole=not truncated)
    result.update(kind="macho", filename=os.path.basename(path))
    result["findings"] = _binary_findings(result)
    result["summary"] = _summary(result)
    return result


# ---------------------------------------------------------------------------
# IPA package
# ---------------------------------------------------------------------------


def _app_root(names: list[str]) -> str:
    """Directory of the app bundle inside the archive (``Payload/<Name>.app/``)."""
    for name in names:
        parts = name.split("/")
        if len(parts) >= 3 and parts[0] == "Payload" and parts[1].endswith(".app"):
            return f"Payload/{parts[1]}/"
    for name in names:  # a zipped .app bundle rather than an IPA
        parts = name.split("/")
        if len(parts) >= 2 and parts[0].endswith(".app"):
            return f"{parts[0]}/"
    return ""


def _read(archive: zipfile.ZipFile, name: str, max_bytes: int = PLIST_MAX, ratio: float = 100.0) -> bytes | None:
    try:
        return safe_zip_read(archive, name, max_bytes=max_bytes, max_ratio=ratio)
    except (KeyError, ValueError, OSError, zipfile.BadZipFile):
        return None


def _prefix(archive: zipfile.ZipFile, name: str, size: int) -> bytes:
    try:
        with archive.open(archive.getinfo(name)) as handle:
            return handle.read(size)
    except (KeyError, ValueError, OSError, zipfile.BadZipFile):
        return b""


def _whole_or_prefix(archive: zipfile.ZipFile, name: str, max_bytes: int) -> tuple[bytes, bool]:
    """The complete member and True, or its head and False when it is too large to hold."""
    try:
        return safe_zip_read(archive, name, max_bytes=max_bytes, max_ratio=2000), True
    except (KeyError, ValueError, OSError, zipfile.BadZipFile):
        return _prefix(archive, name, MEMBER_PREFIX), False


def _framework_binaries(names: list[str], root: str) -> list[tuple[str, str]]:
    """(member, label) of the Mach-O inside every embedded framework, plus loose dylibs."""
    base = root + "Frameworks/"
    found: list[tuple[str, str]] = []
    for name in names:
        if not name.startswith(base) or name.endswith("/"):
            continue
        parts = name[len(base) :].split("/")
        if len(parts) == 1 and parts[0].endswith(".dylib"):
            found.append((name, parts[0]))
        elif parts[0].endswith(".framework"):
            stem = parts[0][: -len(".framework")]
            flat, versioned = len(parts) == 2 and parts[1] == stem, parts[1:3] == ["Versions", "A"] and parts[3:] == [stem]
            if flat or versioned:
                found.append((name, parts[0]))
    return found[:MAX_FRAMEWORKS]


def _bundle_dirs(names: list[str], base: str, suffix: str) -> list[str]:
    return list(dict.fromkeys(name[len(base) :].split("/")[0] for name in names if name.startswith(base) and name[len(base) :].split("/")[0].endswith(suffix)))[:MAX_EXTENSIONS]


def ipa_members(archive: zipfile.ZipFile) -> list[dict[str, Any]]:
    """The package members worth extracting, in a fixed order; the list index identifies them."""
    names = archive.namelist()
    root = _app_root(names)
    if not root:
        return []
    plist = _load_plist(_read(archive, root + "Info.plist"))
    wanted = [(root + str(plist.get("CFBundleExecutable") or ""), "executable")]
    for bundle in _bundle_dirs(names, root + "PlugIns/", ".appex"):
        sub = f"{root}PlugIns/{bundle}/"
        extension_plist = _load_plist(_read(archive, sub + "Info.plist"))
        wanted.append((sub + str(extension_plist.get("CFBundleExecutable") or ""), "extension"))
    wanted += [(name, "framework") for name, _label in _framework_binaries(names, root)]
    wanted += [(name, "privacy manifest") for name in names if name.endswith("PrivacyInfo.xcprivacy")][:MAX_MANIFESTS]
    wanted += [(root + "embedded.mobileprovision", "provisioning profile"), (root + "Info.plist", "Info.plist")]
    members, seen = [], set(names)
    for name, kind in wanted:
        if not name or name.endswith("/") or name not in seen:
            continue
        info = archive.getinfo(name)
        members.append({"path": name, "kind": kind, "size": info.file_size, "compressed": info.compress_size, "offset": info.header_offset})
    return members


def _provisioning(data: bytes | None) -> dict[str, Any]:
    """The provisioning profile: a CMS-signed XML plist embedded in the app."""
    if not data:
        return {}
    start = data.find(b"<?xml")
    if start < 0:
        start = data.find(b"<plist")
    end = data.find(b"</plist>", start) if start >= 0 else -1
    plist = _load_plist(data[start : end + 8]) if start >= 0 and end >= 0 else {}
    if not plist:
        return {"present": True, "note": "the profile's plist is not readable"}
    entitlements = plist.get("Entitlements") if isinstance(plist.get("Entitlements"), dict) else {}
    devices = plist.get("ProvisionedDevices")
    if plist.get("ProvisionsAllDevices"):
        distribution = "enterprise"
    elif isinstance(devices, list):
        distribution = "development" if entitlements.get("get-task-allow") else "ad hoc"
    else:
        distribution = "app store"
    team = plist.get("TeamIdentifier")
    expires = plist.get("ExpirationDate")
    if isinstance(expires, datetime.datetime):
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=datetime.timezone.utc)
    return {
        "present": True,
        "name": str(plist.get("Name", "")),
        "uuid": str(plist.get("UUID", "")),
        "team_name": str(plist.get("TeamName", "")),
        "team_id": str(team[0]) if isinstance(team, list) and team else "",
        "app_id_name": str(plist.get("AppIDName", "")),
        "created": _plain(plist.get("CreationDate")),
        "expires": _plain(expires),
        "expired": isinstance(expires, datetime.datetime) and expires < datetime.datetime.now(datetime.timezone.utc),
        "device_count": len(devices) if isinstance(devices, list) else None,
        "distribution": distribution,
        "entitlements": _plain(entitlements),
        "certificates": [details for details in (_certificate(der) for der in plist.get("DeveloperCertificates", [])[:5]) if details],
        "xcode_managed": bool(plist.get("IsXcodeManaged")),
    }


def _frameworks(archive: zipfile.ZipFile, names: list[str], root: str) -> list[dict[str, Any]]:
    out = []
    for member, label in _framework_binaries(names, root):
        pieces = _slice_headers(_prefix(archive, member, MEMBER_PREFIX))
        bundle_dir = member.rsplit("/", 1)[0]
        info: dict[str, Any] = {}
        for candidate in (bundle_dir + "/Info.plist", bundle_dir + "/Resources/Info.plist"):
            info = _load_plist(_read(archive, candidate))
            if info:
                break
        out.append(
            {
                "name": label,
                "path": member,
                "size": archive.getinfo(member).file_size,
                "archs": list(dict.fromkeys(piece["arch"] for piece in pieces)),
                "platform": pieces[0]["header"]["platform"] if pieces else "",
                "bundle_id": str(info.get("CFBundleIdentifier", "")),
                "version": str(info.get("CFBundleShortVersionString", "")),
                "macho": bool(pieces),
            }
        )
    return out


def _extensions(archive: zipfile.ZipFile, names: list[str], root: str) -> list[dict[str, Any]]:
    out = []
    for bundle in _bundle_dirs(names, root + "PlugIns/", ".appex"):
        sub = f"{root}PlugIns/{bundle}/"
        plist = _load_plist(_read(archive, sub + "Info.plist"))
        executable = sub + str(plist.get("CFBundleExecutable") or "")
        raw, whole = _whole_or_prefix(archive, executable, SMALL_MEMBER_MAX) if executable in set(names) else (b"", False)
        try:
            binary = analyze_macho_binary(raw, whole=whole)
        except Exception:
            binary = {}
        extension = plist.get("NSExtension") if isinstance(plist.get("NSExtension"), dict) else {}
        out.append(
            {
                "name": bundle,
                "path": executable,
                "bundle_id": str(plist.get("CFBundleIdentifier", "")),
                "display_name": str(plist.get("CFBundleDisplayName", "") or plist.get("CFBundleName", "")),
                "point": str(extension.get("NSExtensionPointIdentifier", "")),
                "archs": binary.get("archs", []),
                "platform": binary.get("platform", ""),
                "minimum_os": binary.get("minimum_os", ""),
                "entitlements": binary.get("entitlements") or {},
                "indicators": (binary.get("indicators") or [])[:20],
            }
        )
    return out


def _privacy_manifest(plist: dict[str, Any]) -> dict[str, Any] | None:
    if not plist:
        return None
    collected = [item for item in plist.get("NSPrivacyCollectedDataTypes") or [] if isinstance(item, dict)]
    accessed = [item for item in plist.get("NSPrivacyAccessedAPITypes") or [] if isinstance(item, dict)]
    return {
        "tracking": bool(plist.get("NSPrivacyTracking")),
        "tracking_domains": [str(domain) for domain in plist.get("NSPrivacyTrackingDomains") or []][:50],
        "collected_data_types": [str(item.get("NSPrivacyCollectedDataType", "")) for item in collected][:100],
        "accessed_apis": [
            {"api": str(item.get("NSPrivacyAccessedAPIType", "")), "reasons": [str(reason) for reason in item.get("NSPrivacyAccessedAPITypeReasons") or []]}
            for item in accessed[:50]
        ],
    }


def _permissions(plist: dict[str, Any]) -> list[dict[str, str]]:
    return [{"key": key, "name": resource, "purpose": str(plist.get(key) or "")[:300]} for key, resource in PERMISSION_KEYS.items() if key in plist]


def _transport_security(ats: Any) -> dict[str, Any]:
    ats = ats if isinstance(ats, dict) else {}
    domains = []
    for domain, rules in (ats.get("NSExceptionDomains") or {}).items():
        rules = rules if isinstance(rules, dict) else {}
        domains.append(
            {
                "domain": str(domain),
                "includes_subdomains": bool(rules.get("NSIncludesSubdomains")),
                "allows_insecure_http": bool(rules.get("NSExceptionAllowsInsecureHTTPLoads")),
                "minimum_tls_version": str(rules.get("NSExceptionMinimumTLSVersion", "")),
                "requires_forward_secrecy": rules.get("NSRequiresForwardSecrecy", True) is not False,
                "requires_certificate_transparency": bool(rules.get("NSRequiresCertificateTransparency")),
            }
        )
    return {
        "allows_arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")),
        "allows_arbitrary_loads_in_web_content": bool(ats.get("NSAllowsArbitraryLoadsInWebContent")),
        "allows_arbitrary_loads_for_media": bool(ats.get("NSAllowsArbitraryLoadsForMedia")),
        "allows_local_networking": bool(ats.get("NSAllowsLocalNetworking")),
        "exception_domains": domains,
    }


def _counts(indicators: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for indicator in indicators:
        counts[indicator["category"]] = counts.get(indicator["category"], 0) + 1
    return counts


def _signature_description(result: dict[str, Any]) -> str:
    directories = (result.get("code_signature") or {}).get("code_directories") or []
    team = next((directory["team_id"] for directory in directories if directory.get("team_id")), "")
    if not (result.get("code_signature") or {}).get("present"):
        return "not code-signed"
    if any("ad-hoc" in directory["flags"] for directory in directories):
        return "ad-hoc signed (no Apple certificate)"
    return f"signed, team {team}" if team else "signed"


def _binary_findings(binary: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    def add(severity: str, code: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "code": code, "title": title, "detail": detail})

    security = binary.get("security") or {}
    entitlements = binary.get("entitlements") or {}
    if binary.get("error"):
        add("high", "no_executable", "Executable not readable", binary["error"])
        return findings
    if not security:
        return findings
    if entitlements.get("get-task-allow"):
        add("high", "get_task_allow", "Debugger attach allowed", "The get-task-allow entitlement is signed into the executable: a debugger can attach to the process (development build).")
    if not security["signed"]:
        add("high", "unsigned", "Not code-signed", "The executable carries no code signature.")
    elif security["ad_hoc"]:
        add("medium", "ad_hoc", "Ad-hoc signature", "Signed without an Apple certificate, as enterprise re-signing and sideloading tools do; the signer cannot be attributed.")
    if not security["pie"]:
        add("medium", "no_pie", "No PIE (ASLR)", "The executable is not position independent, so its code loads at a fixed address.")
    if security["stack_canary"] is False:
        add("medium", "no_stack_canary", "No stack canary", "No stack-smashing guard is imported.")
    if security["arc"] is False:
        add("medium", "no_arc", "No ARC", "Objective-C code without automatic reference counting: memory-management bugs are easier to introduce.")
    if security["encrypted"]:
        add("info", "encrypted", "Executable is FairPlay-encrypted", "cryptid is set: the code sections are encrypted (App Store download) and must be decrypted on a jailbroken device before they can be analysed.")
    counts = _counts(binary.get("indicators") or [])
    for category, text in (("jailbreak_check", "Jailbreak detection"), ("anti_debug", "Anti-debugging"), ("instrumentation", "Instrumentation / tweak detection"), ("simulator_check", "Simulator detection")):
        if counts.get(category):
            add("info", category, f"{text} present", f"{counts[category]} indicator(s) in the code; they have to be bypassed before a dynamic session on a jailbroken device.")
    pinning = binary.get("ssl_pinning") or {}
    if pinning.get("confidence") in ("high", "medium"):
        add("info", "tls_pinning", "TLS certificate pinning", f"{pinning['verdict']}: {', '.join(pinning.get('frameworks') or [])}")
    return sorted(findings, key=lambda finding: SEVERITY_ORDER[finding["severity"]])


def _distribution(provisioning: dict[str, Any], security: dict[str, Any]) -> str:
    """How the app was distributed: stated by an embedded profile, else inferred from the signature."""
    if provisioning.get("present"):
        return str(provisioning.get("distribution", ""))
    if not security:
        return ""
    if not security.get("signed"):
        return "unsigned"
    if security.get("ad_hoc"):
        return "ad hoc (re-signed or sideloaded)"
    return "app store (inferred: signed with a team identifier, no embedded profile)"


def _summary(result: dict[str, Any]) -> str:
    counts = {severity: sum(1 for finding in result.get("findings", []) if finding["severity"] == severity) for severity in ("high", "medium", "low")}
    text = f"{result.get('display_name') or result.get('name') or result.get('filename')}"
    if result.get("version"):
        text += f" {result['version']}"
    if result.get("bundle_id"):
        text += f" ({result['bundle_id']})"
    minimum = result.get("minimum_os")
    text += ": " + " ".join(part for part in (result.get("platform"), f"{minimum}+" if minimum else "") if part)
    if result.get("archs"):
        text += f", {', '.join(result['archs'])}"
    text += f"; {_signature_description(result)}"
    if result.get("distribution"):
        text += f"; {result['distribution']}"
    if counts["high"] or counts["medium"]:
        text += f". Findings: {counts['high']} high, {counts['medium']} medium"
    return text


def analyze_ipa(path: str) -> dict[str, Any]:
    """Static analysis of an IPA (or a zipped ``.app`` bundle)."""
    result: dict[str, Any] = {"kind": "ipa", "filename": os.path.basename(path), "errors": []}
    findings: list[dict[str, str]] = []

    def add(severity: str, code: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "code": code, "title": title, "detail": detail})

    assert_bounded_zip(path)
    with zipfile.ZipFile(path, "r") as archive:
        names = archive.namelist()
        known = set(names)
        root = _app_root(names)
        if not root:
            result["errors"].append("No app bundle found (expected Payload/<Name>.app/Info.plist).")
            result.update(findings=[], summary="Not an iOS app bundle")
            return result
        plist = _load_plist(_read(archive, root + "Info.plist"))
        executable_path = root + str(plist.get("CFBundleExecutable") or "")
        executable, whole = _whole_or_prefix(archive, executable_path, EXECUTABLE_MAX) if executable_path in known else (None, False)
        try:
            binary = analyze_macho_binary(executable, whole=bool(executable) and whole)
        except Exception as exc:  # a corrupted executable must not hide the rest of the package
            binary = {"is_macho": False, "error": f"executable could not be parsed ({type(exc).__name__})"}
        binary["path"], binary["size"] = executable_path, archive.getinfo(executable_path).file_size if executable_path in known else 0

        provisioning = _provisioning(_read(archive, root + "embedded.mobileprovision", 4 * MiB, ratio=10))
        frameworks = _frameworks(archive, names, root)
        extensions = _extensions(archive, names, root)
        manifests = [name for name in names if name.endswith("PrivacyInfo.xcprivacy")][:MAX_MANIFESTS]
        privacy = _privacy_manifest(_load_plist(_read(archive, root + "PrivacyInfo.xcprivacy")))
        transport = _transport_security(plist.get("NSAppTransportSecurity"))
        entitlements = binary.get("entitlements") or {}
        security = binary.get("security") or {}
        indicators = binary.get("indicators") or []
        counts = _counts(indicators)
        family = plist.get("UIDeviceFamily") if isinstance(plist.get("UIDeviceFamily"), list) else []

        # ---- findings ------------------------------------------------------------------------
        if binary.get("error"):
            add("high", "no_executable", "Main executable not readable", binary["error"])
        if transport["allows_arbitrary_loads"]:
            add("high", "ats_arbitrary_loads", "App Transport Security disabled", "NSAllowsArbitraryLoads lets the app send cleartext HTTP to any host.")
        if transport["allows_arbitrary_loads_in_web_content"]:
            add("medium", "ats_web_content", "ATS relaxed for web content", "NSAllowsArbitraryLoadsInWebContent disables ATS for WKWebView / UIWebView traffic.")
        if transport["allows_arbitrary_loads_for_media"]:
            add("low", "ats_media", "ATS relaxed for media", "NSAllowsArbitraryLoadsForMedia allows cleartext media downloads (AV Foundation).")
        for domain in transport["exception_domains"]:
            if domain["allows_insecure_http"] or domain["minimum_tls_version"] in ("TLSv1.0", "TLSv1.1"):
                add("medium", "ats_exception", "ATS exception for a domain", f"{domain['domain']}: insecure HTTP allowed" if domain["allows_insecure_http"] else f"{domain['domain']}: minimum TLS {domain['minimum_tls_version']}")
        if entitlements.get("get-task-allow"):
            add("high", "get_task_allow", "Debugger attach allowed", "The get-task-allow entitlement is signed into the executable: a debugger can attach to the app (development build).")
        if security and not security.get("signed"):
            add("high", "unsigned", "Not code-signed", "The executable carries no code signature.")
        elif security and security.get("ad_hoc"):
            add("medium", "ad_hoc", "Ad-hoc signature", "Signed without an Apple certificate, as enterprise re-signing and sideloading tools do; the signer cannot be attributed.")
        if provisioning.get("expired"):
            add("medium", "profile_expired", f"Provisioning profile expired ({provisioning.get('expires')})", "The app no longer installs unless re-signed.")
        if provisioning.get("distribution") == "enterprise":
            add("info", "enterprise", "Enterprise distribution", f"Provisioned by '{provisioning.get('team_name')}' for all devices: distributed outside the App Store.")
        if security.get("encrypted"):
            add("info", "encrypted", "Executable is FairPlay-encrypted", "cryptid is set: the code sections are encrypted (App Store download) and must be decrypted on a jailbroken device before they can be analysed.")
        if security:  # nothing is known about a binary that could not be read
            if not security.get("pie"):
                add("medium", "no_pie", "No PIE (ASLR)", "The main executable is not position independent, so its code loads at a fixed address.")
            if security.get("stack_canary") is False:
                add("medium", "no_stack_canary", "No stack canary", "No stack-smashing guard is imported.")
            if security.get("arc") is False:
                add("medium", "no_arc", "No ARC", "Objective-C code without automatic reference counting.")
        if any(indicator["title"] == "Deprecated UIWebView" for indicator in indicators):
            add("medium", "uiwebview", "UIWebView used", "UIWebView is deprecated and lets page JavaScript reach app objects; use WKWebView.")
        if "location" in (plist.get("UIBackgroundModes") or []) and isinstance(plist.get("UIBackgroundModes"), list):
            add("medium", "background_location", "Background location updates", "The location background mode lets the app track position while it is not in the foreground.")
        if binary.get("archs") and not any(arch == "arm64" for arch in binary["archs"]):
            add("info", "simulator_build", "Built for the simulator", f"Only {'/'.join(binary['archs'])} slice(s) found: this build does not run on devices.")
        if not manifests:
            add("info", "no_privacy_manifest", "No privacy manifest", "No PrivacyInfo.xcprivacy in the app or its frameworks (required on the App Store since spring 2024).")
        for category, text in (("jailbreak_check", "Jailbreak detection"), ("anti_debug", "Anti-debugging"), ("instrumentation", "Instrumentation / tweak detection"), ("simulator_check", "Simulator detection")):
            if counts.get(category):
                add("info", category, f"{text} present", f"{counts[category]} indicator(s) in the code.")
        pinning = binary.get("ssl_pinning") or {}
        pinning_frameworks = [framework["name"] for framework in frameworks if any(token in framework["name"].lower() for token in PINNING_FRAMEWORKS)]
        if pinning.get("confidence") in ("high", "medium") or pinning_frameworks:
            add("info", "tls_pinning", "TLS certificate pinning", "; ".join(filter(None, [pinning.get("verdict"), ", ".join(pinning_frameworks)])))

        result.update(
            {
                "bundle_root": root,
                "bundle_id": str(plist.get("CFBundleIdentifier", "")),
                "name": str(plist.get("CFBundleName") or plist.get("CFBundleExecutable") or ""),
                "display_name": str(plist.get("CFBundleDisplayName") or ""),
                "version": str(plist.get("CFBundleShortVersionString") or ""),
                "build": str(plist.get("CFBundleVersion") or ""),
                "minimum_os": str(plist.get("MinimumOSVersion") or binary.get("minimum_os") or ""),
                "sdk": str(plist.get("DTSDKName") or binary.get("sdk") or ""),
                "platform": binary.get("platform") or str(plist.get("DTPlatformName") or ""),
                "distribution": _distribution(provisioning, security),
                "device_family": [DEVICE_FAMILIES.get(number, f"unknown ({number})") for number in family if isinstance(number, int)],
                "archs": binary.get("archs", []),
                "executable": {key: binary.get(key) for key in ("path", "size", "uuid", "filetype", "slices", "truncated", "note")},
                "info_plist": {str(key): _plain(value) for key, value in list(plist.items())[:80]},
                "permissions": _permissions(plist),
                "background_modes": [str(mode) for mode in plist.get("UIBackgroundModes") or []] if isinstance(plist.get("UIBackgroundModes"), list) else [],
                "url_schemes": sorted({str(scheme) for entry in plist.get("CFBundleURLTypes") or [] if isinstance(entry, dict) for scheme in entry.get("CFBundleURLSchemes") or []}),
                "query_schemes": [str(scheme) for scheme in plist.get("LSApplicationQueriesSchemes") or []][:50] if isinstance(plist.get("LSApplicationQueriesSchemes"), list) else [],
                "document_types": len(plist.get("CFBundleDocumentTypes") or []) if isinstance(plist.get("CFBundleDocumentTypes"), list) else 0,
                "file_sharing": bool(plist.get("UIFileSharingEnabled") or plist.get("LSSupportsOpeningDocumentsInPlace")),
                "transport_security": transport,
                "entitlements": entitlements,
                "entitlements_source": binary.get("entitlements_source", ""),
                "provisioning": provisioning,
                "code_signature": binary.get("code_signature"),
                "security": security,
                "linked_libraries": binary.get("dylibs", []),
                "rpaths": binary.get("rpaths", []),
                "frameworks": frameworks,
                "extensions": extensions,
                "privacy": {"app": privacy, "manifests": manifests},
                "indicators": indicators,
                "ssl_pinning": {key: (binary.get("ssl_pinning") or {}).get(key) for key in ("verdict", "confidence", "frameworks", "summary")} if binary.get("ssl_pinning") else None,
                "urls": binary.get("urls", []),
                "imports": binary.get("imports", [])[:400],
                "exports": binary.get("exports", [])[:400],
                "members": ipa_members(archive),
            }
        )
    result["findings"] = sorted(findings, key=lambda finding: (SEVERITY_ORDER[finding["severity"]], finding["code"]))
    result["summary"] = _summary(result)
    return result


def analyze_ios(path: str) -> dict[str, Any]:
    """IPA (or zipped app bundle) when the file is one, otherwise the iOS Mach-O itself."""
    with open(path, "rb") as handle:
        magic = handle.read(4)
    if magic == b"PK\x03\x04":
        return analyze_ipa(path)
    return analyze_ios_binary(path)
