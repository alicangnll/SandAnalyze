"""Statically-linked library version fingerprinting.

Recovers "what is compiled into this binary?" from version banners and build markers:
OpenSSL/BoringSSL/LibreSSL, zlib, libcurl, sqlite, Boost, Qt, Go and friends. Statically linked
libraries leave no imports to match, but they almost always keep their version banners, so the
exact version can be pinned and checked against known CVEs.

Ported from Spectra's `fingerprint_libs` tool (pattern catalog unchanged).
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable

from sandanalyze.binary_facts import binary_facts, iter_strings

# (library, compiled regex, reporting note). Every regex exposes the version in group 1 and is
# specific enough to survive concatenation with surrounding string data.
LIBRARY_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("OpenSSL", re.compile(r"OpenSSL\s+(\d+\.\d+\.\d+[a-z]?(?:[-+][\w.]+)?)"), ""),
    ("LibreSSL", re.compile(r"LibreSSL\s+(\d+\.\d+(?:\.\d+)?)"), "OpenBSD fork"),
    ("BoringSSL", re.compile(r"BoringSSL\s+(\d+)"), "Google fork: the version is a date stamp"),
    ("mbedTLS", re.compile(r"mbed[\s_-]?TLS\s+(\d+\.\d+\.\d+)"), ""),
    ("wolfSSL", re.compile(r"wolfSSL\s+(\d+\.\d+\.\d+)"), ""),
    ("GnuTLS", re.compile(r"[Gg]nu[Tt][Ll][Ss]\s+(\d+\.\d+\.\d+)"), ""),
    ("libcurl", re.compile(r"libcurl/(\d+\.\d+\.\d+)"), ""),
    ("libssh2", re.compile(r"libssh2[\s_-]?(\d+\.\d+(?:\.\d+)?)"), ""),
    ("nghttp2", re.compile(r"nghttp2/(\d+\.\d+\.\d+)"), ""),
    ("libxml2", re.compile(r"libxml\s+(\d+\.\d+(?:\.\d+)?)"), ""),
    ("expat", re.compile(r"[Ee]xpat[\s_]?(\d+\.\d+(?:\.\d+)?)"), ""),
    ("SQLite", re.compile(r"SQLite\s+(\d+\.\d+(?:\.\d+)?)"), ""),
    ("zlib", re.compile(r"(?:deflate|inflate)\s+(\d+\.\d+(?:\.\d+)?)"), "the banner is 'deflate/inflate <version>'"),
    ("Lua", re.compile(r"^Lua\s+(\d+\.\d+(?:\.\d+)?)"), ""),
    ("libpng", re.compile(r"libpng\s+version\s+(\d+\.\d+\.\d+)"), ""),
    ("FreeType", re.compile(r"FreeType\s+(\d+\.\d+\.\d+)"), ""),
    ("libjpeg-turbo", re.compile(r"libjpeg-turbo[,\s]+version\s+(\d+\.\d+(?:\.\d+)?)"), ""),
    ("Boost", re.compile(r"boost[_/](\d+_\d+(?:_\d+)?)"), "build-path marker with underscores"),
    ("Qt", re.compile(r"^Qt\s+(\d+\.\d+\.\d+)"), ""),
    ("libuv", re.compile(r"libuv/(\d+\.\d+\.\d+)"), ""),
    ("Go", re.compile(r"\bgo(1\.\d+(?:\.\d+)?)"), "Go runtime / toolchain"),
]

# Presence-only markers: the library is embedded but no version banner was found.
PRESENCE_MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("BoringSSL", re.compile(r"BoringSSL", re.IGNORECASE)),
    ("wolfSSL", re.compile(r"wolfSSL", re.IGNORECASE)),
    ("mbedTLS", re.compile(r"mbed_?tls", re.IGNORECASE)),
]

MAX_EVIDENCE = 80
MAX_EVIDENCE_PER_LIB = 5
DEFAULT_MAX_MB = 64


def fingerprint_libraries(strings: Iterable[str]) -> dict[str, Any]:
    """Match library version banners in `strings`.

    Returns ``libraries`` (library, version, evidence strings, count), ``presence_only``
    (libraries whose marker is present without a version) and ``total``.
    """
    found: dict[tuple[str, str], int] = {}
    evidence: dict[tuple[str, str], list[str]] = {}
    notes: dict[str, str] = {}
    present: set[str] = set()
    for string in strings:
        for library, pattern, note in LIBRARY_PATTERNS:
            match = pattern.search(string)
            if not match:
                continue
            if note:
                notes[library] = note
            key = (library, match.group(1))
            if len(evidence.setdefault(key, [])) < MAX_EVIDENCE_PER_LIB:
                evidence[key].append(string[:MAX_EVIDENCE])
            found[key] = found.get(key, 0) + 1
        for library, marker in PRESENCE_MARKERS:
            if marker.search(string):
                present.add(library)

    libraries = [
        {
            "library": library,
            "version": version,
            "evidence": evidence[(library, version)],
            "count": count,
            "note": notes.get(library, ""),
        }
        for (library, version), count in sorted(found.items())
    ]
    seen = {entry["library"] for entry in libraries}
    return {
        "libraries": libraries,
        "presence_only": sorted(present - seen),
        "total": len(libraries),
    }


def fingerprint_libraries_in_file(path: str, max_mb: int = DEFAULT_MAX_MB) -> dict[str, Any]:
    """`fingerprint_libraries` over the ASCII and UTF-16LE strings of a file."""
    facts = binary_facts(path, max_mb=max_mb)
    values = [value for _offset, value in iter_strings(facts["data"])]
    result = fingerprint_libraries(values)
    result.update(
        {
            "filename": os.path.basename(path),
            "format": facts["format"],
            "strings_scanned": len(values),
            "truncated": facts["truncated"],
        }
    )
    banners = ", ".join(f"{entry['library']} {entry['version']}" for entry in result["libraries"])
    if presence := result["presence_only"]:
        banners += (", " if banners else "") + presence + " (no version)"
    result["summary"] = f"Embedded libraries: {banners}" if banners else "No library version banners found"
    result["note"] = (
        "Each version is pinned by its own banner; check that exact version against known CVEs."
        if result["libraries"]
        else "The binary uses only system shared libraries (check the imports) or the banners were stripped."
    )
    return result
