"""Cryptographic constant detection: which crypto algorithms a file embeds.

Identifies algorithms by their *structural constants* (lookup tables, round constants, initial
vectors, magic strings) and never by guessing from nearby strings. A constant match is hard
evidence: the bytes at that offset are mathematically tied to the algorithm family (AES S-box
bytes, SHA round words, the TEA golden-ratio delta, the ChaCha sigma constant).

Ported from Spectra's `crypto_detect` tool. Signature catalog and confidence rules are unchanged;
the file layer adds a byte budget, because SandAnalyze also handles multi-gigabyte dumps.
"""

from __future__ import annotations

import os
import struct
from typing import Any

from sandanalyze.binary_facts import MiB, binary_facts, map_offset

MAX_OCCURRENCES = 8
DEFAULT_MAX_MB = 256
MAX_MAX_MB = 1024


def _w32(word: int, label: str, value: int | None = None) -> list[dict[str, Any]]:
    """A 32-bit constant searched in both byte orders (endianness unknown).

    Both encodings carry the same ``value`` id so the analyzer counts them as ONE distinct
    constant: seeing a word in LE and BE is not corroboration.
    """
    value = word if value is None else value
    return [
        {"bytes": struct.pack("<I", word), "label": f"{label} (LE 0x{word:08x})", "value": value},
        {"bytes": struct.pack(">I", word), "label": f"{label} (BE 0x{word:08x})", "value": value},
    ]


def _w64(word: int, label: str) -> list[dict[str, Any]]:
    return [
        {"bytes": struct.pack("<Q", word), "label": f"{label} (LE 0x{word:016x})", "value": word},
        {"bytes": struct.pack(">Q", word), "label": f"{label} (BE 0x{word:016x})", "value": word},
    ]


# Every entry: name, category (cipher | hash | encoding), confidence for a single matched constant
# ("high" = full table / magic string, "medium" = single word), an optional upgrade
# (confidence, N) when N or more *distinct* constants of the family are present, a hint and the
# byte patterns to search.
CRYPTO_SIGNATURES: list[dict[str, Any]] = [
    {
        "name": "MD5",
        "category": "hash",
        "confidence": "medium",
        "hint": "MD5 K-table word: look for the 64-entry T[] table loop (sine-derived constants).",
        "patterns": _w32(0xD76AA478, "MD5 K[0]"),
    },
    {
        # 0x67452301 is h0/A of MD5 *and* h0 of SHA-1: the two share their initial word.
        "name": "MD5/SHA-1 init",
        "category": "hash",
        "confidence": "medium",
        "hint": "Shared MD5/SHA-1 initial word h0; check neighbouring init words to separate them.",
        "patterns": _w32(0x67452301, "MD5/SHA-1 init word"),
    },
    {
        "name": "SHA-1",
        "category": "hash",
        "confidence": "medium",
        "upgrade": ("high", 2),
        "hint": "SHA-1 round constants: a 20-round loop with 5-step rotations is the implementation.",
        "patterns": [
            *_w32(0x5A827999, "SHA-1 K1"),
            *_w32(0x6ED9EBA1, "SHA-1 K2"),
            *_w32(0x8F1BBCDC, "SHA-1 K3"),
            *_w32(0xCA62C1D6, "SHA-1 K4"),
        ],
    },
    {
        # 0x428a2f98 is also the high word of the SHA-512 K[0] quadword, so a SHA-512 table also
        # triggers this (medium) SHA-256 match.
        "name": "SHA-256",
        "category": "hash",
        "confidence": "medium",
        "upgrade": ("high", 2),
        "hint": "SHA-256 K-table / IV word: look for the 64-entry K table and message schedule.",
        "patterns": [
            *_w32(0x428A2F98, "SHA-256 K[0]"),
            *_w32(0x6A09E667, "SHA-256 IV h0"),
        ],
    },
    {
        "name": "SHA-512",
        "category": "hash",
        "confidence": "high",
        "hint": "Full 64-bit SHA-512 constants: an unambiguous SHA-512/384 table.",
        "patterns": [
            *_w64(0x428A2F98D728AE22, "SHA-512 K[0]"),
            *_w64(0x6A09E667F3BCC908, "SHA-512 IV h0"),
        ],
    },
    {
        "name": "CRC32",
        "category": "hash",
        "confidence": "medium",
        "hint": "CRC32 (reflected, zlib) polynomial word, often materialised as a 256-entry table.",
        "patterns": _w32(0xEDB88320, "CRC32 reflected polynomial"),
    },
    {
        "name": "CRC32C",
        "category": "hash",
        "confidence": "medium",
        "hint": "CRC32C (Castagnoli) polynomial, used by iSCSI/SSE4.2 code.",
        "patterns": _w32(0x82F63B78, "CRC32C reflected polynomial"),
    },
    {
        # Confidence lowered from Spectra's "medium": the four-byte pattern ends in two zero bytes
        # and turns up by chance in most files larger than about a megabyte.
        "name": "CRC-16-CCITT",
        "category": "hash",
        "confidence": "low",
        "hint": "CRC-16-CCITT polynomial word: a short (2-byte) pattern that also occurs by chance; trust it only with a CRC-16 loop at the offset.",
        "patterns": _w32(0x1021, "CRC-16-CCITT polynomial"),
    },
    {
        "name": "AES",
        "category": "cipher",
        "confidence": "high",
        "hint": "AES S-box tables: look for key schedule loops or AES-NI `aesenc` nearby.",
        "patterns": [
            {"bytes": bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"), "label": "AES S-box (first 16 bytes)"},
            {"bytes": bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"), "label": "AES inverse S-box (first 16 bytes)"},
        ],
    },
    {
        # Only the IP / FP permutation tables are used verbatim across DES implementations.
        "name": "DES",
        "category": "cipher",
        "confidence": "medium",
        "upgrade": ("high", 2),
        "hint": "DES permutation tables: an old-style table-driven DES implementation.",
        "patterns": [
            {"bytes": bytes.fromhex("3a322a221a120a02"), "label": "DES IP table start"},
            {"bytes": bytes.fromhex("2808301038184020"), "label": "DES FP (IP^-1) table start"},
        ],
    },
    {
        # 0x9e3779b9 (golden ratio) is also popular in non-crypto hashes (Knuth multiplicative,
        # xxHash): medium confidence alone. The byte-swapped delta shares the delta's value id (the
        # same constant stored byte-reversed, not independent corroboration). 0xc6ef3720 is
        # delta x 32 rounds (the classic TEA "sum" after the loop).
        "name": "TEA/XTEA",
        "category": "cipher",
        "confidence": "medium",
        "upgrade": ("high", 2),
        "hint": "TEA delta / sum constant: classic TEA/XTEA decrypt loops nearby.",
        "patterns": [
            *_w32(0x9E3779B9, "TEA delta (golden ratio)"),
            *_w32(0xB979379E, "TEA delta byte-swapped", value=0x9E3779B9),
            *_w32(0xC6EF3720, "TEA sum (delta x 32)"),
        ],
    },
    {
        "name": "ChaCha/Salsa",
        "category": "cipher",
        "confidence": "high",
        "hint": "ChaCha/Salsa sigma constant: a 20-round quarter-function stream cipher.",
        "patterns": [{"bytes": b"expand 32-byte k", "label": "ChaCha/Salsa sigma string"}],
    },
    {
        # 0x243f6a88 = first digits of pi: the Blowfish P-array seed, but also reused by other
        # pi-derived constants.
        "name": "Blowfish",
        "category": "cipher",
        "confidence": "medium",
        "hint": "Blowfish P-array word (pi digits): ambiguous, also seen in other pi-derived tables.",
        "patterns": _w32(0x243F6A88, "Blowfish P[0] / pi digits"),
    },
    {
        "name": "Base64",
        "category": "encoding",
        "confidence": "high",
        "hint": "Base64 standard alphabet: look for an encode/decode index loop using it.",
        "patterns": [{"bytes": b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "label": "Base64 standard alphabet"}],
    },
    {
        "name": "Base64 (URL-safe)",
        "category": "encoding",
        "confidence": "high",
        "hint": "URL-safe Base64 alphabet ('-_' tail): token / URL-safe encoding.",
        "patterns": [{"bytes": b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", "label": "Base64 URL-safe alphabet"}],
    },
    {
        "name": "Base64 (UTF-16LE)",
        "category": "encoding",
        "confidence": "high",
        "hint": "Base64 alphabet stored as UTF-16LE: common in Windows binaries.",
        "patterns": [
            {
                "bytes": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".encode("utf-16-le"),
                "label": "Base64 standard alphabet (UTF-16LE)",
            }
        ],
    },
    # Deliberately omitted: RC4 (stateless, no structural constant) and AES Rcon (a single small
    # table, weak signal next to the S-box entries).
]


def _find_all(data: bytes, needle: bytes, cap: int = MAX_OCCURRENCES) -> list[int]:
    offsets: list[int] = []
    start = 0
    while len(offsets) < cap:
        index = data.find(needle, start)
        if index < 0:
            break
        offsets.append(index)
        start = index + 1
    return offsets


def analyze_crypto_constants(data: bytes, sections: list[dict[str, Any]] | None = None, base_offset: int = 0) -> dict[str, Any]:
    """Scan raw bytes for embedded cryptographic constants.

    Returns ``detected`` (one entry per occurrence with file offset and, when `sections` is given,
    virtual address and section), ``algorithms`` (one entry per family with confidence and hint)
    and a one-line ``summary``. The same constant repeated many times is deduped and every
    algorithm lists at most ``MAX_OCCURRENCES`` hits.
    """
    detected: list[dict[str, Any]] = []
    algorithms: list[dict[str, Any]] = []

    for signature in CRYPTO_SIGNATURES:
        matches: dict[int, str] = {}
        distinct: set[Any] = set()
        for pattern in signature["patterns"]:
            found = _find_all(data, pattern["bytes"])
            if found:
                distinct.add(pattern.get("value", pattern["bytes"]))
            for offset in found:
                matches.setdefault(offset, pattern["label"])
        if not matches:
            continue

        confidence = signature["confidence"]
        upgrade = signature.get("upgrade")
        if upgrade and len(distinct) >= upgrade[1]:
            confidence = upgrade[0]

        occurrences: list[dict[str, Any]] = []
        for offset in sorted(matches)[:MAX_OCCURRENCES]:
            vaddr, section = map_offset(sections or [], offset + base_offset)
            occurrence: dict[str, Any] = {"file_offset": offset + base_offset, "constant": matches[offset]}
            if vaddr is not None:
                occurrence.update({"vaddr": vaddr, "section": section})
            occurrences.append(occurrence)
            entry = {"name": signature["name"], "category": signature["category"], "confidence": confidence, **occurrence}
            detected.append(entry)

        algorithms.append(
            {
                "name": signature["name"],
                "category": signature["category"],
                "confidence": confidence,
                "hint": signature["hint"],
                "constants_matched": sorted({matches[offset] for offset in matches}),
                "occurrences": occurrences,
            }
        )

    if algorithms:
        summary = ", ".join(f"{algo['name']} ({algo['confidence']})" for algo in algorithms)
        summary = f"{len(algorithms)} algorithm(s) detected: {summary}"
    else:
        summary = "No cryptographic constants detected"

    return {
        "detected": detected,
        "algorithms": algorithms,
        "summary": summary,
        "note": "A constant proves the algorithm is present in the file, not that it is used. Table-less implementations (AES-NI, bitsliced DES, computed CRC) carry no searchable constant; RC4 has none.",
    }


def detect_crypto_constants(path: str, max_mb: int = DEFAULT_MAX_MB) -> dict[str, Any]:
    """`analyze_crypto_constants` over the first `max_mb` MiB of a file."""
    budget = max(1, min(MAX_MAX_MB, int(max_mb))) * MiB
    facts = binary_facts(path, max_mb=max_mb)
    data = facts["data"][:budget]
    truncated = facts["size"] > len(data)
    result = analyze_crypto_constants(data, facts["sections"] if facts["parsed"] else [])
    result.update(
        {
            "filename": os.path.basename(path),
            "format": facts["format"],
            "bytes_scanned": len(data),
            "file_size": facts["size"],
            "truncated": truncated,
        }
    )
    if truncated:
        result["note"] += f" Only the first {len(data) // MiB} MiB were scanned; raise max_mb to scan further."
    return result
