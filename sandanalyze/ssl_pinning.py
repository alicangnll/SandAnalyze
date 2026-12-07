"""SSL certificate pinning detection.

Detects pinning through the structure of the binary and never through source-level framework
patterns matched against text alone:

* verification entry points among the imports, with the functions that call them,
* trust-manager / pinning logic defined inside the binary (JNI exports, bundled libraries,
  DEX method names),
* embedded pin material: OkHttp ``sha256/`` pins, PEM certificates, HPKP ``pin-sha256`` lists.

Every finding is backed by an address or a file offset, and the verdict carries a confidence.

Ported from Spectra's `ssl_pinning` tool: catalogs, the verdict function and the interception
notes are unchanged; where Spectra asks IDA or Binary Ninja for symbols and callers, this module
reads them from the file itself (`sandanalyze.binary_facts`).
"""

from __future__ import annotations

import os
import re
from typing import Any

from sandanalyze.binary_facts import android_identifier_strings, api_callers, binary_facts, iter_strings, map_offset, parse_binary

DEFAULT_MAX_MB = 64

# Framework -> language, source-level patterns (context only), interception notes, severity.
SSL_PINNING_PATTERNS: dict[str, dict[str, Any]] = {
    "okhttp": {
        "language": "android",
        "patterns": [r"certificatePinner"],
        "bypass": ["Hook OkHttpClient.Builder", "Modify certificatePinner to return empty", "Use Frida: sslpinnerfrida"],
        "severity": "medium",
    },
    "network_security_config": {
        "language": "android",
        "patterns": [r"network_security_config"],
        "bypass": ['Modify network_security_config.xml', 'Add <base-config cleartextTrafficPermitted="true">', "Disable certificate validation"],
        "severity": "low",
    },
    "trust_manager": {
        "language": "android",
        "patterns": [r"checkServerTrusted"],
        "bypass": [
            "Hook X509TrustManager.checkServerTrusted",
            "Return empty array for getAcceptedIssuers",
            "Implement custom TrustManager that accepts all",
        ],
        "severity": "high",
    },
    "sectrust": {
        "language": "ios",
        "patterns": [r"SecTrustSetAnchorCertificates"],
        "bypass": ["Hook SecTrustEvaluateWithError to return true", "Hook SecTrustSetAnchorCertificates to a no-op", "Use Frida: SSL-Kill-Swift / ios-ssl-kill-switch"],
        "severity": "high",
    },
    "ns_url_session": {
        "language": "ios",
        "patterns": [r"didReceiveChallenge"],
        "bypass": [
            "Hook NSURLSessionDelegate",
            "Implement URLAuthenticationChallenge sender to use credential=None",
            "Use Frida: ios-ssl-kill-switch",
            "Use objection: ios sslpinning disable",
        ],
        "severity": "medium",
    },
    "curl": {
        "language": "cpp",
        "patterns": [r"CURLOPT_SSL_VERIFYPEER"],
        "bypass": ["Patch CURLOPT_SSL_VERIFYPEER to 0", "Patch CURLOPT_SSL_VERIFYHOST to 0", "Hook libcurl SSL verification"],
        "severity": "low",
    },
    "openssl": {
        "language": "cpp",
        "patterns": [r"SSL_CTX_set_verify"],
        "bypass": [
            "Hook SSL_CTX_set_verify with SSL_VERIFY_NONE",
            "Hook X509_verify_cert to always return 1",
            "Hook BoringSSL SSL_CTX_set_custom_verify callback to ssl_verify_ok",
            "Use LD_PRELOAD with custom libssl",
        ],
        "severity": "high",
    },
    "winhttp": {
        "language": "windows",
        "patterns": [r"WinHttpSetOption"],
        "bypass": ["Hook WinHttpSetOption", "Clear SECURITY_FLAG_STRICT flags", "Patch certificate validation in winhttp"],
        "severity": "medium",
    },
    "schannel": {
        "language": "windows",
        "patterns": [r"CertVerifyCertificateChainPolicy"],
        "bypass": ["Hook CertVerifyCertificateChainPolicy", "Always return CERT_E_UNTRUSTEDROOT or success", "Patch schannel.dll"],
        "severity": "high",
    },
}

# Imports through which the binary drives TLS verification itself, mapped to the framework
# bucket of the catalog above.
VERIFY_IMPORTS: dict[str, tuple[str, ...]] = {
    # OpenSSL / BoringSSL / LibreSSL share these entry points.
    "openssl": (
        "SSL_CTX_set_verify",
        "SSL_set_verify",
        "SSL_CTX_set_custom_verify",
        "SSL_get_verify_result",
        "X509_check_host",
        "X509_check_purpose",
        "SSL_set_custom_verify",
    ),
    "sectrust": (
        "SecTrustSetAnchorCertificates",
        "SecTrustEvaluate",
        "SecTrustEvaluateWithError",
        "SecTrustSetAnchorCertificatesOnly",
    ),
    "schannel": (
        "CertVerifyCertificateChainPolicy",
        "CertGetCertificateChain",
        "WinVerifyTrust",
    ),
    "winhttp": ("WinHttpSetOption",),
    "curl": ("curl_easy_setopt",),
}

# Verification imports that indicate pinning-style logic (custom callbacks / anchor pinning),
# not just default TLS usage.
PINNING_SPECIFIC_SYMBOLS = frozenset(
    {
        "SSL_CTX_set_verify",
        "SSL_set_verify",
        "SSL_CTX_set_custom_verify",
        "SSL_set_custom_verify",
        "X509_check_host",
        "SecTrustSetAnchorCertificates",
        "SecTrustSetAnchorCertificatesOnly",
        "CertVerifyCertificateChainPolicy",
        "WinHttpSetOption",
    }
)

# Trust-manager / pinning logic implemented *inside* the binary (JNI exports, bundled pinning
# libraries, DEX method names).
NATIVE_TRUST_SYMBOLS: tuple[str, ...] = (
    "checkservertrusted",
    "checkclienttrusted",
    "getacceptedissuers",
    "x509trustmanager",
    "trustmanagerimpl",
    "trustmanagerextensions",
    "sslpinning",
    "certificatepinner",
    "okhostnameverify",
    "hostnameverify",
    "certpin",
    "verifypin",
    "pincertificate",
    "pinnedpublickey",
)

# Embedded pin material: the string shapes in which pinned certificates and key hashes ship.
_OKHTTP_PIN_PREFIXES = ("sha256/", "sha1/")  # CertificatePinner.pin(...) format
_PEM_MARKER = "BEGIN CERTIFICATE"
_HPKP_PREFIX = "pin-sha256"  # HPKP header-style pin list
_HEX_PIN_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")  # raw sha1 / sha256 key hash

# Low-weight TLS strings, used only for corroboration.
SSL_STRING_KEYWORDS = (
    "ssl",
    "tls",
    "x509",
    "certificate",
    "trustmanager",
    "certificatepinner",
    "networksecurityconfig",
    "network_security_config",
)


def classify_pin_string(value: str) -> dict[str, str] | None:
    """Classify a string as embedded pin material, or None when it is irrelevant."""
    text = value.strip()
    if not text or len(text) > 4096:
        return None

    if text.startswith(_OKHTTP_PIN_PREFIXES) and re.fullmatch(r"[A-Za-z0-9+/]{32,44}={0,2}", text.split("/", 1)[1]):
        return {"kind": "pin_material", "detail": "OkHttp CertificatePinner pin", "framework": "okhttp"}

    if _PEM_MARKER in text:
        return {"kind": "pin_material", "detail": "embedded PEM certificate", "framework": ""}

    if _HPKP_PREFIX in text.lower():
        return {"kind": "pin_material", "detail": "HPKP pin list (pin-sha256)", "framework": ""}

    if _HEX_PIN_RE.fullmatch(text.lower()):
        return {"kind": "possible_pin", "detail": "40/64-hex string (possible pinned key hash)", "framework": ""}

    return None


def match_verify_import(symbol: str) -> str | None:
    """The framework bucket of a verification-related import, or None."""
    # Mach-O prefixes C symbols with "_"; ELF versions use "@" / "$" suffixes.
    stripped = symbol.split("@")[0].split("$")[0].lstrip("_")
    for framework, names in VERIFY_IMPORTS.items():
        for base in names:
            if stripped == base or stripped.startswith(base + "@") or stripped.startswith(base + "$"):
                return framework
    return None


def base_symbol(symbol: str) -> str:
    """A symbol normalized to its unversioned, un-prefixed base name."""
    return symbol.split("@")[0].split("$")[0].lstrip("_")


def is_native_trust_symbol(name: str) -> bool:
    lowered = name.lower()
    return any(token in lowered for token in NATIVE_TRUST_SYMBOLS)


def analyze_pinning_facts(
    imports: list[dict[str, Any]],
    defined_names: list[dict[str, Any]],
    strings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Derive an SSL-pinning verdict from structural facts.

    ``imports``: ``[{"address", "symbol", "callers": [{"address", "name"}]}]``;
    ``defined_names``: ``[{"address", "name"}]``; ``strings``: ``[{"address", "value"}]``.
    Returns a verdict with confidence, the evidence, and hook / patch targets.
    """
    findings: list[dict[str, Any]] = []
    frameworks: list[str] = []
    hook_targets: list[dict[str, Any]] = []
    seen_targets: set[int | str] = set()

    def add_framework(name: str) -> None:
        if name and name not in frameworks:
            frameworks.append(name)

    def add_hook_target(address: int | str | None, name: str, reason: str) -> None:
        key = name if isinstance(address, str) or address is None else address
        if key in seen_targets:
            return
        seen_targets.add(key)
        hook_targets.append({"address": address, "name": name, "reason": reason})

    # 1. Imported verification entry points and their in-binary callers.
    weak_verify_present = False
    strong_verify_with_caller = False
    curl_import_present = False
    for entry in imports:
        symbol = entry.get("symbol", "")
        framework = match_verify_import(symbol)
        if framework is None:
            continue

        callers = entry.get("callers", [])
        pinning_specific = base_symbol(symbol) in PINNING_SPECIFIC_SYMBOLS
        if callers:
            if pinning_specific:
                strong_verify_with_caller = True
            else:
                weak_verify_present = True
        elif pinning_specific:
            weak_verify_present = True

        if framework == "curl":
            curl_import_present = True
            if not callers:
                # curl_easy_setopt alone is ordinary HTTP usage: only keep it when TLS strings
                # corroborate it (below).
                continue

        add_framework(framework)
        findings.append(
            {"kind": "verify_import", "framework": framework, "symbol": symbol, "address": entry.get("address"), "callers": callers, "pinning_specific": pinning_specific}
        )
        for caller in callers:
            add_hook_target(caller.get("address"), caller.get("name", ""), f"calls {symbol}")

    # 2. Trust-manager / pinning logic defined inside this binary.
    for entry in defined_names:
        name = entry.get("name", "")
        if not name:
            continue
        if is_native_trust_symbol(name):
            add_framework("trust_manager")
            findings.append({"kind": "native_trust_symbol", "framework": "trust_manager", "symbol": name, "address": entry.get("address")})
            add_hook_target(entry.get("address"), name, "trust-manager implementation in binary")

    # 3. Embedded pin material and TLS-adjacent strings.
    pin_material_found = False
    possible_pin_found = False
    network_config_found = False
    ssl_strings: list[dict[str, Any]] = []
    for entry in strings:
        value = entry.get("value", "")
        lowered = value.lower()
        classified = classify_pin_string(value)
        if classified is not None:
            if classified["kind"] == "pin_material":
                pin_material_found = True
            else:
                possible_pin_found = True
            add_framework(classified["framework"])
            findings.append({"kind": classified["kind"], "detail": classified["detail"], "value": value[:100], "address": entry.get("address")})
        else:
            if "network_security_config" in lowered:
                network_config_found = True
            if any(keyword in lowered for keyword in SSL_STRING_KEYWORDS):
                ssl_strings.append({"value": value[:100], "address": entry.get("address")})

    # A bare curl import counts only when TLS strings corroborate it.
    if curl_import_present and ssl_strings:
        add_framework("curl")
    if network_config_found:
        add_framework("network_security_config")

    # 4. Verdict.
    if pin_material_found or any(f["kind"] == "native_trust_symbol" for f in findings) or strong_verify_with_caller:
        confidence = "high"
        detected = True
    elif weak_verify_present or possible_pin_found:
        confidence = "medium"
        detected = True
    elif frameworks:
        confidence = "low"
        detected = bool(ssl_strings)
    else:
        confidence = "none"
        detected = False

    return {
        "detected": detected,
        "confidence": confidence,
        "frameworks": frameworks,
        "findings": findings,
        "hook_targets": hook_targets[:15],
        "strings": ssl_strings[:20],
        "functions": [f for f in findings if f["kind"] in ("verify_import", "native_trust_symbol")],
    }


def interception_techniques(frameworks: list[str]) -> dict[str, list[dict[str, str]]]:
    """The catalog's interception notes for the detected frameworks, grouped by method."""
    techniques: dict[str, list[dict[str, str]]] = {"frida": [], "objection": [], "patch": [], "config": [], "hook": []}
    for framework in frameworks:
        info = SSL_PINNING_PATTERNS.get(framework, {})
        language = info.get("language", "unknown")
        for bypass in info.get("bypass", []):
            lowered = bypass.lower()
            if "frida" in lowered:
                bucket = "frida"
            elif "objection" in lowered:
                bucket = "objection"
            elif "hook" in lowered:
                bucket = "hook"
            elif "modify" in lowered or "patch" in lowered:
                bucket = "patch"
            elif "config" in lowered or "xml" in lowered:
                bucket = "config"
            else:
                continue
            techniques[bucket].append({"framework": framework, "language": language, "technique": bypass})
    return techniques


def _detect(facts: dict[str, Any], data: bytes, android_app: bool, callers: dict[str, list[dict[str, Any]]], resolve_callers: bool, filename: str) -> dict[str, Any]:
    sections = facts["sections"]
    imports = [
        {"symbol": symbol, "callers": [{"address": c.get("address"), "name": c.get("function", "")} for c in callers.get(symbol, [])[:5]]}
        for symbol in facts["imports"]
        if match_verify_import(symbol)
    ]
    defined_names = [{"address": None, "name": name} for name in facts["exports"]]
    if android_app:
        defined_names += [{"address": None, "name": name} for name in android_identifier_strings(data)]

    strings = []
    for offset, value in iter_strings(data):
        if any(keyword in value.lower() for keyword in SSL_STRING_KEYWORDS) or classify_pin_string(value) is not None:
            vaddr, _section = map_offset(sections, offset)
            strings.append({"address": vaddr if vaddr is not None else offset, "file_offset": offset, "value": value})

    result = analyze_pinning_facts(imports, defined_names, strings)
    confidence = result["confidence"]
    result["verdict"] = (
        "Pinning likely" if confidence == "high"
        else "Pinning possible: verify the evidence" if confidence == "medium"
        else "Weak evidence: a verification framework is present, pinning is not shown" if confidence == "low"
        else "No pinning evidence"
    )
    result["interception"] = interception_techniques(result["frameworks"]) if result["frameworks"] else {}
    result["summary"] = f"{result['verdict']} [{confidence} confidence]" + (f": {', '.join(result['frameworks'])}" if result["frameworks"] else "")
    result.update({"filename": filename, "format": facts["format"], "native_libraries": facts.get("native_libraries", []), "truncated": bool(facts.get("truncated"))})
    result["note"] = (
        "Static evidence: an imported verification entry point shows the binary can drive TLS verification, not that pinning is active at runtime."
        + ("" if resolve_callers else " The functions that call an import are resolved for PE files only.")
    )
    return result


def detect_ssl_pinning(path: str, with_callers: bool = True, max_mb: int = DEFAULT_MAX_MB) -> dict[str, Any]:
    """`analyze_pinning_facts` over a PE, ELF, Mach-O, APK or DEX file."""
    facts = binary_facts(path, max_mb=max_mb)
    resolve_callers = with_callers and facts["format"] == "pe"
    return _detect(facts, facts["data"], facts["android_app"], api_callers(path) if resolve_callers else {}, resolve_callers, os.path.basename(path))


def detect_ssl_pinning_in_bytes(data: bytes, android_app: bool = False) -> dict[str, Any]:
    """The same analysis for bytes that are not a file of their own, such as an archive member."""
    return _detect(parse_binary(data), data, android_app, {}, False, "")
