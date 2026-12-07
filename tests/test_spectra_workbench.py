"""Tests for the workbench side of the analyzers ported from Spectra.

The analyzers themselves are covered by `test_spectra_tools.py`. These tests cover what the
analyst sees: the cached REST endpoint behind each inspector view, the capability map of a sandbox
job, the ATT&CK section and STIX `attack-pattern` objects in the exported case report, and that the
frontend's view containers match the tree and tab markup.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
import uuid
import zipfile
from unittest import mock

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from auth_helpers import admin_client  # noqa: E402
from sandanalyze import mcp_server  # noqa: E402
from sandanalyze.engine import SandboxJob  # noqa: E402
from sandanalyze.report_exporter import collect_deep_findings, export_html_report, export_stix21_bundle  # noqa: E402
from test_spectra_tools import AES_SBOX, build_elf  # noqa: E402

ANALYSES = ("capabilities", "dangerous_calls", "crypto", "libraries", "pinning")

# A native executable whose imports, constants and strings every analyzer can see.
NATIVE = (
    build_elf(undefined=("socket", "connect", "system", "read", "strcpy", "puts"), defined=("main",))
    + b"\x00" * 16
    + AES_SBOX
    + b"\x00OpenSSL 1.0.2k 26 Jan 2017\x00https://updates.example.org/config\x00"
)


def _upload(testcase: unittest.TestCase, content: bytes, name: str | None = None) -> str:
    name = name or f"_unit_deep_{uuid.uuid4().hex[:8]}.bin"
    target = os.path.join(web_app.manager.uploads_dir, name)
    with open(target, "wb") as handle:
        handle.write(content)
    testcase.addCleanup(lambda: os.path.exists(target) and os.remove(target))
    return name


def _write_report(testcase: unittest.TestCase, apis: list[str]) -> str:
    holder = tempfile.TemporaryDirectory()
    testcase.addCleanup(holder.cleanup)
    report_path = os.path.join(holder.name, "report.json")
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump({"apis": [{"api": api} for api in apis]}, handle)
    job_id = f"unit_{uuid.uuid4().hex[:8]}"
    web_app.manager._jobs[job_id] = SandboxJob(id=job_id, engine="reverseeasy", mode="reverseeasy_pe", target="t", debugger="none", report_path=report_path)
    testcase.addCleanup(web_app.manager._jobs.pop, job_id, None)
    return job_id


INSPECTION = {"hashes": {"sha256": "ab" * 32, "md5": "cd" * 16}, "size": 10, "format": "PE (EXE)", "arch": "x86_64", "bits": 64}
TECHNIQUE = {"id": "T1055", "name": "Process Injection", "categories": ["process_injection"]}
DEEP = {
    "capabilities": {
        "summary": "1 capability: process injection (critical: WriteProcessMemory). ATT&CK: T1055 Process Injection",
        "techniques": [TECHNIQUE, dict(TECHNIQUE), {"id": "T1; drop", "name": "bogus", "categories": []}],
        "capabilities": [{"category": "process_injection", "severity": "critical", "apis": [{"api": "WriteProcessMemory", "count": 1, "callers": [], "severity": "critical", "description": "<b>Writes</b> to remote process memory"}]}],
        "anti_debug_apis": [{"api": "IsDebuggerPresent", "count": 1, "callers": [], "severity": "high", "category": "windows_api", "description": "Checks if debugger is present"}],
        "anti_debug_instructions": {"scanned": True, "bytes_scanned": 4096, "truncated": False, "hits": {"rdtsc": {"count": 2, "addresses": ["0x401000", "0x401200"], "severity": "medium", "description": "Timing check"}}, "note": "Linear disassembly."},
    },
    "crypto": {"algorithms": [{"name": "AES", "category": "cipher", "confidence": "high", "constants_matched": ["AES S-box"]}]},
    "libraries": {"libraries": [{"library": "OpenSSL", "version": "1.0.2k", "evidence": ["OpenSSL 1.0.2k"], "note": ""}]},
}



class TestDeepAnalysisEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        self.client = admin_client()

    def test_anonymous_callers_are_refused(self) -> None:
        self.assertEqual(web_app.app.test_client().get("/api/inspect/x.bin/deep/crypto").status_code, 401)

    def test_unknown_analysis_and_missing_sample(self) -> None:
        unknown = self.client.get("/api/inspect/whatever/deep/nothing").get_json()
        self.assertEqual(sorted(unknown["available"]), sorted(ANALYSES))
        self.assertIn("Unknown analysis", unknown["error"])
        self.assertEqual(self.client.get("/api/inspect/missing.bin/deep/crypto").status_code, 404)

    def test_every_analysis_answers_for_a_native_executable(self) -> None:
        name = _upload(self, NATIVE)
        results = {analysis: self.client.get(f"/api/inspect/{name}/deep/{analysis}").get_json() for analysis in ANALYSES}
        self.assertEqual([c["category"] for c in results["capabilities"]["capabilities"]], ["network"])
        self.assertEqual([t["id"] for t in results["capabilities"]["techniques"]], ["T1071"])
        self.assertEqual([t["name"] for t in results["capabilities"]["techniques"]], ["Application Layer Protocol"])
        self.assertEqual([sink["api"] for sink in results["dangerous_calls"]["sinks"]], ["system", "strcpy"])
        self.assertEqual([source["api"] for source in results["dangerous_calls"]["sources"]], ["socket", "read"])
        self.assertEqual([(a["name"], a["confidence"]) for a in results["crypto"]["algorithms"]], [("AES", "high")])
        self.assertEqual([(l["library"], l["version"]) for l in results["libraries"]["libraries"]], [("OpenSSL", "1.0.2k")])
        self.assertIn("verdict", results["pinning"])
        self.assertIn("confidence", results["pinning"])

    def test_results_are_cached_until_the_file_changes(self) -> None:
        name = _upload(self, NATIVE)
        import sandanalyze.crypto_detect

        with mock.patch("sandanalyze.crypto_detect.detect_crypto_constants", wraps=sandanalyze.crypto_detect.detect_crypto_constants) as spy:
            self.assertEqual(self.client.get(f"/api/inspect/{name}/deep/crypto").status_code, 200)
            self.assertEqual(self.client.get(f"/api/inspect/{name}/deep/crypto").status_code, 200)
            self.assertEqual(spy.call_count, 1)
            with open(os.path.join(web_app.manager.uploads_dir, name), "ab") as handle:
                handle.write(b"\x00")
            self.client.get(f"/api/inspect/{name}/deep/crypto")
            self.assertEqual(spy.call_count, 2)


class TestJobCapabilities(unittest.TestCase):
    def test_observed_apis_are_mapped_and_a_missing_report_is_not_found(self) -> None:
        job_id = _write_report(self, ["VirtualProtect", "VirtualProtect", "IsDebuggerPresent", "HeapCreate"])
        self.assertEqual(web_app.app.test_client().get(f"/api/jobs/{job_id}/capabilities").status_code, 401)
        view = admin_client().get(f"/api/jobs/{job_id}/capabilities").get_json()
        self.assertEqual([c["category"] for c in view["capabilities"]], ["memory_manipulation"])
        self.assertEqual(view["capabilities"][0]["apis"][0]["count"], 2)
        self.assertEqual([a["api"] for a in view["anti_debug_apis"]], ["IsDebuggerPresent"])
        self.assertEqual(view["observed_apis"], 3)  # HeapCreate is not catalogued
        self.assertEqual(admin_client().get("/api/jobs/nope/capabilities").status_code, 404)


class TestCaseReport(unittest.TestCase):
    def test_stix_bundle_links_attack_patterns_to_the_file(self) -> None:
        bundle = export_stix21_bundle("a.exe", INSPECTION, DEEP)
        objects = bundle["objects"]
        patterns = [obj for obj in objects if obj["type"] == "attack-pattern"]
        relationships = [obj for obj in objects if obj["type"] == "relationship"]
        self.assertEqual(len(patterns), 1)  # the duplicate and the malformed ID are dropped
        pattern = patterns[0]
        self.assertEqual(pattern["id"], f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, 'mitre-attack:T1055')}")
        self.assertEqual(pattern["external_references"], [{"source_name": "mitre-attack", "external_id": "T1055", "url": "https://attack.mitre.org/techniques/T1055/"}])
        self.assertEqual((pattern["name"], pattern["created"], pattern["modified"]), ("Process Injection", pattern["modified"], pattern["created"]))
        file_obj = next(obj for obj in objects if obj["type"] == "file")
        self.assertEqual(len(relationships), 1)
        self.assertEqual((relationships[0]["relationship_type"], relationships[0]["source_ref"], relationships[0]["target_ref"]), ("uses", file_obj["id"], pattern["id"]))
        report = objects[-1]
        self.assertTrue({pattern["id"], relationships[0]["id"]} <= set(report["object_refs"]))
        # deterministic: the same evidence yields the same identifiers
        again = export_stix21_bundle("a.exe", INSPECTION, DEEP)
        self.assertEqual([obj["id"] for obj in again["objects"] if obj["type"] != "report"], [obj["id"] for obj in objects if obj["type"] != "report"])

    def test_a_report_without_capabilities_has_no_attack_objects(self) -> None:
        types = [obj["type"] for obj in export_stix21_bundle("a.exe", INSPECTION, None)["objects"]]
        self.assertEqual(types, ["file", "report"])
        self.assertNotIn("MITRE ATT", export_html_report("a.exe", INSPECTION))

    def test_html_report_carries_the_evidence_and_escapes_it(self) -> None:
        document = export_html_report("a.exe", INSPECTION, deep=DEEP)
        for expected in ("Capabilities &amp; MITRE ATT&amp;CK", "T1055", "Process Injection", "WriteProcessMemory", "&lt;b&gt;Writes&lt;/b&gt;", "IsDebuggerPresent", "rdtsc", "0x401000", "OpenSSL", "1.0.2k", "AES S-box"):
            self.assertIn(expected, document)
        self.assertNotIn("<b>Writes</b>", document)

    def test_deep_findings_are_collected_for_native_binaries_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            native = os.path.join(tmp, "native.elf")
            with open(native, "wb") as handle:
                handle.write(NATIVE)
            deep = collect_deep_findings(native)
            self.assertEqual(sorted(deep), ["capabilities", "crypto", "libraries"])
            self.assertEqual([t["id"] for t in deep["capabilities"]["techniques"]], ["T1071"])
            package = os.path.join(tmp, "app.apk")
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("classes.dex", b"dex\n" + NATIVE)
                archive.writestr("lib/x86_64/libnative.so", NATIVE)
            self.assertIsNone(collect_deep_findings(package))
            raw = os.path.join(tmp, "blob.bin")
            with open(raw, "wb") as handle:
                handle.write(b"\x00" * 64 + AES_SBOX)
            self.assertIsNone(collect_deep_findings(raw))

    def test_export_endpoint_and_mcp_tool_include_the_mapping(self) -> None:
        name = _upload(self, NATIVE, "_unit_deep_native.elf")
        client = admin_client()
        bundle = client.get(f"/api/export/{name}?format=stix").get_json()
        patterns = [obj for obj in bundle["objects"] if obj["type"] == "attack-pattern"]
        self.assertEqual([p["external_references"][0]["external_id"] for p in patterns], ["T1071"])
        self.assertIn("MITRE ATT&amp;CK", client.get(f"/api/export/{name}?format=html").get_data(as_text=True))
        result = mcp_server.SandAnalyzeMCP(web_app.manager, web_app.qdb_manager, web_app.yara_manager, web_app.annotations_store).call_tool("export_case_report", {"filename": name, "format": "stix"})
        self.assertFalse(result["isError"], result["data"])
        self.assertEqual([obj["external_references"][0]["external_id"] for obj in result["data"]["objects"] if obj["type"] == "attack-pattern"], ["T1071"])


class TestFrontendWiring(unittest.TestCase):
    def test_view_containers_match_the_tree_and_the_tabs(self) -> None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "templates", "index.html"), encoding="utf-8") as handle:
            template = handle.read()
        with open(os.path.join(root, "static", "app.js"), encoding="utf-8") as handle:
            script = handle.read()
        views = dict(re.findall(r'\b(\w+): "(insp-[a-z_-]+-body)"', script[script.index("const DEEP_VIEWS"): script.index("const deepCache")]))
        self.assertEqual(sorted(views), sorted(ANALYSES))
        for view, container in views.items():
            with self.subTest(view=view):
                self.assertIn(f'id="subtab-{view}"', template)
                self.assertIn(f'id="{container}"', template)
                self.assertIn(f'data-subtab="{view}"', template)
        for marker in ('data-jtab="attack"', 'id="jtab-attack"', 'id="job-attack-body"'):
            self.assertIn(marker, template)
