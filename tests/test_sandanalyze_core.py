"""Permanent automated regression test suite for SandAnalyze core RE & DFIR engines.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import json
import os
import plistlib
import random
import sqlite3
import struct
import tempfile
import unittest
import zipfile
import zlib

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app
from auth_helpers import admin_client
from sandanalyze import mcp_server, updater
from sandanalyze.decoder_pipeline import _rc4_crypt, run_decoder_pipeline
from sandanalyze.disk_fs import browse_disk_partition, extract_disk_file
from sandanalyze.doc_analyzer import analyze_document_file, extract_document_artifact
from sandanalyze.file_carver import carve_raw_files, extract_carved_file
from sandanalyze.firmware_analyzer import analyze_firmware_image, extract_firmware_section
from sandanalyze.inspector import _annotate_disassembly
from sandanalyze.pe_fingerprint import _rol32, compare_fuzzy_hashes, compute_fuzzy_hash, parse_pe_rich_header
from sandanalyze.pivot_graph import build_pivot_graph
from sandanalyze.unix_artifacts import analyze_unix_artifact


class TestDecoderPipeline(unittest.TestCase):
    def test_chained_base64_zlib_rc4_pe_magic(self) -> None:
        pe_stub = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00" + b"\x4c\x01" + b"\x00" * 32
        enc = base64.b64encode(_rc4_crypt(zlib.compress(pe_stub), b"secretkey"))
        res = run_decoder_pipeline(
            enc,
            [
                {"op": "from_base64"},
                {"op": "rc4", "arg": "secretkey"},
                {"op": "zlib_decompress"},
            ],
        )
        self.assertEqual(res["output_bytes"], pe_stub)
        self.assertEqual(res["magic"], "PE/MZ Executable")
        self.assertEqual(len(res["trace"]), 4)

    def test_rolling_xor_and_rot13(self) -> None:
        src = b"HelloWorld123"
        xored = bytes(b ^ 0x5A for b in src)
        res = run_decoder_pipeline(xored.hex().encode(), [{"op": "from_hex"}, {"op": "xor", "arg": "0x5A"}])
        self.assertEqual(res["output_bytes"], src)


class TestPeFingerprintAndFuzzy(unittest.TestCase):
    def test_rich_header_valid_and_tampered(self) -> None:
        pe = bytearray(0x200)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x100)
        pe[0x100:0x104] = b"PE\x00\x00"
        dans_off = 0x80
        entries = [(0x01047809, 5), (0x01027809, 1)]
        csum = dans_off
        for i in range(dans_off):
            if 0x3C <= i < 0x40:
                continue
            csum = (csum + _rol32(pe[i], i)) & 0xFFFFFFFF
        for cid, cnt in entries:
            csum = (csum + _rol32(cid, cnt)) & 0xFFFFFFFF
        clear = bytearray(b"DanS" + b"\x00" * 12)
        for cid, cnt in entries:
            clear.extend(struct.pack("<II", cid, cnt))
        enc = bytearray()
        for off in range(0, len(clear), 4):
            enc.extend(struct.pack("<I", struct.unpack_from("<I", clear, off)[0] ^ csum))
        pe[dans_off:dans_off + len(enc)] = enc
        pe[dans_off + len(enc):dans_off + len(enc) + 8] = b"Rich" + struct.pack("<I", csum)

        ok = parse_pe_rich_header(bytes(pe))
        self.assertIsNotNone(ok)
        self.assertTrue(ok["checksum_valid"])
        self.assertEqual(ok["entry_count"], 2)

        pe[dans_off + 20] ^= 0x01
        bad = parse_pe_rich_header(bytes(pe))
        self.assertIsNotNone(bad)
        self.assertFalse(bad["checksum_valid"])
        self.assertEqual(len(bad["anomalies"]), 1)

    def test_ctph_fuzzy_similarity(self) -> None:
        rng = random.Random(7)
        a = bytes(rng.getrandbits(8) for _ in range(32768))
        b = bytearray(a)
        b[500:580] = b"\x90" * 80
        c = bytes(rng.getrandbits(8) for _ in range(32768))
        self.assertGreaterEqual(compare_fuzzy_hashes(compute_fuzzy_hash(a), compute_fuzzy_hash(bytes(b))), 70)
        self.assertLess(compare_fuzzy_hashes(compute_fuzzy_hash(a), compute_fuzzy_hash(c)), 25)


class TestDfirEngines(unittest.TestCase):
    def test_document_pdf_ooxml_eml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            comp = zlib.compress(b"MZ" + b"\x00" * 80)
            pdf_p = os.path.join(tmp, "t.pdf")
            with open(pdf_p, "wb") as f:
                f.write(b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JavaScript (x) >> endobj\n"
                        b"2 0 obj << /Type /EmbeddedFile /Filter /FlateDecode >>\nstream\n" + comp + b"\nendstream\nendobj\n%%EOF\n")
            res = analyze_document_file(pdf_p)
            self.assertEqual(res["kind"], "pdf")
            self.assertGreaterEqual(len(res["anomalies"]), 2)
            _, extracted = extract_document_artifact(pdf_p, 0)
            self.assertTrue(extracted.startswith(b"MZ"))

            docx_p = os.path.join(tmp, "t.docx")
            with zipfile.ZipFile(docx_p, "w") as zf:
                zf.writestr("[Content_Types].xml", "<Types/>")
                zf.writestr("word/document.xml", "<w:document/>")
                zf.writestr("word/_rels/s.rels", '<Relationships><Relationship Target="https://x.invalid/a.dotm" TargetMode="External"/></Relationships>')
                zf.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
            dres = analyze_document_file(docx_p)
            self.assertEqual(dres["kind"], "ooxml")
            self.assertGreaterEqual(len(dres["anomalies"]), 2)

    def test_firmware_and_raw_carver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uboot = struct.pack(">IIIIIII4B32s", 0x27051956, 0, 1700000000, 1024, 0x80008000, 0x80008000, 0, 5, 2, 2, 0, b"Linux-IoT".ljust(32, b"\x00"))
            squash = b"hsqs" + struct.pack("<IIIIIIHH", 10, 1700000000, 131072, 0, 1, 0, 4, 0) + b"\x00" * 64
            fw_p = os.path.join(tmp, "fw.bin")
            with open(fw_p, "wb") as f:
                f.write(b"\xff" * 128 + uboot + b"\x00" * 256 + squash + b"\x00" * 128)
            fw = analyze_firmware_image(fw_p)
            self.assertGreaterEqual(len(fw["sections"]), 2)
            _, sec_b = extract_firmware_section(fw_p, 0)
            self.assertTrue(sec_b.startswith(b"\x27\x05\x19\x56"))

            # Raw file carver (PDF + regf)
            reg = bytearray(8192)
            reg[0:4] = b"regf"
            struct.pack_into("<I", reg, 40, 4096)
            reg[4096:4100] = b"hbin"
            raw_p = os.path.join(tmp, "disk.raw")
            with open(raw_p, "wb") as f:
                f.write(b"\x00" * 512 + b"%PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n" + b"\x00" * 512 + bytes(reg))
            cv = carve_raw_files(raw_p, max_scan_mb=4)
            self.assertIn("PDF Document", cv["by_kind"])
            self.assertIn("Windows Registry Hive", cv["by_kind"])
            hit = cv["hits"][0]
            _, cbytes = extract_carved_file(raw_p, hit["offset_int"], hit["size"], hit["suggested_name"])
            self.assertEqual(len(cbytes), hit["size"])

    def test_disk_fs_fat32_deleted_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = bytearray(16384)
            struct.pack_into("<H", img, 11, 512)
            img[13] = 1
            struct.pack_into("<H", img, 14, 1)
            img[16] = 1
            struct.pack_into("<I", img, 36, 1)
            struct.pack_into("<I", img, 44, 2)
            img[82:90] = b"FAT32   "
            img[510:512] = b"\x55\xaa"
            img[1024:1035] = b"\xe5ECRET  TXT"
            img[1024 + 11] = 0x20
            struct.pack_into("<H", img, 1024 + 26, 3)
            struct.pack_into("<I", img, 1024 + 28, 10)
            img[1536:1546] = b"RECOVERED!"
            p = os.path.join(tmp, "fat32.img")
            with open(p, "wb") as f:
                f.write(img)
            fs = browse_disk_partition(p, 0)
            self.assertEqual(fs["filesystem"], "FAT32")
            self.assertEqual(fs["deleted_count"], 1)
            _, raw = extract_disk_file(p, 0, fs["entries"][0]["id"])
            self.assertEqual(raw, b"RECOVERED!")

    def test_unix_artifacts_and_pivot_graph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pl_p = os.path.join(tmp, "agent.plist")
            with open(pl_p, "wb") as f:
                plistlib.dump({"Label": "com.test", "RunAtLoad": True, "KeepAlive": True}, f, fmt=plistlib.FMT_BINARY)
            ua = analyze_unix_artifact(pl_p)
            self.assertEqual(ua["kind"], "macos_plist")
            self.assertGreaterEqual(ua["summary"]["anomaly_count"], 1)

            # Pivot graph correlation on two samples sharing an IP
            for nm in ("a.bin", "b.bin"):
                with open(os.path.join(tmp, nm), "wb") as f:
                    f.write(b"payload http://c2.example.invalid/gate 203.0.113.42 " + os.urandom(256))
            pg = build_pivot_graph([tmp])
            self.assertGreaterEqual(pg["summary"]["shared_entity_count"], 1)


class TestInlineDisasmAndWebSecurity(unittest.TestCase):
    def test_6arch_inline_annotations(self) -> None:
        blob = bytearray(0x3000)
        blob[0x2000:0x200D] = b"INLINE_STR!\x00\x00"
        insp = {"image_base": "0x0", "sections": [{"virtual_address": "0x0", "virtual_size": 0x3000, "raw_offset": 0, "raw_size": 0x3000}]}
        insns = [
            {"address": "0x1000", "bytes": "48 8d 3d f9 0f 00 00", "mnemonic": "lea", "op_str": "rdi, [rip + 0xff9]"},
            {"address": "0x1010", "bytes": "00 00 00 90", "mnemonic": "adrp", "op_str": "x0, #0x2000"},
            {"address": "0x1014", "bytes": "00 00 00 91", "mnemonic": "add", "op_str": "x0, x0, #0x0"},
        ]
        _annotate_disassembly(insns, bytes(blob), insp)
        self.assertEqual(insns[0].get("comment"), '"INLINE_STR!"')
        self.assertEqual(insns[2].get("comment"), '"INLINE_STR!"')

    def test_flask_security_headers_auth_and_mcp_count(self) -> None:
        client = web_app.app.test_client()
        r = client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.headers.get("X-Frame-Options"), "SAMEORIGIN")

        # JWT is mandatory: anonymous API access is denied, the bootstrap admin session is honored
        self.assertEqual(client.get("/api/status").status_code, 401)
        r_auth = admin_client().get("/api/pivot-graph")
        self.assertEqual(r_auth.status_code, 200)
        self.assertIn("nodes", json.loads(r_auth.data))

        # Decoder API endpoint check (authenticated session)
        r_dec = admin_client().post("/api/decode", json={"data": base64.b64encode(b"SandAnalyze").decode(), "steps": [{"op": "from_base64"}]})
        self.assertEqual(r_dec.status_code, 200)
        self.assertEqual(json.loads(r_dec.data)["ascii_preview"], "SandAnalyze")

        # Updater semver check
        self.assertGreater(updater._parse_semver("v2.2.0"), updater._parse_semver("2.1.0"))

        # MCP tools count (72 tools)
        self.assertEqual(len(mcp_server.MCP_TOOLS), 77)

    def test_rbac_roles_zipbomb_and_symbol_loader(self) -> None:
        from sandanalyze.safe_io import safe_zlib_decompress
        from sandanalyze.symbol_loader import parse_symbol_file

        # 1. Zip-bomb protection (2 MB compressed zeros rejected at 16 KB cap)
        bomb = zlib.compress(b"\x00" * (2 * 1024 * 1024))
        with self.assertRaises(ValueError):
            safe_zlib_decompress(bomb, max_bytes=16384)

        # 2. Volatility 3 ISF JSON + PDB 7.00 Symbol Loader
        with tempfile.TemporaryDirectory() as tmp:
            isf_p = os.path.join(tmp, "win11_24h2.json")
            isf = {
                "metadata": {"format": "6.2.0", "windows": {"pdb": "ntkrnlmp.pdb"}},
                "symbols": {"PsActiveProcessHead": {"address": 12345}, "KiSystemCall64": {"address": 67890}},
                "user_types": {
                    "_EPROCESS": {"fields": {"UniqueProcessId": {"offset": 0x440}, "ImageFileName": {"offset": 0x5A8}, "Peb": {"offset": 0x550}, "VadRoot": {"offset": 0x7D8}}},
                    "_KPROCESS": {"fields": {"DirectoryTableBase": {"offset": 0x28}}},
                },
            }
            with open(isf_p, "w", encoding="utf-8") as f:
                json.dump(isf, f)
            sres = parse_symbol_file(isf_p)
            self.assertEqual(sres["kind"], "isf_json")
            self.assertEqual(sres["kernel_offsets"]["ImageFileName"], 0x5A8)
            self.assertEqual(sres["kernel_offsets"]["VadRoot"], 0x7D8)

            pdb_p = os.path.join(tmp, "sample.pdb")
            with open(pdb_p, "wb") as f:
                f.write(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00" + struct.pack("<IIIIII", 4096, 1, 16, 512, 0, 15))
            pres = parse_symbol_file(pdb_p)
            self.assertEqual(pres["kind"], "pdb7")
            self.assertEqual(pres["block_size"], 4096)

        # 3. Multi-user RBAC (viewer=403 on POST, analyst=200 on decode & 403 on DELETE case)
        client = web_app.app.test_client()
        os.environ["SANDANALYZE_USERS"] = "adm:p1:admin,ana:p2:analyst,vwr:p3:viewer"
        try:
            rv = client.post("/api/auth/login", json={"username": "vwr", "password": "p3", "include_token": True})
            self.assertEqual(rv.status_code, 200)
            v_tok = json.loads(rv.data)["token"]
            self.assertEqual(client.get("/api/cases", headers={"Authorization": f"Bearer {v_tok}"}).status_code, 200)
            self.assertEqual(client.post("/api/decode", json={"data": "AA==", "steps": []}, headers={"Authorization": f"Bearer {v_tok}"}).status_code, 403)

            ra = client.post("/api/auth/login", json={"username": "ana", "password": "p2", "include_token": True})
            a_tok = json.loads(ra.data)["token"]
            self.assertEqual(client.post("/api/decode", json={"data": "SGk=", "steps": [{"op": "from_base64"}]}, headers={"Authorization": f"Bearer {a_tok}"}).status_code, 200)
            self.assertEqual(client.delete("/api/cases/nonexistent", headers={"Authorization": f"Bearer {a_tok}"}).status_code, 403)
        finally:
            os.environ.pop("SANDANALYZE_USERS", None)

    def test_case_workspaces_and_structural_yara(self) -> None:
        from sandanalyze.case_manager import CaseManager
        from sandanalyze.yara_generator import generate_structural_yara

        with tempfile.TemporaryDirectory() as tmp:
            cm = CaseManager(tmp, os.path.join(tmp, "uploads"))
            created = cm.create_case("Case-IR-Test", "Unit test case")
            self.assertEqual(created["id"], "case-ir-test")
            udir = cm.select_case("case-ir-test")
            self.assertTrue(os.path.isdir(udir))
            sample_p = os.path.join(udir, "sample.bin")
            with open(sample_p, "wb") as f:
                f.write(b"\x55\x48\x89\xe5\x48\x83\xec\x20\x48\x8d\x3d\x11\x22\x33\x44\xc3" + b"UniqueArtifactString99" + b"\x00" * 64)
            zname, zbytes = cm.export_case_zip("case-ir-test")
            self.assertTrue(zname.endswith(".zip") and zbytes[:2] == b"PK")
            self.assertGreaterEqual(len(cm.get_audit_log("case-ir-test")), 2)

            yr = generate_structural_yara(sample_p, rule_name="TestStructRule")
            self.assertIn("rule TestStructRule", yr["rule"])
            self.assertIn("filesize >=", yr["rule"])
            self.assertGreaterEqual(yr["opcode_patterns"], 1)

            self.assertTrue(cm.delete_case("case-ir-test"))
            self.assertEqual(cm.active_case_id, "default")

    def test_updater_non_git_zipball_fallback(self) -> None:
        import io
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "sandanalyze"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "uploads"), exist_ok=True)
            with open(os.path.join(tmp, "sandanalyze", "__init__.py"), "w", encoding="utf-8") as f:
                f.write('__version__ = "2.1.0"\n')
            with open(os.path.join(tmp, ".env"), "w", encoding="utf-8") as f:
                f.write("SECRET_KEY=keepme\n")
            with open(os.path.join(tmp, "uploads", "keep.bin"), "wb") as f:
                f.write(b"USER_EVIDENCE_DATA")

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("SandAnalyze-2.1.1/sandanalyze/__init__.py", '__version__ = "2.1.1"\n')
                zf.writestr("SandAnalyze-2.1.1/app.py", "# updated app\n")
            zip_payload = buf.getvalue()

            class _FakeResp:
                status = 200
                def read(self, _n: int = -1) -> bytes:
                    return zip_payload
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    return False

            um = updater.UpdateManager(tmp)
            um._state["latest_tag"] = "2.1.1"
            with mock.patch("urllib.request.urlopen", return_value=_FakeResp()):
                res = um.perform_upgrade()

            self.assertTrue(res["ok"])
            self.assertEqual(res["method"], "zipball")
            self.assertEqual(res["old_version"], "2.1.0")
            self.assertEqual(res["new_version"], "2.1.1")
            with open(os.path.join(tmp, ".env"), encoding="utf-8") as ef:
                self.assertEqual(ef.read(), "SECRET_KEY=keepme\n")
            with open(os.path.join(tmp, "uploads", "keep.bin"), "rb") as uf:
                self.assertEqual(uf.read(), b"USER_EVIDENCE_DATA")

    def test_peer_aes256_gcm_and_api(self) -> None:
        from sandanalyze.peer_client import PEER_AAD, _pure_aes256_gcm_crypt, aes256_gcm_decrypt, aes256_gcm_encrypt

        key = bytes(range(32))
        pt = b'{"cmd":"acquire","mode":"mem","source":"pid:1234"}'
        blob = aes256_gcm_encrypt(key, pt)
        self.assertEqual(aes256_gcm_decrypt(key, blob), pt)

        # Verify pure-Python NIST AES-256-GCM produces exact same ciphertext/tag as C-accelerated path
        nonce, ct, tag = blob[:12], blob[12:-16], blob[-16:]
        pt2, _ = _pure_aes256_gcm_crypt(key, nonce, ct, PEER_AAD, encrypt=False, tag=tag)
        self.assertEqual(pt2, pt)

        # Verify tampered ciphertext is rejected
        bad = bytearray(blob)
        bad[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            aes256_gcm_decrypt(key, bytes(bad))

        # UI-facing peer endpoints are JWT-only; the machine-authenticated agent endpoints stay public
        client = admin_client()
        r = client.get("/api/peers")
        self.assertEqual(r.status_code, 200)
        self.assertIn("peers", json.loads(r.data))

    def test_pcap_analyzer_ja3_dns_http(self) -> None:
        from sandanalyze.pcap_analyzer import analyze_pcap_file

        def _eth_ipv4(proto: int, src: bytes, dst: bytes, l4: bytes) -> bytes:
            eth = b"\x00" * 12 + b"\x08\x00"
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, src, dst)
            return eth + ip + l4

        def _tcp(sp: int, dp: int, payload: bytes) -> bytes:
            return struct.pack("!HHIIBBHHH", sp, dp, 1, 0, 0x50, 0x18, 65535, 0, 0) + payload

        def _udp(sp: int, dp: int, payload: bytes) -> bytes:
            return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload

        # 1. TLS ClientHello with SNI="c2.example.invalid"
        sni_host = b"c2.example.invalid"
        sni_ext = struct.pack("!HHH", 0x0000, len(sni_host) + 5, len(sni_host) + 3) + b"\x00" + struct.pack("!H", len(sni_host)) + sni_host
        body = struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        tls_rec = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
        pkt1 = _eth_ipv4(6, b"\x0a\x00\x00\x02", b"\xcb\x00\x71\x2a", _tcp(51234, 443, tls_rec))

        # 2. DNS query for c2.example.invalid
        dns_q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x02c2\x07example\x07invalid\x00" + struct.pack("!HH", 1, 1)
        pkt2 = _eth_ipv4(17, b"\x0a\x00\x00\x02", b"\x08\x08\x08\x08", _udp(53000, 53, dns_q))

        # 3. Cleartext HTTP GET
        http_req = b"GET /stage2.bin HTTP/1.1\r\nHost: drop.example.invalid\r\nUser-Agent: TestAgent/1.0\r\n\r\n"
        pkt3 = _eth_ipv4(6, b"\x0a\x00\x00\x02", b"\xcb\x00\x71\x2b", _tcp(51235, 80, http_req))

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "sample.pcap")
            with open(p, "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                for idx, pkt in enumerate((pkt1, pkt2, pkt3), start=1):
                    f.write(struct.pack("<IIII", 1700000000 + idx, 0, len(pkt), len(pkt)) + pkt)
            res = analyze_pcap_file(p)
            self.assertIn("PCAP", res["format"])
            self.assertEqual(res["summary"]["packet_count"], 3)
            self.assertEqual(res["tls"][0]["sni"], "c2.example.invalid")
            self.assertEqual(len(res["tls"][0]["ja3"]), 32)
            self.assertEqual(res["dns"][0]["qname"], "c2.example.invalid")
            self.assertEqual(res["http"][0]["host"], "drop.example.invalid")

            # Verify PCAP <-> Binary Pivot Graph correlation via shared domain c2.example.invalid
            with open(os.path.join(tmp, "implant.bin"), "wb") as bf:
                bf.write(b"MZ" + b"\x00" * 64 + b"https://c2.example.invalid/beacon " + b"\x00" * 64)
            pg = build_pivot_graph([tmp])
            shared_vals = {e["value"] for e in pg["shared_entities"]}
            self.assertIn("c2.example.invalid", shared_vals)

            # Verify Super Timeline ingests PCAP TLS/DNS/HTTP events
            from sandanalyze.timeline_engine import build_super_timeline
            tl = build_super_timeline([("sample.pcap", p)])
            self.assertIn("PCAP", tl["sources"])
            self.assertGreaterEqual(tl["total_events"], 3)

        # Verify Wazuh-style Auto-Enrollment (short token -> server issues unique AES-256-GCM key -> encrypted poll)
        from sandanalyze.peer_client import aes256_gcm_encrypt
        client = admin_client()  # UI mints enrollment tokens from a JWT session; agent endpoints stay machine-authenticated
        tok = json.loads(client.post("/api/peers/enroll/token").data)["token"]
        self.assertTrue(tok.startswith("SA-"))
        enr = client.post("/api/peers/enroll", json={
            "token": tok, "hostname": "WIN11-IR", "os": "windows", "arch": "amd64", "version": "2.2.0"
        })
        self.assertEqual(enr.status_code, 201)
        enr_d = json.loads(enr.data)
        self.assertEqual(len(enr_d["key_hex"]), 64)
        try:
            rkey = bytes.fromhex(enr_d["key_hex"])
            enc_hb = base64.b64encode(aes256_gcm_encrypt(rkey, json.dumps({
                "agent_id": enr_d["agent_id"], "hostname": "WIN11-IR", "os": "windows", "arch": "amd64", "version": "2.2.0"
            }).encode())).decode()
            rp = client.post("/api/peers/reverse/poll", json={"agent_id": enr_d["agent_id"], "enc": enc_hb})
            self.assertEqual(rp.status_code, 200)
            agents = json.loads(client.get("/api/peers/reverse/agents").data)["agents"]
            self.assertTrue(any(a["agent_id"] == enr_d["agent_id"] for a in agents))

            # Verify AES-256-GCM chunked upload (/api/peers/reverse/upload) saves straight into uploads/
            from sandanalyze.peer_client import aes256_gcm_decrypt
            chunk_payload = b"MZ" + b"\x90" * 1024
            enc_up = base64.b64encode(aes256_gcm_encrypt(rkey, json.dumps({
                "agent_id": enr_d["agent_id"], "upload_id": "ut_up_1", "filename": "ut_rev_mem.raw",
                "eof": True, "data_b64": base64.b64encode(chunk_payload).decode()
            }).encode())).decode()
            ru = client.post("/api/peers/reverse/upload", json={"agent_id": enr_d["agent_id"], "enc": enc_up})
            self.assertEqual(ru.status_code, 200)
            up_res = json.loads(aes256_gcm_decrypt(rkey, base64.b64decode(json.loads(ru.data)["enc"])).decode())
            self.assertTrue(up_res["ok"] and up_res["size"] == len(chunk_payload))
            saved_p = os.path.join(web_app.manager.uploads_dir, up_res["filename"])
            self.assertTrue(os.path.isfile(saved_p))
            os.remove(saved_p)
        finally:
            client.delete(f"/api/peers/reverse/{enr_d['agent_id']}")


if __name__ == "__main__":
    unittest.main()
