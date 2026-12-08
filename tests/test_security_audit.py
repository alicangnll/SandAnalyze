"""Regression tests for the security audit fixes.

Every test reproduces the attack input that motivated a fix: unauthenticated body floods,
login lockout by third parties, archive bombs, parser CPU/memory blow-ups, attacker-controlled
paths reaching privileged code, prompt-injection-driven tool calls and secret leakage.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import io
import json
import os
import sqlite3
import struct
import tarfile
import time
import unittest
import zipfile
import zlib

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from auth_helpers import admin_client, admin_password  # noqa: E402
import re  # noqa: E402

from sandanalyze import ai_agent, mcp_server, yara_engine  # noqa: E402
from sandanalyze.ai_agent import EFFECTFUL_TOOLS  # noqa: E402
from sandanalyze.auth_rbac import _FailureThrottle  # noqa: E402
from sandanalyze.dex_analyzer import DexFile, _read_uleb128  # noqa: E402
from sandanalyze.disk_fs import browse_disk_partition  # noqa: E402
from sandanalyze.docker_analyzer import detect_docker_image  # noqa: E402
from sandanalyze.doc_analyzer import analyze_document_file, detect_document_file  # noqa: E402
from sandanalyze.engine import _clamp_job_timeout, _job_wall_limit, worker_environment  # noqa: E402
from sandanalyze.file_carver import carve_raw_files  # noqa: E402
from sandanalyze.inspector import inspect_binary  # noqa: E402
from sandanalyze.mcp_server import _NESTED_QUANTIFIER_RE  # noqa: E402
from sandanalyze.peer_client import aes256_gcm_decrypt, aes256_gcm_encrypt  # noqa: E402
from sandanalyze.safe_io import assert_bounded_zip, open_readonly_sqlite, safe_zlib_decompress  # noqa: E402
from sandanalyze.upx_unpacker import decompress_nrv2b, decompress_nrv2d, decompress_nrv2e  # noqa: E402
from sandanalyze.win_artifacts import analyze_windows_artifact  # noqa: E402

MiB = 1024 * 1024


def _post_raw(client, path: str, size: int) -> int:
    return client.post(path, data=b"x" * size, content_type="application/json").status_code


class TestUnauthenticatedSurface(unittest.TestCase):
    def test_public_endpoints_reject_oversized_bodies_without_reading_them(self) -> None:
        client = web_app.app.test_client()
        self.assertEqual(_post_raw(client, "/api/auth/login", 8 * 1024 + 1), 413)
        self.assertEqual(_post_raw(client, "/api/peers/enroll", 8 * 1024 + 1), 413)
        self.assertEqual(_post_raw(client, "/api/peers/reverse/poll", 256 * 1024 + 1), 413)
        self.assertEqual(_post_raw(client, "/api/auth/login", 4096), 400)  # small garbage is parsed and refused normally
        self.assertEqual(_post_raw(client, "/api/peers/reverse/poll", 4096), 401)

    def test_authenticated_json_is_capped_below_the_upload_limit(self) -> None:
        client = admin_client()
        self.assertEqual(_post_raw(client, "/api/decode", web_app._JSON_BODY_LIMIT + 1), 413)
        self.assertEqual(client.post("/api/decode", json={"data": "SGk=", "steps": [{"op": "from_base64"}]}).status_code, 200)

    def test_one_source_cannot_lock_everyone_out(self) -> None:
        throttle = _FailureThrottle(5, 50, 600)
        for i in range(60):
            throttle.record(f"203.0.113.{i}")
        self.assertEqual(throttle.retry_after("198.51.100.7"), 0)  # never failed: never blocked
        self.assertGreater(throttle.retry_after("203.0.113.1"), 0)  # failed before: throttled while the window is full

    def test_login_audit_never_records_a_mistyped_password(self) -> None:
        client = web_app.app.test_client()
        client.post("/api/auth/login", json={"username": "hunter2", "password": "hunter2"})
        with open(os.path.join(web_app.BASE_DIR, "cases", "_default_audit.jsonl"), encoding="utf-8") as f:
            lines = f.readlines()[-3:]
        self.assertFalse(any("hunter2" in ln for ln in lines))


class TestPrivilegedJobConfiguration(unittest.TestCase):
    def test_client_cannot_choose_rootfs_or_disable_the_timeout(self) -> None:
        os.environ["FAKE_PROVIDER_API_KEY"] = "sk-secret-should-not-leak"
        try:
            job = web_app.manager.start_job({
                "mode": "reverseeasy_shellcode", "shellcode_hex": "90", "arch": "x86_64", "target_os": "windows",
                "rootfs": "/etc", "rootfs_base": "/", "report_path": "/tmp/evil.json", "file_path": "/etc/shadow",
                "timeout": -5,
            })
            try:
                self.assertNotIn("rootfs", job.config)
                self.assertNotIn("file_path", job.config)
                self.assertEqual(job.config["rootfs_base"], web_app.manager.rootfs_dir)
                self.assertEqual(job.config["timeout"], 5 * 60 * 1000)
            finally:
                web_app.manager.stop_job(job.id)
        finally:
            os.environ.pop("FAKE_PROVIDER_API_KEY", None)

    def test_timeout_and_wall_clock_are_clamped(self) -> None:
        self.assertEqual(_clamp_job_timeout(0), 5 * 60 * 1000)
        self.assertEqual(_clamp_job_timeout(-99), 5 * 60 * 1000)
        self.assertEqual(_clamp_job_timeout("garbage"), 5 * 60 * 1000)
        self.assertEqual(_clamp_job_timeout(10**12), 30 * 60 * 1000)
        self.assertEqual(_clamp_job_timeout(25000), 25000)
        self.assertEqual(_job_wall_limit(25000), 60.0)  # never below one minute of real time
        self.assertEqual(_job_wall_limit(30 * 60 * 1000), 30 * 60)

    def test_emulation_workers_do_not_inherit_secrets(self) -> None:
        os.environ["OPENAI_API_KEY"] = "sk-live-secret"
        os.environ["SANDANALYZE_TUNNEL_TOKEN"] = "eyJsecret"
        try:
            env = worker_environment()
        finally:
            os.environ.pop("OPENAI_API_KEY", None)
            os.environ.pop("SANDANALYZE_TUNNEL_TOKEN", None)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("SANDANALYZE_TUNNEL_TOKEN", env)
        self.assertIn("PATH", env)


class TestArchiveAndDecompressionBombs(unittest.TestCase):
    def test_yara_zip_bomb_is_cut_off_at_the_cap(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            zp = os.path.join(tmp, "bomb.zip")
            zi = zipfile.ZipInfo("pack/bomb.yar", date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            with zipfile.ZipFile(zp, "w") as zf, zf.open(zi, "w") as w:
                w.write(b" " * (yara_engine._MAX_EXTRACTED_BYTES + MiB))
            with self.assertRaises(ValueError):
                yara_engine.YaraManager(tmp).import_file(zp, "bomb.zip")

    def test_yara_tar_member_count_is_bounded(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tp = os.path.join(tmp, "many.tar")
            with tarfile.open(tp, "w") as tf:
                for i in range(yara_engine._MAX_ARCHIVE_MEMBERS + 5):
                    ti = tarfile.TarInfo(f"m{i}.yar")
                    ti.size = 1
                    tf.addfile(ti, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                yara_engine.YaraManager(tmp).import_file(tp, "many.tar")

    def test_yara_delete_rule_cannot_leave_the_rules_directory(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            sibling = os.path.join(tmp, "yara_other")
            os.makedirs(os.path.join(sibling, "pack"))
            mgr = yara_engine.YaraManager(tmp)
            with self.assertRaises(ValueError):
                mgr.delete_rule("../yara_other/pack")
            self.assertTrue(os.path.isdir(os.path.join(sibling, "pack")))

    def test_yara_download_refuses_non_public_or_cleartext_targets(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            mgr = yara_engine.YaraManager(tmp)
            for url in ("http://example.com/r.zip", "https://127.0.0.1/r.zip", "https://10.0.0.1/r.zip",
                        "https://169.254.169.254/latest", "https://user:pw@example.com/r.zip", "file:///etc/passwd"):
                with self.assertRaises(ValueError, msg=url):
                    mgr.fetch_from_url(url)

    def test_document_pdf_bomb_and_unterminated_objects(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "loop.pdf")
            with open(p, "wb") as f:
                f.write(b"%PDF-1.7\n" + b"1 1 obj " * 40000)
            start = time.monotonic()
            analyze_document_file(p)
            self.assertLess(time.monotonic() - start, 5)

            p = os.path.join(tmp, "bomb.pdf")
            with open(p, "wb") as f:
                f.write(b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode /EmbeddedFile >>\nstream\n"
                        + zlib.compress(b"A" * (300 * MiB), 9) + b"\nendstream\nendobj\n%%EOF\n")
            from sandanalyze.doc_analyzer import extract_document_artifact

            start = time.monotonic()
            report = analyze_document_file(p)
            self.assertLess(time.monotonic() - start, 60)
            self.assertLessEqual(len(report.get("extractables", [])), 1)
            _, recovered = extract_document_artifact(p, 0) if report.get("extractables") else ("", b"")
            self.assertLessEqual(len(recovered), 64 * MiB + 8)  # a 300 MiB stream is never expanded past the cap

    def test_huge_zip_central_directory_is_refused(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "many.docx")
            with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as zf:
                for i in range(50001):
                    zf.writestr(f"word/x{i}.xml", "<a/>")
            with self.assertRaises(ValueError):
                assert_bounded_zip(p)
            self.assertFalse(detect_document_file(p)["is_doc"])

    def test_apk_zip_bomb_does_not_inflate(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "bomb.apk")
            zi = zipfile.ZipInfo("classes.dex", date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            with zipfile.ZipFile(p, "w") as zf, zf.open(zi, "w") as w:
                w.write(b"dex\n035\x00" + b"\x00" * (256 * MiB))
            start = time.monotonic()
            report = inspect_binary(p)
            self.assertEqual(report["format"], "APK (Android)")
            self.assertLess(time.monotonic() - start, 60)

    def test_docker_archive_member_bomb_is_not_materialised(self) -> None:
        import gzip

        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "bomb.tar.gz")
            with gzip.open(p, "wb", compresslevel=1) as gz:
                with tarfile.open(fileobj=gz, mode="w|") as tf:
                    for i in range(30000):
                        ti = tarfile.TarInfo(f"f{i}")
                        ti.size = 1
                        tf.addfile(ti, io.BytesIO(b"x"))
            start = time.monotonic()
            self.assertFalse(detect_docker_image(p)["is_docker"])
            self.assertLess(time.monotonic() - start, 10)


class TestParserCpuAndMemoryBlowups(unittest.TestCase):
    def test_upx_huge_match_is_rejected(self) -> None:
        import sandanalyze.upx_unpacker as upx

        class ScriptedReader:
            def __init__(self, data, word_bits=32):
                self.bits = [1, 0, 0, 1, 0, 0] + [1, 0] * 45 + [1, 1]
                self.i = 0

            def getbit(self):
                if self.i >= len(self.bits):
                    raise EOFError("end")
                self.i += 1
                return self.bits[self.i - 1]

            def read_byte(self):
                return 0x41

        original = upx._BitReader
        upx._BitReader = ScriptedReader
        try:
            for fn in (decompress_nrv2b, decompress_nrv2d, decompress_nrv2e):
                with self.assertRaises(ValueError):
                    fn(b"\x00" * 64, max_out=1000)
        finally:
            upx._BitReader = original

    def test_dex_uleb128_counts_and_strings(self) -> None:
        with self.assertRaises(ValueError):
            _read_uleb128(b"\x80" * 9, 0)
        with self.assertRaises(ValueError):
            _read_uleb128(b"\x80", 0)
        self.assertEqual(_read_uleb128(b"\x7f", 0), (127, 1))

        header = b"dex\n035\x00" + b"\x00" * 104
        data = bytearray(header + b"\x00" * 64)
        struct.pack_into("<II", data, 96, 1, 112)       # one class def at 112
        struct.pack_into("<I", data, 136, 144)          # class_data_off = 144
        data[144:149] = bytes([0x81, 0x81, 0x81, 0x81, 0x01])  # 2^28 static fields
        with self.assertRaises(ValueError):
            DexFile(bytes(data))

        data = bytearray(header + b"\x00" * 88)
        struct.pack_into("<II", data, 56, 50000, 112)   # 50,000 string ids
        data += struct.pack("<I", 200) * 50000          # ... all pointing at the same string
        data += b"\x00" * (200 - len(data)) + b"\x01" + b"A" * MiB
        start = time.monotonic()
        DexFile(bytes(data))
        self.assertLess(time.monotonic() - start, 10)

    def test_registry_index_cycle_terminates(self) -> None:
        import tempfile

        buf = bytearray(0x8000)
        buf[0:4] = b"regf"
        struct.pack_into("<I", buf, 0x24, 0x20)
        struct.pack_into("<I", buf, 0x28, 0x7000)
        buf[0x1000:0x1004] = b"hbin"
        nk = bytearray(80)
        nk[0:2] = b"nk"
        struct.pack_into("<I", nk, 20, 1)
        struct.pack_into("<I", nk, 28, 0x80)
        struct.pack_into("<H", nk, 72, 4)
        nk[76:80] = b"Root"
        struct.pack_into("<i", buf, 0x1020, -80)
        buf[0x1024:0x1024 + 80] = nk
        li = bytearray(4 + 30 * 4)
        li[0:2] = b"li"
        struct.pack_into("<H", li, 2, 30)
        for i in range(30):
            struct.pack_into("<I", li, 4 + i * 4, 0x80)  # every entry points back at this list
        struct.pack_into("<i", buf, 0x1080, len(li))
        buf[0x1084:0x1084 + len(li)] = li
        with tempfile.TemporaryDirectory() as tmp:
            hp = os.path.join(tmp, "loop.hve")
            with open(hp, "wb") as f:
                f.write(buf)
            start = time.monotonic()
            result = analyze_windows_artifact(hp)
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(result["summary"]["key_count"], 1)

    def test_carver_is_linear_on_false_magic(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "junk.raw")
            with open(p, "wb") as f:
                f.write((b"\xff\xd8\xff\xe0" + b"\x00" * 8) * (4 * MiB // 12))
            start = time.monotonic()
            result = carve_raw_files(p, max_scan_mb=8)
            self.assertLess(time.monotonic() - start, 20)
            self.assertEqual(result["summary"]["total_carved"], 0)

    def test_ext_superblock_with_absurd_block_size(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "evil.img")
            img = bytearray(4096)
            img[1080:1082] = b"\x53\xef"
            struct.pack_into("<I", img, 1024 + 24, 2_000_000_000)  # 1024 << 2e9
            with open(p, "wb") as f:
                f.write(img)
            with self.assertRaises(ValueError):
                browse_disk_partition(p, 0)

    def test_untrusted_sqlite_has_a_statement_budget(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "evil.db")
            conn = sqlite3.connect(db)
            conn.executescript(
                "CREATE TABLE t(x); "
                "WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM s) INSERT INTO t SELECT n FROM s LIMIT 5000000;"
            )
            conn.close()
            ro = open_readonly_sqlite(db, deadline_s=1.0)
            start = time.monotonic()
            with self.assertRaises(sqlite3.OperationalError):
                ro.execute("SELECT count(*) FROM t, t AS b").fetchone()
            self.assertLess(time.monotonic() - start, 10)
            ro.close()


class TestPathsHeadersAndRemoteData(unittest.TestCase):
    def test_extracted_files_use_safe_names_and_never_overwrite_evidence(self) -> None:
        import tempfile

        from sandanalyze.bp_dfir import _safe_download_name

        self.assertEqual(_safe_download_name('a"b\\c\r\nx.bin'), "c_x.bin")  # quotes and CR/LF can never reach a header
        self.assertEqual(_safe_download_name("con"), "con")
        self.assertEqual(_safe_download_name("../../etc/passwd"), "passwd")
        self.assertEqual(_safe_download_name("Ölçüm.tmp"), "Olcum.tmp")

        with tempfile.TemporaryDirectory() as tmp:
            sample = os.path.join(tmp, "carve_src.raw")
            with open(sample, "wb") as f:
                f.write(b"\x00" * 512 + b"%PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n" + b"\x00" * 512)
            name = os.path.basename(sample)
            dst = os.path.join(web_app.manager.uploads_dir, name)
            with open(dst, "wb") as f:
                f.write(open(sample, "rb").read())
            try:
                client = admin_client()
                hit = client.get(f"/api/carve/{name}").get_json()["hits"][0]
                body = {"offset": hit["offset"], "size": hit["size"], "suggested_name": hit["suggested_name"]}
                first = client.post(f"/api/carve/{name}/extract", json=body).get_json()
                second = client.post(f"/api/carve/{name}/extract", json=body).get_json()
                self.assertNotEqual(first["filename"], second["filename"])
                self.assertTrue(os.path.isfile(os.path.join(web_app.manager.uploads_dir, first["filename"])))
                self.assertTrue(os.path.isfile(os.path.join(web_app.manager.uploads_dir, second["filename"])))
                download = client.get(f"/api/carve/{name}/download?offset={hit['offset']}&size={hit['size']}&name=a%22b.bin")
                self.assertEqual(download.status_code, 200)
                self.assertNotIn('a"b', download.headers.get("Content-Disposition", ""))
                for fn in (first["filename"], second["filename"]):
                    os.remove(os.path.join(web_app.manager.uploads_dir, fn))
            finally:
                if os.path.exists(dst):
                    os.remove(dst)

    def test_agent_upload_cannot_exceed_its_declared_size(self) -> None:
        from sandanalyze.peer_client import PeerRegistry

        client = admin_client()
        store = os.path.join(web_app.BASE_DIR, "sessions", "peers.json")
        saved = open(store, encoding="utf-8").read() if os.path.exists(store) else None
        try:
            reg = PeerRegistry(os.path.join(web_app.BASE_DIR, "sessions", "peers.json"))
            from unittest import mock

            # Pairing normally pings the endpoint; keep the test offline with a stubbed ping.
            with mock.patch("sandanalyze.peer_client.peer_rpc", return_value=({"hostname": "endpoint"}, "e" * 64)):
                reg.pair_peer("trusted", "https://203.0.113.10:8766", "a" * 64, tls_fp="b" * 64)
                reg.pair_peer("trusted", "https://203.0.113.11:8766", "c" * 64, tls_fp="d" * 64)
            ids = [p["id"] for p in reg.list_peers()]
            self.assertEqual(len(ids), 2, "a different endpoint must not replace a paired peer")
            self.assertEqual(os.stat(reg.store_path).st_mode & 0o777, 0o600)
        finally:
            if saved is None:
                if os.path.exists(store):
                    os.remove(store)
            else:
                with open(store, "w", encoding="utf-8") as f:
                    f.write(saved)

        tok = client.post("/api/peers/enroll/token").get_json()["token"]
        enr = client.post("/api/peers/enroll", json={"token": tok, "hostname": "captest", "os": "linux", "arch": "amd64"}).get_json()
        key = bytes.fromhex(enr["key_hex"])
        try:
            def enc(obj):
                return {"agent_id": enr["agent_id"], "enc": base64.b64encode(aes256_gcm_encrypt(key, json.dumps(obj).encode())).decode()}

            self.assertEqual(client.post("/api/peers/reverse/upload", json=enc({
                "upload_id": "cap_1", "filename": "x.raw", "total_size": 4, "eof": False, "data_b64": base64.b64encode(b"ab").decode(),
            })).status_code, 200)

            # Another agent (different key) cannot hijack someone else's open upload even when guessing its id.
            client.post("/api/peers/enroll/token")
            tok2 = client.post("/api/peers/enroll/token").get_json()["token"]
            enr2 = client.post("/api/peers/enroll", json={"token": tok2, "hostname": "rogue", "os": "linux", "arch": "amd64"}).get_json()
            key2 = bytes.fromhex(enr2["key_hex"])
            hijack = {"agent_id": enr2["agent_id"], "enc": base64.b64encode(aes256_gcm_encrypt(key2, json.dumps({
                "upload_id": "cap_1", "filename": "x.raw", "total_size": 4, "eof": False, "data_b64": base64.b64encode(b"c").decode(),
            }).encode())).decode()}
            self.assertEqual(client.post("/api/peers/reverse/upload", json=hijack).status_code, 403)

            too_big = client.post("/api/peers/reverse/upload", json=enc({
                "upload_id": "cap_1", "filename": "x.raw", "total_size": 4, "eof": False, "data_b64": base64.b64encode(b"cdef").decode(),
            }))
            self.assertEqual(too_big.status_code, 413)
            self.assertFalse(os.path.exists(os.path.join(web_app.manager.uploads_dir, "x.raw")), "a rejected transfer must not leave a partial file")
        finally:
            client.delete(f"/api/peers/reverse/{enr['agent_id']}")
            if "enr2" in locals():
                client.delete(f"/api/peers/reverse/{enr2['agent_id']}")
            leftover = os.path.join(web_app.manager.uploads_dir, "x.raw")
            if os.path.exists(leftover):
                os.remove(leftover)


class TestAiAssistantAndMcp(unittest.TestCase):
    def test_effectful_tools_require_the_analysts_opt_in(self) -> None:
        text, is_err = ai_agent._exec_mcp_tool(web_app.mcp_server, "peer_acquire", {"peer_id": "x"})
        self.assertTrue(is_err)
        self.assertIn("blocked", text)
        text, is_err = ai_agent._exec_mcp_tool(web_app.mcp_server, "run_sandbox", {"mode": "reverseeasy_shellcode", "shellcode_hex": "90"})
        self.assertTrue(is_err)
        allowed, is_err = ai_agent._exec_mcp_tool(web_app.mcp_server, "list_binaries", {})
        self.assertFalse(is_err)
        for tool in ("peer_acquire", "manage_cases", "patch_binary", "run_sandbox", "qdb_send_command"):
            self.assertIn(tool, EFFECTFUL_TOOLS)

    def test_chat_turns_are_bounded(self) -> None:
        budget = ai_agent._ChatBudget()
        for _ in range(ai_agent._MAX_TOOL_STEPS):
            self.assertFalse(budget.exhausted())
        self.assertTrue(budget.exhausted())
        expired = ai_agent._ChatBudget()
        expired.deadline = time.monotonic() - 1
        self.assertTrue(expired.exhausted())

    def test_api_keys_never_reach_the_client_or_a_url(self) -> None:
        gemini_key = "AIza" + "k" * 37
        openai_key = "sk-" + "o" * 32
        os.environ["GEMINI_API_KEY"] = gemini_key
        os.environ["OPENAI_API_KEY"] = openai_key
        try:
            leaked = f"HTTPSConnectionPool(host='x'): url: /models/g:generateContent?key={gemini_key} Authorization: Bearer {openai_key}"
            redacted = ai_agent._redact(leaked)
            self.assertNotIn(gemini_key, redacted)
            self.assertNotIn(openai_key, redacted)
            self.assertIn("***redacted***", redacted)
            events = list(ai_agent.stream_ai_chat(web_app.mcp_server, {
                "provider": "gemini", "model": "../evil", "messages": [{"role": "user", "content": "hi"}],
            }))
            self.assertEqual(events[-1]["type"], "error")
            with self.assertRaises(ValueError):
                ai_agent._check_model("a/b?x=1")
        finally:
            os.environ.pop("GEMINI_API_KEY", None)
            os.environ.pop("OPENAI_API_KEY", None)
            ai_agent.load_dotenv(override=True)

    def test_gemini_key_is_sent_in_a_header_not_the_url(self) -> None:
        import inspect

        source = inspect.getsource(ai_agent._chat_gemini) + inspect.getsource(ai_agent.list_provider_models)
        self.assertNotIn("?key=", source)
        self.assertIn("x-goog-api-key", source)

    def test_mcp_rejects_malformed_requests_and_dangerous_regex(self) -> None:
        client = web_app.app.test_client()
        token = client.post("/api/auth/login", json={"username": "admin", "password": admin_password(), "include_token": True}).get_json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        def rpc(body):
            return client.post("/mcp", json=body, headers=headers).get_json()

        self.assertEqual(rpc([1, 2, 3])["error"]["code"], -32600)
        self.assertEqual(rpc("x")["error"]["code"], -32600)
        self.assertEqual(rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "x"})["error"]["code"], -32602)
        self.assertEqual(rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_binaries", "arguments": "y"}})["error"]["code"], -32602)
        self.assertIsNone(rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).get("error"))

        for pattern in ("(a+)+$", "(a*)*", "(\\w+\\s?)+", "(a|b+)+"):
            self.assertIsNotNone(_NESTED_QUANTIFIER_RE.search(pattern), pattern)
        for pattern in ("^MZ", "kernel32\\.dll", "(abc)+", "https?://x"):
            self.assertIsNone(_NESTED_QUANTIFIER_RE.search(pattern), pattern)
        strings = ["kernel32.dll-" + "a" * 40 + "!" * 5] * 200
        self.assertEqual(len(mcp_server._regex_filter(re.compile(r"kernel32\.dll"), strings)), 200)
        # Even a pattern that passes the structural filter is stopped by the wall-clock budget.
        mcp_server._REGEX_TIME_BUDGET_S = 0.0
        try:
            with self.assertRaises(ValueError):
                mcp_server._regex_filter(re.compile(r"(?:a+)+b"), ["a" * 30 + "c"] * 5)
        finally:
            mcp_server._REGEX_TIME_BUDGET_S = 3.0
        out = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_hex", "arguments": {"filename": "none.bin"}}})
        self.assertNotIn(web_app.BASE_DIR, out["result"]["content"][0]["text"])

    def test_regex_budget_stops_a_single_catastrophic_search(self) -> None:
        started = time.monotonic()
        # About 2^30 backtracking steps: minutes of CPU time in an uninterrupted search.
        with self.assertRaises(ValueError):
            mcp_server._regex_filter(re.compile(r"(?:a+)+b"), ["a" * 30 + "c"] * 5, budget_s=0.5)
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual(mcp_server._regex_filter(re.compile(r"k\w+32\.dll", re.IGNORECASE), ["KERNEL32.dll", "ntdll.dll", "x" * 513]), ["KERNEL32.dll"])

    def test_keylog_input_is_capped(self) -> None:
        client = admin_client()
        name = "_unit_keylog_cap.pcap"
        path = os.path.join(web_app.manager.uploads_dir, name)
        with open(path, "wb") as f:
            f.write(b"\x00" * 64)
        try:
            resp = client.post(f"/api/pcap/{name}/decrypt", json={"keylog": "x" * (8 * MiB + 1)})
            self.assertEqual(resp.status_code, 413)
        finally:
            os.remove(path)

    def test_background_queue_is_bounded(self) -> None:
        queue = web_app.task_queue
        release = __import__("threading").Event()
        import threading

        blockers = []
        for _ in range(queue._max_pending):
            t = threading.Thread(target=lambda: queue._pool.submit(release.wait), daemon=True)
            t.start()
            blockers.append(t)
        for _ in range(queue._max_pending):
            queue.submit("blocker", "x", lambda: release.wait(30))
        try:
            with self.assertRaises(RuntimeError):
                queue.submit("one-too-many", "x", lambda: None)
        finally:
            release.set()


class TestDeploymentFiles(unittest.TestCase):
    def test_no_secret_hives_or_keys_can_enter_the_image_or_repository(self) -> None:
        root = web_app.BASE_DIR
        dockerignore = open(os.path.join(root, ".dockerignore"), encoding="utf-8").read()
        for pattern in ("examples/rootfs/*/Windows/registry/SAM", "examples/rootfs/*/Windows/registry/SECURITY", ".env", ".sandacquire_keys.json", "sessions/"):
            self.assertIn(pattern, dockerignore)
        gitignore = open(os.path.join(root, ".gitignore"), encoding="utf-8").read()
        for pattern in ("*.pem", "*.key", ".env"):
            self.assertIn(pattern, gitignore)
        collector = open(os.path.join(root, "dllscollector.bat"), encoding="utf-8", errors="replace").read()
        self.assertNotIn("REG SAVE HKLM\\SAM", collector)
        self.assertNotIn("REG SAVE HKLM\\SECURITY", collector)

    def test_ci_is_pinned_to_commit_shas_and_a_supported_toolchain(self) -> None:
        import re

        for wf in ("ci.yml", "release.yml"):
            text = open(os.path.join(root_ci(), ".github", "workflows", wf), encoding="utf-8").read()
            for action in re.findall(r"uses:\s+([\w.-]+/[\w.-]+)@([0-9a-f]+)", text):
                self.assertEqual(len(action[1]), 40, f"{wf}: {action[0]} is not pinned to a commit SHA")
            self.assertNotIn("go-version: \"1.22\"", text)
            self.assertNotIn("pull_request_target", text)

    def test_ci_builds_the_image_and_smoke_tests_the_running_stack(self) -> None:
        compose = "docker compose -f docker-compose.yml -f .github/compose.ci.yml"
        text = open(os.path.join(root_ci(), ".github", "workflows", "ci.yml"), encoding="utf-8").read()
        self.assertIn(f"{compose} up -d --build --wait", text)
        self.assertIn("python3 -B tests/docker_smoke.py", text)
        self.assertIn(f"{compose} down -v --remove-orphans", text)
        self.assertIn("password :).*/\\1 [redacted]", text)  # the per-boot admin password stays out of the CI log
        self.assertNotIn("${{", text)  # nothing that comes from a pull request reaches a shell command
        override = open(os.path.join(root_ci(), ".github", "compose.ci.yml"), encoding="utf-8").read()
        self.assertIn('"127.0.0.1:5099:5050"', override)  # localhost only, as in docker-compose.yml

    def test_runtime_image_contains_no_build_tools(self) -> None:
        text = open(os.path.join(web_app.BASE_DIR, "Dockerfile"), encoding="utf-8").read()
        wheels, windows_rootfs, runtime = text.split("\nFROM ")[1:]  # three stages
        self.assertTrue(wheels.startswith("python:3.12-slim AS wheels\n"))
        self.assertTrue(windows_rootfs.startswith("python:3.12-slim AS windows-rootfs\n"))
        self.assertTrue(runtime.startswith("python:3.12-slim\n"))
        for tool in ("gdb-multiarch", "build-essential", "add-architecture"):
            self.assertNotIn(tool, runtime)
        self.assertNotIn("apt-get install", windows_rootfs)  # the DLL stage downloads two packages and installs nothing
        self.assertIn("--no-index --find-links /wheels", runtime)

    def test_agent_hardening_is_present_in_source(self) -> None:
        agent = os.path.join(web_app.BASE_DIR, "tools", "sandacquire")
        web = open(os.path.join(agent, "web.go"), encoding="utf-8").read()
        self.assertIn("X-SandAcquire-Token", web)
        self.assertIn("subtle.ConstantTimeCompare", web)
        self.assertIn("refusing to serve the UI on", web)
        self.assertIn("ReadHeaderTimeout", web)
        policy = open(os.path.join(agent, "tls_policy.go"), encoding="utf-8").read()
        self.assertIn("chainTrusted(cs)", policy)
        self.assertIn("refusing to connect to", policy)
        source = open(os.path.join(agent, "source_policy.go"), encoding="utf-8").read()
        self.assertIn("refusing to acquire", source)
        darwin = open(os.path.join(agent, "acquire_darwin.go"), encoding="utf-8").read()
        self.assertNotIn("opts.OutPath + \".machcore.tmp\"", darwin)
        self.assertIn("os.MkdirTemp", darwin)
        enroll = open(os.path.join(agent, "peer.go"), encoding="utf-8").read()
        self.assertNotIn("InsecureSkipVerify: true,\n\t\t\t\tVerifyConnection", enroll)
        ui = open(os.path.join(agent, "ui.html"), encoding="utf-8").read()
        self.assertNotIn("onclick=", ui)
        self.assertIn("apiFetch(", ui)

    def test_guard_disables_ipv6_on_the_interface(self) -> None:
        script = open(os.path.join(web_app.BASE_DIR, "docker", "egress-guard", "egress-guard.sh"), encoding="utf-8").read()
        self.assertIn("disable_ipv6", script)
        self.assertIn("ip6tables -w 5 -C OUTPUT", script)


def root_ci() -> str:
    return web_app.BASE_DIR


if __name__ == "__main__":
    unittest.main()
