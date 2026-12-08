"""Tests for what the Docker smoke test relies on: the PE it uploads and how it finds the password.

The smoke test itself (``tests/docker_smoke.py``) needs a running stack and is started by CI in
its own job; here the pieces are checked that do not need one.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import tempfile
import unittest

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from sandanalyze import worker  # noqa: E402
from sandanalyze.inspector import inspect_binary  # noqa: E402
from sandanalyze.rootfs_overlay import remove_stale_overlays  # noqa: E402
from sandanalyze.rootfs_setup import WINDOWS_PROFILES  # noqa: E402
from docker_smoke import SmokeFailure, password_in  # noqa: E402
from pe_fixture import build_pe  # noqa: E402

try:
    import pefile  # noqa: E402

    HAS_PEFILE = True
except ImportError:  # pragma: no cover
    HAS_PEFILE = False


class TestPeFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "exit_process.exe")
        self.report_path = os.path.join(tmp.name, "report.json")
        with open(self.path, "wb") as f:
            f.write(build_pe())

    @unittest.skipUnless(HAS_PEFILE, "pefile is not installed")
    def test_it_is_a_small_64_bit_console_program_importing_only_exit_process(self) -> None:
        pe = pefile.PE(self.path)
        self.assertEqual((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem), (0x8664, 0x20B, 3))
        self.assertEqual({entry.dll.lower(): [imp.name for imp in entry.imports] for entry in pe.DIRECTORY_ENTRY_IMPORT}, {b"kernel32.dll": [b"ExitProcess"]})
        self.assertEqual([section.Name.rstrip(b"\0") for section in pe.sections], [b".text", b".idata"])
        self.assertLess(os.path.getsize(self.path), 4096)

    def test_the_inspector_sees_a_64_bit_pe(self) -> None:
        meta = inspect_binary(self.path)
        self.assertEqual((meta.get("format"), meta.get("bits"), meta.get("arch")), ("PE (EXE)", 64, "x86_64"))
        self.assertEqual([(item["dll"], item["functions"]) for item in meta.get("imports", [])], [("kernel32.dll", ["ExitProcess"])])

    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    def test_reverseeasy_runs_it_to_exit_process(self) -> None:
        rootfs = os.path.join(web_app.manager.project_root, "examples", "rootfs")
        dlls = os.path.join(rootfs, WINDOWS_PROFILES["x86_64"], "Windows", "System32")
        if not all(os.path.isfile(os.path.join(dlls, name)) for name in ("ntdll.dll", "kernel32.dll")):
            self.skipTest("the Windows rootfs of this checkout has no DLLs")
        self.addCleanup(remove_stale_overlays, rootfs)

        with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):  # Qiling's log
            rc = worker.run_job({"mode": "reverseeasy_pe", "engine": "reverseeasy", "file_path": self.path, "rootfs_base": rootfs, "job_id": "pefixture0", "timeout": 20000, "report_path": self.report_path})

        self.assertEqual(rc, 0)
        with open(self.report_path, encoding="utf-8") as f:
            report = json.load(f)
        self.assertEqual([api["api"] for api in report["apis"]], ["ExitProcess"])
        self.assertEqual(report["errors"], [])


class TestAdminPassword(unittest.TestCase):
    def test_it_is_taken_from_the_last_banner_and_from_nowhere_else(self) -> None:
        log = (
            "[INFO] Booting worker\n"
            " SandAnalyze bootstrap admin account (regenerated on every start)\n"
            "   username : admin\n"
            "   password : first-start\n"
            "===\n"
            "[+] a job log line that mentions a password : is not one\n"
            "[INFO] Booting worker\n"
            "   password : second-start\n"
            "===\n"
        )
        self.assertEqual(password_in(log), "second-start")

    def test_a_log_without_a_banner_is_reported(self) -> None:
        with self.assertRaises(SmokeFailure) as ctx:
            password_in("username : admin\nnothing else\n")
        self.assertEqual(str(ctx.exception), "the bootstrap admin password is not in the container log")


if __name__ == "__main__":
    unittest.main()
