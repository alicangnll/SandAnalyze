"""Regression tests for the Windows emulation rootfs preparation.

A Windows job used to die inside Qiling ("Windows registry directory not found") whenever the
rootfs profile lacked registry hives: the default on a fresh clone, in a Docker rootfs volume
filled from an image built without dllscollector.bat output, and ever since dllscollector.bat
stopped exporting the SAM / SECURITY hives. Missing hives are now generated on demand, an
existing hive is never touched, and a rootfs without DLLs (or one the service cannot write to)
stops the job with instructions instead of a raw loader error.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import importlib.util
import io
import os
import struct
import tempfile
import time
import unittest

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from auth_helpers import admin_client  # noqa: E402
from sandanalyze.rootfs_setup import (  # noqa: E402
    CORE_DLLS,
    WINDOWS_HIVES,
    RootfsNotReadyError,
    _build_hive,
    ensure_windows_registry,
    prepare_windows_rootfs,
    windows_rootfs_state,
)

try:
    from Registry import Registry  # the hive parser Qiling uses

    HAS_REGISTRY = True
except ImportError:  # pragma: no cover
    HAS_REGISTRY = False

COLLECTED_HIVES = ("SYSTEM", "SOFTWARE", "HARDWARE", "NTUSER.DAT")  # what dllscollector.bat exports
SYNTHETIC_HIVES = ("SAM", "SECURITY")


def _xor_checksum(data: bytes) -> int:
    checksum = 0
    for offset in range(0, 0x1FC, 4):
        checksum ^= struct.unpack_from("<I", data, offset)[0]
    return checksum


def _wait(job):
    for _ in range(600):
        if job.status in ("completed", "failed", "stopped"):
            return job
        time.sleep(0.05)
    web_app.manager.stop_job(job.id)
    raise AssertionError("job did not finish")


def _isolate_manager_dirs(testcase: unittest.TestCase) -> str:
    """Point the sandbox manager at an empty rootfs directory (a fresh clone) and return it."""
    tmp = tempfile.TemporaryDirectory()
    testcase.addCleanup(tmp.cleanup)
    uploads = os.path.join(tmp.name, "uploads")
    os.makedirs(uploads)
    for attr, value in (("rootfs_dir", tmp.name), ("uploads_dir", uploads)):
        testcase.addCleanup(setattr, web_app.manager, attr, getattr(web_app.manager, attr))
        setattr(web_app.manager, attr, value)
    return tmp.name


PE64_STUB = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00" + struct.pack("<H", 0x8664) + b"\x00" * 66


class TestHiveGeneration(unittest.TestCase):
    def test_every_hive_is_a_complete_regf_file_with_an_empty_root_key(self) -> None:
        for hive in WINDOWS_HIVES:
            data = _build_hive(hive)
            self.assertEqual(len(data), 0x2000, hive)
            self.assertEqual(data[:4], b"regf")
            self.assertEqual(struct.unpack_from("<I", data, 0x1FC)[0], _xor_checksum(data), hive)
            self.assertEqual(data[0x1000:0x1004], b"hbin")
            self.assertEqual(data[0x1024:0x1026], b"nk", hive)  # root cell at hbin offset 0x20

    @unittest.skipUnless(HAS_REGISTRY, "python-registry is not installed")
    def test_generated_hives_are_parsed_by_qilings_hive_parser(self) -> None:
        for hive in WINDOWS_HIVES:
            with self.subTest(hive=hive):
                root = Registry.Registry(io.BytesIO(_build_hive(hive))).root()
                self.assertEqual(root.name(), hive)
                self.assertEqual(list(root.subkeys()), [])
                self.assertEqual(list(root.values()), [])


class TestRootfsPreparation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.rootfs = os.path.join(self._tmp.name, "x8664_windows")
        self.registry = os.path.join(self.rootfs, "Windows", "registry")

    def _install_dlls(self) -> None:
        system32 = os.path.join(self.rootfs, "Windows", "System32")
        os.makedirs(system32, exist_ok=True)
        for dll in CORE_DLLS:
            open(os.path.join(system32, dll), "wb").close()

    def test_status_never_touches_the_filesystem(self) -> None:
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": False, "writable": False, "ready": False})
        self.assertFalse(os.path.exists(self.rootfs))

    def test_rootfs_without_dlls_fails_with_import_instructions(self) -> None:
        with self.assertRaises(RootfsNotReadyError) as ctx:
            prepare_windows_rootfs(self.rootfs)
        message = str(ctx.exception)
        self.assertIn("Windows emulation rootfs is not installed", message)
        self.assertIn("dllscollector.bat", message)
        self.assertIn("docker compose cp ./examples/rootfs/x8664_windows/. sandanalyze:/app/examples/rootfs/x8664_windows/", message)
        self.assertIn("chown -R 10001:10001 /rootfs", message)
        self.assertFalse(os.path.exists(self.rootfs))  # nothing is created for a rootfs that cannot work

    def test_missing_hives_are_generated_and_existing_ones_are_kept(self) -> None:
        self._install_dlls()
        os.makedirs(self.registry)
        for hive in COLLECTED_HIVES:
            with open(os.path.join(self.registry, hive), "wb") as f:
                f.write(b"real hive from the collector host")

        prepare_windows_rootfs(self.rootfs)

        self.assertEqual(sorted(os.listdir(self.registry)), sorted(WINDOWS_HIVES))
        for hive in COLLECTED_HIVES:
            with open(os.path.join(self.registry, hive), "rb") as f:
                self.assertEqual(f.read(), b"real hive from the collector host", hive)
        for hive in SYNTHETIC_HIVES:
            with open(os.path.join(self.registry, hive), "rb") as f:
                self.assertEqual(f.read(), _build_hive(hive))
        self.assertEqual(sorted(os.listdir(self.rootfs)), ["Windows", "bin", "registry"])
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": True, "writable": True, "ready": True})

    def test_second_run_writes_nothing_and_leaves_no_temporary_file(self) -> None:
        self._install_dlls()
        prepare_windows_rootfs(self.rootfs)
        before = {name: os.stat(os.path.join(self.registry, name)).st_ino for name in os.listdir(self.registry)}
        self.assertEqual(ensure_windows_registry(self.rootfs), [])
        self.assertEqual({name: os.stat(os.path.join(self.registry, name)).st_ino for name in os.listdir(self.registry)}, before)
        self.assertEqual(sorted(os.listdir(self.registry)), sorted(WINDOWS_HIVES))

    def test_shellcode_needs_no_dlls_but_pe_does(self) -> None:
        prepare_windows_rootfs(self.rootfs, require_dlls=False)
        self.assertEqual(sorted(os.listdir(self.registry)), sorted(WINDOWS_HIVES))
        with self.assertRaises(RootfsNotReadyError):
            prepare_windows_rootfs(self.rootfs)
        self._install_dlls()
        prepare_windows_rootfs(self.rootfs)


class TestRootfsNotWritable(unittest.TestCase):
    """`docker compose cp` leaves the copied tree owned by the operator account, not by the service."""

    SUBDIRS = ("", "bin", "registry", "Windows", "Windows/registry", "Windows/System32")

    def setUp(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.rootfs = os.path.join(self._tmp.name, "x8664_windows")
        system32 = os.path.join(self.rootfs, "Windows", "System32")
        os.makedirs(system32, exist_ok=True)
        for dll in CORE_DLLS:
            open(os.path.join(system32, dll), "wb").close()
        prepare_windows_rootfs(self.rootfs)

    def _chmod(self, mode: int) -> None:
        for sub in self.SUBDIRS:
            os.chmod(os.path.join(self.rootfs, sub), mode)

    def test_copied_tree_fails_with_the_ownership_fix(self) -> None:
        self._chmod(0o555)
        self.addCleanup(self._chmod, 0o755)
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": True, "writable": False, "ready": False})
        with self.assertRaises(RootfsNotReadyError) as ctx:
            prepare_windows_rootfs(self.rootfs)
        message = str(ctx.exception)
        self.assertIn("is not writable by the user running SandAnalyze", message)
        self.assertIn("chown -R 10001:10001 /rootfs", message)
        self.assertNotIn("dllscollector.bat", message)

    def test_hive_that_cannot_be_written_is_reported_the_same_way(self) -> None:
        registry = os.path.join(self.rootfs, "Windows", "registry")
        os.remove(os.path.join(registry, "SAM"))
        os.chmod(registry, 0o555)
        self.addCleanup(os.chmod, registry, 0o755)
        with self.assertRaises(RootfsNotReadyError) as ctx:
            prepare_windows_rootfs(self.rootfs)
        self.assertIn("is not writable by the user running SandAnalyze", str(ctx.exception))

    def test_copy_merged_into_an_existing_profile_is_detected(self) -> None:
        # The profile directory existed before (created by the service), the copy re-created bin/
        # and registry/ inside it with the operator's ownership.
        for sub in ("bin", "registry"):
            os.chmod(os.path.join(self.rootfs, sub), 0o555)
            self.addCleanup(os.chmod, os.path.join(self.rootfs, sub), 0o755)
        self.assertTrue(os.access(self.rootfs, os.W_OK))
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": True, "writable": False, "ready": False})
        with self.assertRaises(RootfsNotReadyError):
            prepare_windows_rootfs(self.rootfs)


class TestJobUsesThePreparation(unittest.TestCase):
    """The real worker subprocess, against a rootfs directory that holds no Windows profile (a fresh clone)."""

    def setUp(self) -> None:
        self.rootfs_dir = _isolate_manager_dirs(self)
        with open(os.path.join(web_app.manager.uploads_dir, "sample.exe"), "wb") as f:
            f.write(PE64_STUB)

    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    def test_reverseeasy_without_dlls_stops_with_instructions_in_the_job_log(self) -> None:
        job = _wait(web_app.manager.start_job({"mode": "reverseeasy_pe", "filename": "sample.exe", "arch": "x86_64", "timeout": 5000}))
        self.assertEqual(job.status, "failed")
        log = "\n".join(job.logs)
        self.assertIn("ReverseEasy stopped: Windows emulation rootfs is not installed", log)
        self.assertIn("/x8664_windows/Windows/System32 has no Windows DLLs", log)
        self.assertIn("docker compose cp ./examples/rootfs/x8664_windows/. sandanalyze:/app/examples/rootfs/x8664_windows/", log)
        self.assertNotIn("QlErrorFileNotFound", log)
        self.assertEqual(os.listdir(self.rootfs_dir), ["uploads"])  # no profile directory is created for a job that cannot run

    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    def test_windows_shellcode_run_prepares_the_registry_without_dlls(self) -> None:
        job = _wait(web_app.manager.start_job({"mode": "reverseeasy_shellcode", "shellcode_hex": "c3", "arch": "x86", "target_os": "windows", "timeout": 3000}))
        registry = os.path.join(self.rootfs_dir, "x86_windows", "Windows", "registry")
        self.assertEqual(sorted(os.listdir(registry)), sorted(WINDOWS_HIVES))
        self.assertNotIn("Windows emulation rootfs", "\n".join(job.logs))


class TestShellcodeValuesAndStatus(unittest.TestCase):
    def setUp(self) -> None:
        _isolate_manager_dirs(self)

    def test_shellcode_values_cannot_name_a_rootfs_directory(self) -> None:
        for field, value in (("target_os", "../../cases/x"), ("arch", "../../cases/x"), ("target_os", "WINDOWS/.."), ("arch", "x86_64/x")):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                web_app.manager.start_job({"mode": "reverseeasy_shellcode", "shellcode_hex": "90", field: value})

    def test_shellcode_defaults_and_uppercase_values_are_accepted(self) -> None:
        cases = (
            ("reverseeasy_shellcode", {}, "windows/x86"),
            ("shellcode", {}, "linux/x86"),
            ("reverseeasy_shellcode", {"arch": "", "target_os": ""}, "windows/x86"),
            ("reverseeasy_shellcode", {"arch": "X86_64", "target_os": "Linux"}, "linux/x86_64"),
        )
        for mode, extra, expected in cases:
            with self.subTest(mode=mode, extra=extra):
                job = web_app.manager.start_job({"mode": mode, "shellcode_hex": "90", "timeout": 3000, **extra})
                self.assertEqual(job.target, f"shellcode ({expected})")
                self.assertIn(_wait(job).status, ("completed", "failed"))  # a refused value never reaches a running job

    def test_status_reports_each_windows_profile(self) -> None:
        status = admin_client().get("/api/status").get_json()
        self.assertEqual(sorted(status["windows_rootfs"]), ["x86", "x86_64"])
        for state in status["windows_rootfs"].values():
            self.assertEqual(set(state), {"dlls_present", "writable", "ready"})
            self.assertEqual(state["ready"], state["dlls_present"] and state["writable"])
        self.assertEqual(status["windows_rootfs_ready"], any(s["ready"] for s in status["windows_rootfs"].values()))
