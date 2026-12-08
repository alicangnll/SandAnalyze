"""Regression tests for the Windows emulation rootfs.

Qiling's Windows backend needs PE-format system DLLs and six registry hives in the rootfs
profile, and a Windows job used to die inside Qiling ("Windows registry directory not found")
whichever of them was missing: the default on a fresh clone, in a Docker rootfs volume filled
from an image built without them, and ever since dllscollector.bat stopped exporting the SAM and
SECURITY hives. Covered here: the Docker image ships Wine's build of the DLLs and the container
entrypoint installs it into any profile that has none (collected DLLs are never replaced, an
interrupted copy is completed, a failure leaves the application usable), missing hives are
generated on demand without touching existing ones, and a rootfs that cannot work stops the job
with instructions that fit the deployment. A job emulates in a private copy of the profile (see
test_rootfs_overlay.py), so the profile itself may be read-only; only the directory that holds the
copies has to be writable.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import shutil
import stat
import struct
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from auth_helpers import admin_client  # noqa: E402
from sandanalyze import rootfs_overlay  # noqa: E402
from sandanalyze import rootfs_setup  # noqa: E402
from sandanalyze import worker  # noqa: E402
from sandanalyze.rootfs_overlay import PREFIX, SCRATCH_DIR, job_rootfs, use_rootfs  # noqa: E402
from sandanalyze.rootfs_setup import (  # noqa: E402
    CORE_DLLS,
    WINDOWS_HIVES,
    WINDOWS_PROFILES,
    RootfsNotReadyError,
    _build_hive,
    _main,
    ensure_windows_registry,
    install_bundled_rootfs,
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
BUNDLED_DLLS = (*CORE_DLLS, "user32.dll")
X64, X86 = WINDOWS_PROFILES["x86_64"], WINDOWS_PROFILES["x86"]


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


def _write(path: str, content: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)


def _system32(rootfs: str) -> str:
    return os.path.join(rootfs, "Windows", "System32")


def _marker(rootfs_dir: str, profile: str) -> str:
    return os.path.join(rootfs_dir, f".installing-{profile}")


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
        self.rootfs = os.path.join(self._tmp.name, X64)
        self.registry = os.path.join(self.rootfs, "Windows", "registry")

    def _install_dlls(self) -> None:
        for dll in CORE_DLLS:
            _write(os.path.join(_system32(self.rootfs), dll), b"")

    def test_status_never_touches_the_filesystem(self) -> None:
        # Nothing is installed, but the directory that would hold a job's private copy can be written.
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": False, "writable": True, "ready": False})
        self.assertFalse(os.path.exists(self.rootfs))

    def test_rootfs_without_dlls_fails_with_instructions_and_creates_nothing(self) -> None:
        with self.assertRaises(RootfsNotReadyError) as ctx:
            prepare_windows_rootfs(self.rootfs)
        message = str(ctx.exception)
        self.assertIn("Windows emulation rootfs is not installed", message)
        self.assertIn("dllscollector.bat", message)
        self.assertIn("bash examples/scripts/setup_windows_rootfs.sh", message)
        self.assertFalse(os.path.exists(self.rootfs))  # nothing is created for a rootfs that cannot work

    def test_missing_hives_are_generated_and_existing_ones_are_kept(self) -> None:
        self._install_dlls()
        for hive in COLLECTED_HIVES:
            _write(os.path.join(self.registry, hive), b"real hive from the collector host")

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
    """A copied rootfs tree is typically owned by the account that copied it, not by the service."""

    def setUp(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(rootfs_overlay._unlock_directories, self._tmp.name)
        self.rootfs_dir = self._tmp.name
        self.rootfs = os.path.join(self.rootfs_dir, X64)
        for dll in CORE_DLLS:
            _write(os.path.join(_system32(self.rootfs), dll), b"")
        prepare_windows_rootfs(self.rootfs)

    def _lock(self, path: str) -> None:
        for base, dirnames, names in os.walk(path):
            for entry in [base, *(os.path.join(base, name) for name in dirnames + names)]:
                if not os.path.islink(entry):
                    os.chmod(entry, 0o555 if os.path.isdir(entry) else 0o444)

    def test_a_read_only_tree_is_ready_because_a_job_emulates_in_its_own_copy(self) -> None:
        self._lock(self.rootfs)
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": True, "writable": True, "ready": True})
        with job_rootfs(self.rootfs_dir, "job1") as view:
            copy = use_rootfs(view, X64)
            prepare_windows_rootfs(copy)
            _write(os.path.join(copy, "registry", "sample_diff.json"), b"registry changes of the job")
            _write(os.path.join(copy, "bin", "sample.exe"), b"sample")
        self.assertEqual(os.listdir(self.rootfs_dir), [X64])  # the job left nothing next to the shared profile
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.rootfs, "registry")).st_mode), 0o555)

    def test_a_directory_that_cannot_hold_the_copies_is_not_ready(self) -> None:
        os.chmod(self.rootfs_dir, 0o555)
        self.addCleanup(os.chmod, self.rootfs_dir, 0o755)
        self.assertEqual(windows_rootfs_state(self.rootfs), {"dlls_present": True, "writable": False, "ready": False})


class TestBundledInstall(unittest.TestCase):
    """The container entrypoint installs the DLL tree shipped with the image into the rootfs volume."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.seed = os.path.join(self._tmp.name, "bundled")
        self.rootfs_dir = os.path.join(self._tmp.name, "rootfs")
        os.makedirs(self.rootfs_dir)
        for profile in WINDOWS_PROFILES.values():
            for name in BUNDLED_DLLS:
                _write(os.path.join(self.seed, profile, "Windows", "System32", name), b"Wine build of " + name.encode())

    def _installed(self, profile: str) -> str:
        return os.path.join(self.rootfs_dir, profile)

    def _snapshot(self, profile: str) -> dict:
        snapshot = {}
        for base, _, names in os.walk(self._installed(profile)):
            for name in names:
                path = os.path.join(base, name)
                stat = os.stat(path)
                snapshot[path] = (stat.st_ino, stat.st_mtime_ns)
        return snapshot

    def test_an_empty_volume_gets_both_profiles_ready(self) -> None:
        results = install_bundled_rootfs(self.seed, self.rootfs_dir)
        for profile in WINDOWS_PROFILES.values():
            with self.subTest(profile=profile):
                self.assertTrue(results[profile].startswith(f"installed {len(BUNDLED_DLLS)} files"), results[profile])
                with open(os.path.join(_system32(self._installed(profile)), "user32.dll"), "rb") as f:
                    self.assertEqual(f.read(), b"Wine build of user32.dll")
                self.assertEqual(sorted(os.listdir(os.path.join(self._installed(profile), "Windows", "registry"))), sorted(WINDOWS_HIVES))
                self.assertEqual(windows_rootfs_state(self._installed(profile))["ready"], True)
                self.assertFalse(os.path.exists(_marker(self.rootfs_dir, profile)))

    def test_a_later_start_changes_nothing(self) -> None:
        install_bundled_rootfs(self.seed, self.rootfs_dir)
        before = {profile: self._snapshot(profile) for profile in WINDOWS_PROFILES.values()}
        self.assertEqual(set(install_bundled_rootfs(self.seed, self.rootfs_dir).values()), {"present"})
        for profile in WINDOWS_PROFILES.values():
            self.assertEqual(self._snapshot(profile), before[profile], profile)

    def test_a_rootfs_collected_on_windows_is_never_replaced(self) -> None:
        for dll in CORE_DLLS:
            _write(os.path.join(_system32(self._installed(X86)), dll), b"collected with dllscollector.bat")
        results = install_bundled_rootfs(self.seed, self.rootfs_dir)
        self.assertEqual(results[X86], "present")
        self.assertEqual(sorted(os.listdir(_system32(self._installed(X86)))), sorted(CORE_DLLS))
        self.assertTrue(results[X64].startswith("installed"))  # the other profile is still filled in

    def test_an_interrupted_install_is_completed(self) -> None:
        install_bundled_rootfs(self.seed, self.rootfs_dir)
        # The copy was cut short after the two files the readiness check looks for.
        os.remove(os.path.join(_system32(self._installed(X64)), "user32.dll"))
        os.makedirs(_marker(self.rootfs_dir, X64))
        self.assertEqual(windows_rootfs_state(self._installed(X64))["ready"], True)  # would look complete

        results = install_bundled_rootfs(self.seed, self.rootfs_dir)

        self.assertTrue(results[X64].startswith("installed 3 files"))
        self.assertTrue(os.path.isfile(os.path.join(_system32(self._installed(X64)), "user32.dll")))
        self.assertFalse(os.path.exists(_marker(self.rootfs_dir, X64)))
        self.assertEqual(results[X86], "present")

    def test_a_profile_that_only_ever_had_the_directory_skeleton_is_filled(self) -> None:
        # An older deployment whose jobs created the skeleton and hives but never had DLLs.
        prepare_windows_rootfs(self._installed(X86), require_dlls=False)
        results = install_bundled_rootfs(self.seed, self.rootfs_dir)
        self.assertTrue(results[X86].startswith("installed 3 files"))
        self.assertEqual(windows_rootfs_state(self._installed(X86))["ready"], True)

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory permissions")
    def test_a_volume_that_cannot_be_written_is_reported_without_stopping_the_other_profile(self) -> None:
        install_bundled_rootfs(self.seed, self.rootfs_dir)
        shutil.rmtree(self._installed(X86))
        os.chmod(self.rootfs_dir, 0o555)
        self.addCleanup(os.chmod, self.rootfs_dir, 0o755)

        results = install_bundled_rootfs(self.seed, self.rootfs_dir)

        self.assertTrue(results[X86].startswith("failed: "), results[X86])
        self.assertIn("Permission denied", results[X86])
        self.assertEqual(results[X64], "present")

    def test_a_profile_missing_from_the_image_is_reported_as_not_bundled(self) -> None:
        shutil.rmtree(os.path.join(self.seed, X86))
        results = install_bundled_rootfs(self.seed, self.rootfs_dir)
        self.assertEqual(results[X86], "not bundled")
        self.assertTrue(results[X64].startswith("installed 3 files"))

    def test_container_entry_point_exits_non_zero_only_when_an_install_failed(self) -> None:
        with mock.patch.object(rootfs_setup, "BUNDLED_ROOTFS", self.seed), mock.patch.object(rootfs_setup, "default_rootfs_dir", return_value=self.rootfs_dir):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(_main(["--install-bundled"]), 0)
            self.assertEqual(len(out.getvalue().splitlines()), 2)  # one line per installed profile
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(_main(["--install-bundled"]), 0)
            self.assertEqual(out.getvalue(), "")  # a later start has nothing to say
        self.assertEqual(_main([]), 2)

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory permissions")
    def test_container_entry_point_fails_when_an_install_fails(self) -> None:
        install_bundled_rootfs(self.seed, self.rootfs_dir)
        shutil.rmtree(self._installed(X86))
        os.chmod(self.rootfs_dir, 0o555)
        self.addCleanup(os.chmod, self.rootfs_dir, 0o755)
        with mock.patch.object(rootfs_setup, "BUNDLED_ROOTFS", self.seed), mock.patch.object(rootfs_setup, "default_rootfs_dir", return_value=self.rootfs_dir):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(_main(["--install-bundled"]), 1)
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        self.assertIn("[!] x86_windows: failed: ", out.getvalue())

    def test_without_a_bundled_rootfs_the_entry_point_does_nothing(self) -> None:
        with mock.patch.object(rootfs_setup, "BUNDLED_ROOTFS", os.path.join(self._tmp.name, "absent")):
            self.assertEqual(_main(["--install-bundled"]), 0)  # a checkout that is not the Docker image


class TestInstructionsFollowTheDeployment(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.rootfs = os.path.join(self._tmp.name, X64)

    def _bundled(self):
        return mock.patch.object(rootfs_setup, "BUNDLED_ROOTFS", self._tmp.name)

    def test_outside_docker_a_missing_rootfs_has_to_be_built_or_collected(self) -> None:
        with self.assertRaises(RootfsNotReadyError) as ctx:
            prepare_windows_rootfs(self.rootfs)
        self.assertIn("bash examples/scripts/setup_windows_rootfs.sh", str(ctx.exception))
        self.assertNotIn("docker compose", str(ctx.exception))

    def test_in_docker_a_missing_install_points_at_the_container_and_its_log(self) -> None:
        with self._bundled(), self.assertRaises(RootfsNotReadyError) as ctx:
            prepare_windows_rootfs(self.rootfs)
        message = str(ctx.exception)
        self.assertIn("bundled with the image", message)
        self.assertIn("docker compose up -d --force-recreate sandanalyze", message)
        self.assertIn("docker compose logs sandanalyze", message)
        self.assertNotIn("dllscollector.bat", message)

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory permissions")
    def test_in_docker_a_rootfs_that_cannot_hold_a_job_copy_points_at_the_ownership_fix(self) -> None:
        for dll in CORE_DLLS:
            _write(os.path.join(_system32(self.rootfs), dll), b"")
        os.chmod(self._tmp.name, 0o555)
        self.addCleanup(os.chmod, self._tmp.name, 0o755)
        config = {"mode": "reverseeasy_pe", "rootfs_base": self._tmp.name, "file_path": "sample.exe", "job_id": "job1"}
        with self._bundled(), self.assertRaises(RootfsNotReadyError) as ctx:
            worker.run_job(config)
        message = str(ctx.exception)
        self.assertIn(f"Emulation rootfs {self._tmp.name} is not writable by the user running SandAnalyze", message)
        self.assertIn("chown -R 10001:10001 /rootfs", message)
        self.assertNotIn("chmod", message)
        self.assertEqual(os.listdir(self._tmp.name), [X64])


class TestJobUsesThePreparation(unittest.TestCase):
    """The real worker subprocess, against a rootfs directory that holds no Windows profile (a fresh clone)."""

    def setUp(self) -> None:
        self.rootfs_dir = _isolate_manager_dirs(self)
        _write(os.path.join(web_app.manager.uploads_dir, "sample.exe"), PE64_STUB)

    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    def test_reverseeasy_without_dlls_stops_with_instructions_in_the_job_log(self) -> None:
        job = _wait(web_app.manager.start_job({"mode": "reverseeasy_pe", "filename": "sample.exe", "arch": "x86_64", "timeout": 5000}))
        self.assertEqual(job.status, "failed")
        log = "\n".join(job.logs)
        self.assertIn("ReverseEasy stopped: Windows emulation rootfs is not installed", log)
        self.assertIn("/x8664_windows/Windows/System32 has no Windows DLLs", log)
        self.assertIn("bash examples/scripts/setup_windows_rootfs.sh", log)
        self.assertNotIn("QlErrorFileNotFound", log)
        self.assertEqual(os.listdir(self.rootfs_dir), ["uploads"])  # no profile directory is created for a job that cannot run

    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    def test_windows_shellcode_prepares_the_registry_in_its_own_copy_and_leaves_nothing_behind(self) -> None:
        prepared = {}

        def spy(rootfs: str, require_dlls: bool = True) -> None:
            prepare_windows_rootfs(rootfs, require_dlls)
            prepared[rootfs] = sorted(os.listdir(os.path.join(rootfs, "Windows", "registry")))

        copy = os.path.join(self.rootfs_dir, SCRATCH_DIR, PREFIX + "job1", X86)
        config = {"mode": "reverseeasy_shellcode", "engine": "reverseeasy", "shellcode_hex": "c3", "arch": "x86", "target_os": "windows", "timeout": 3000, "rootfs_base": self.rootfs_dir, "job_id": "job1"}
        with mock.patch("sandanalyze.reverseeasy.prepare_windows_rootfs", side_effect=spy), open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):
            worker.run_job(config)  # Qiling needs a real output file; its log is not what is tested here

        self.assertEqual(prepared, {copy: sorted(WINDOWS_HIVES)})
        self.assertFalse(os.path.exists(copy))
        self.assertEqual(os.listdir(self.rootfs_dir), ["uploads"])  # no profile and no copy is left behind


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

    def test_status_reports_each_windows_profile_and_where_dlls_come_from(self) -> None:
        status = admin_client().get("/api/status").get_json()
        self.assertEqual(sorted(status["windows_rootfs"]), ["x86", "x86_64"])
        for state in status["windows_rootfs"].values():
            self.assertEqual(set(state), {"dlls_present", "writable", "ready"})
            self.assertEqual(state["ready"], state["dlls_present"] and state["writable"])
        self.assertEqual(status["windows_rootfs_ready"], any(s["ready"] for s in status["windows_rootfs"].values()))
        self.assertIs(status["windows_rootfs_bundled"], False)  # the test suite does not run inside the image
