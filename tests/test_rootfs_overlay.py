"""Regression tests for the private rootfs every emulation job runs in.

Qiling writes into the rootfs it is given (the sample copy in bin/, registry changes, whatever the
emulated program creates), and every job used to be given the shared tree: one sample could leave
files behind for later jobs and for every other case analysed on the same server. Each job now gets
a real scratch copy of only the profiles it opens, in a hidden directory next to them, deleted when
the job ends. Covered here: what is copied and what is not, independence from the shared tree, a
sample that locks its own copy or points out of it, jobs that are killed, a restart over their
leftovers, and a rootfs directory that cannot hold the copies.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import os
import pty
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from sandanalyze import rootfs_overlay  # noqa: E402
from sandanalyze import rootfs_setup  # noqa: E402
from sandanalyze import worker  # noqa: E402
from sandanalyze.engine import SandboxJob, SandboxManager  # noqa: E402
from sandanalyze.qdb_manager import QdbManager, QdbSession  # noqa: E402
from sandanalyze.rootfs_overlay import (  # noqa: E402
    PREFIX,
    SCRATCH_DIR,
    job_rootfs,
    overlay_path,
    remove_stale_overlays,
    shared_path,
    use_rootfs,
)
from sandanalyze.rootfs_setup import RootfsNotReadyError, prepare_windows_rootfs  # noqa: E402

IS_ROOT = os.geteuid() == 0
X64 = rootfs_setup.WINDOWS_PROFILES["x86_64"]
ANDROID, LINUX = "arm64_android6", "x8664_linux"
PROFILES = (X64, ANDROID, LINUX)


def _write(path: str, content: bytes, mode: int = 0o644) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)
    os.chmod(path, mode)


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _scratch(rootfs: str) -> str:
    return os.path.join(rootfs, SCRATCH_DIR)


def _copies(rootfs: str) -> list[str] | None:
    """Names inside the directory that holds the copies; None when that directory does not exist."""
    return sorted(os.listdir(_scratch(rootfs))) if os.path.isdir(_scratch(rootfs)) else None


def _tree(rootfs: str, profile: str = "") -> dict[str, tuple[int, int, bytes]]:
    """Path relative to `rootfs` -> (mode, size, content) of every file below `profile`."""
    tree = {}
    top = os.path.join(rootfs, profile)
    for base, _, names in os.walk(top):
        for name in names:
            path = os.path.join(base, name)
            if not os.path.islink(path):
                info = os.stat(path)
                tree[os.path.relpath(path, rootfs)] = (stat.S_IMODE(info.st_mode), info.st_size, _read(path))
    return tree


class SharedRootfs:
    """A project directory whose shared rootfs holds one Windows, one Android and one Linux profile."""

    def __init__(self, testcase: unittest.TestCase) -> None:
        tmp = tempfile.TemporaryDirectory()
        testcase.addCleanup(tmp.cleanup)
        self.project = tmp.name
        self.rootfs = os.path.join(self.project, "examples", "rootfs")
        self.uploads = os.path.join(self.project, "uploads")
        os.makedirs(self.uploads)
        _write(os.path.join(self.rootfs, X64, "Windows", "System32", "ntdll.dll"), b"shared dll")
        _write(os.path.join(self.rootfs, X64, "Windows", "System32", "kernel32.dll"), b"shared dll")
        _write(os.path.join(self.rootfs, X64, "Windows", "registry", "SYSTEM"), b"shared hive")
        _write(os.path.join(self.rootfs, X64, "bin", "old_sample.exe"), b"left by an earlier job")
        _write(os.path.join(self.rootfs, X64, "registry", "old_diff.json"), b"left by an earlier job")
        _write(os.path.join(self.rootfs, ANDROID, "system", "bin", "linker64"), b"linker")
        _write(os.path.join(self.rootfs, LINUX, "bin", "hello"), b"\x7fELF", 0o755)
        self.outside = os.path.join(self.project, "outside")
        _write(os.path.join(self.outside, "keep.txt"), b"keep")
        os.chmod(self.outside, 0o755)


class TestScratchCopy(unittest.TestCase):
    def setUp(self) -> None:
        self.shared = SharedRootfs(self)
        self.rootfs = self.shared.rootfs
        self.before = _tree(self.rootfs)

    def test_a_job_only_gets_the_profiles_it_opens_next_to_the_shared_ones(self) -> None:
        with job_rootfs(self.rootfs, "job1") as view:
            self.assertEqual(view, os.path.join(self.rootfs, SCRATCH_DIR, PREFIX + "job1"))
            self.assertEqual(os.listdir(view), ["pid"])  # nothing is copied before it is opened
            windows = use_rootfs(view, X64)
            self.assertEqual((windows, sorted(os.listdir(view))), (os.path.join(view, X64), sorted([X64, "pid"])))
            self.assertEqual(_read(os.path.join(windows, "Windows", "System32", "ntdll.dll")), b"shared dll")
            self.assertEqual(_read(os.path.join(windows, "registry", "old_diff.json")), b"left by an earlier job")
            use_rootfs(view, ANDROID)
            self.assertEqual(set(os.listdir(view)), {ANDROID, X64, "pid"})  # the Linux profile is never opened
        self.assertIsNone(_copies(self.rootfs))  # the directory that held the copy is gone as well
        self.assertEqual(sorted(os.listdir(self.rootfs)), sorted(PROFILES))

    def test_what_the_job_writes_never_reaches_the_shared_tree(self) -> None:
        with job_rootfs(self.rootfs, "job1") as view:
            windows = use_rootfs(view, X64)
            _write(os.path.join(windows, "bin", "old_sample.exe"), b"replaced")
            _write(os.path.join(windows, "bin", "dropped.exe"), b"dropped by the sample")
            _write(os.path.join(windows, "registry", "new_diff.json"), b"registry changes")
            os.remove(os.path.join(windows, "Windows", "registry", "SYSTEM"))
        self.assertEqual(_tree(self.rootfs), self.before)

    def test_the_copy_is_a_real_copy(self) -> None:
        shared = os.path.join(self.rootfs, X64, "Windows", "System32", "ntdll.dll")
        with job_rootfs(self.rootfs, "job1") as view:
            copy = os.path.join(use_rootfs(view, X64), "Windows", "System32", "ntdll.dll")
            self.assertFalse(os.path.islink(copy))
            self.assertNotEqual(os.stat(copy).st_ino, os.stat(shared).st_ino)
            self.assertEqual(os.stat(copy).st_nlink, 1)
            _write(copy, b"changed", 0o600)
        self.assertEqual((stat.S_IMODE(os.stat(shared).st_mode), _read(shared)), (0o644, b"shared dll"))

    def test_the_copy_of_a_locked_shared_tree_is_writable(self) -> None:
        if IS_ROOT:
            self.skipTest("root ignores file permissions")
        self.addCleanup(rootfs_overlay._unlock_directories, self.rootfs)
        for base, dirnames, names in os.walk(self.rootfs):
            for path in [os.path.join(base, name) for name in dirnames + names]:
                if not os.path.islink(path):
                    os.chmod(path, stat.S_IMODE(os.lstat(path).st_mode) & ~0o222)
        self.before = _tree(self.rootfs)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.rootfs, LINUX, "bin", "hello")).st_mode), 0o555)

        with job_rootfs(self.rootfs, "job1") as view:
            linux = use_rootfs(view, LINUX)
            hello = os.path.join(linux, "bin", "hello")
            self.assertEqual((stat.S_IMODE(os.stat(linux).st_mode), stat.S_IMODE(os.stat(hello).st_mode)), (0o755, 0o755))
            _write(hello, b"\x7fELF changed")  # the shared tree keeps this very file read-only
            _write(os.path.join(linux, "bin", "dropped"), b"dropped by the sample")
        self.assertEqual(_tree(self.rootfs), self.before)

    def test_a_profile_is_copied_once_per_job(self) -> None:
        with job_rootfs(self.rootfs, "job1") as view:
            windows = use_rootfs(view, X64)
            os.remove(os.path.join(windows, "Windows", "registry", "SYSTEM"))
            self.assertEqual(use_rootfs(view, X64), windows)
            self.assertFalse(os.path.exists(os.path.join(windows, "Windows", "registry", "SYSTEM")))

    def test_a_leftover_of_an_earlier_job_with_the_same_id_is_not_reused(self) -> None:
        _write(os.path.join(_scratch(self.rootfs), PREFIX + "job1", LINUX, "bin", "hello"), b"left over")
        with job_rootfs(self.rootfs, "job1") as view:
            self.assertEqual(os.listdir(view), ["pid"])

    def test_without_a_usable_id_the_copy_still_gets_its_own_directory(self) -> None:
        for job_id in (None, "", "../../cases", "x" * 65):
            with self.subTest(job_id=job_id):
                self.assertIsNone(overlay_path(job_id, self.rootfs))
                with job_rootfs(self.rootfs, job_id) as view:
                    self.assertEqual(os.path.dirname(view), _scratch(self.rootfs))
                    self.assertTrue(os.path.basename(view).startswith(PREFIX))
        self.assertEqual(overlay_path("qdb_20260101_000000_abc123", self.rootfs), os.path.join(self.rootfs, SCRATCH_DIR, PREFIX + "qdb_20260101_000000_abc123"))
        self.assertIsNone(_copies(self.rootfs))

    def test_without_a_rootfs_directory_the_job_sees_it_as_it_did_before(self) -> None:
        missing = os.path.join(self.shared.project, "missing")
        with job_rootfs(missing, "job1") as view:
            self.assertEqual(view, missing)
            self.assertEqual(use_rootfs(view, X64), os.path.join(missing, X64))
        self.assertEqual(sorted(os.listdir(self.shared.project)), ["examples", "outside", "uploads"])

    def test_instructions_name_the_shared_directory_not_the_copy(self) -> None:
        with job_rootfs(self.rootfs, "job1") as view:
            windows = use_rootfs(view, X64)
            shared = os.path.join(self.rootfs, X64)
            self.assertEqual(shared_path(windows), shared)
            self.assertEqual(shared_path(os.path.join(windows, "Windows", "System32")), os.path.join(shared, "Windows", "System32"))
            self.assertEqual(shared_path(os.path.join(shared, "Windows")), os.path.join(shared, "Windows"))
            self.assertEqual(shared_path("/somewhere/else"), "/somewhere/else")
            os.remove(os.path.join(windows, "Windows", "System32", "kernel32.dll"))
            with self.assertRaises(RootfsNotReadyError) as ctx:
                prepare_windows_rootfs(windows)
            message = str(ctx.exception)
            self.assertIn(f"{shared}/Windows/System32 has no Windows DLLs", message)
            self.assertNotIn(SCRATCH_DIR, message)


class TestWhatASampleLeavesBehind(unittest.TestCase):
    def setUp(self) -> None:
        self.shared = SharedRootfs(self)
        self.rootfs = self.shared.rootfs

    def test_a_copy_the_sample_locked_or_pointing_out_of_itself_is_deleted_all_the_same(self) -> None:
        if IS_ROOT:
            self.skipTest("root ignores file permissions")
        outside = self.shared.outside
        with job_rootfs(self.rootfs, "job1") as view:
            linux = use_rootfs(view, LINUX)
            _write(os.path.join(linux, "var", "locked", "payload"), b"payload")
            os.chmod(os.path.join(linux, "var", "locked"), 0o000)  # Qiling maps the guest's chmod onto the host
            os.chmod(os.path.join(linux, "bin"), 0o555)
            os.symlink(outside, os.path.join(linux, "escape"))
            os.symlink(os.path.join(linux, "var", "nowhere"), os.path.join(linux, "dangling"))
            os.mkfifo(os.path.join(linux, "pipe"))
            self.assertFalse(os.access(os.path.join(linux, "var", "locked"), os.R_OK))
        self.assertFalse(os.path.exists(view))
        self.assertIsNone(_copies(self.rootfs))
        self.assertEqual(os.listdir(outside), ["keep.txt"])
        self.assertEqual(_read(os.path.join(outside, "keep.txt")), b"keep")
        self.assertEqual(stat.S_IMODE(os.stat(outside).st_mode), 0o755)  # a link out of the copy is not followed

    def test_copies_of_jobs_that_are_over_are_swept_and_ones_that_may_run_are_kept(self) -> None:
        place = _scratch(self.rootfs)
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        now = time.time()

        def leftover(name: str, pid: int | None, mtime: float) -> str:
            path = os.path.join(place, PREFIX + name)
            _write(os.path.join(path, LINUX, "bin", "hello"), b"\x7fELF")
            if pid is not None:
                _write(os.path.join(path, "pid"), str(pid).encode())
            os.utime(path, (mtime, mtime))
            return path

        swept = [
            leftover("dead", dead.pid, now - 120),
            leftover("never_started", None, now - 120),  # no process id was ever written
            leftover("recycled_id", os.getpid(), now - 2 * 24 * 3600),  # another process has the id by now
        ]
        kept = [
            leftover("running", os.getpid(), now - 120),
            leftover("starting", None, now),  # too young to tell
        ]
        _write(os.path.join(place, "notes.txt"), b"not a copy")
        os.symlink(self.shared.outside, os.path.join(place, PREFIX + "link"))

        self.assertEqual(remove_stale_overlays(self.rootfs), 3)

        self.assertFalse(any(os.path.exists(path) for path in swept))
        self.assertTrue(all(os.path.exists(path) for path in kept))
        self.assertEqual(sorted(os.listdir(place)), sorted([PREFIX + "link", PREFIX + "running", PREFIX + "starting", "notes.txt"]))
        self.assertTrue(os.path.islink(os.path.join(place, PREFIX + "link")))
        self.assertEqual(stat.S_IMODE(os.stat(self.shared.outside).st_mode), 0o755)

    def test_a_job_that_cannot_get_its_copy_stops_with_instructions(self) -> None:
        if IS_ROOT:
            self.skipTest("root ignores directory permissions")
        os.chmod(self.rootfs, 0o555)
        self.addCleanup(os.chmod, self.rootfs, 0o755)
        config = {"mode": "linux_x86_64", "rootfs_base": self.rootfs, "file_path": "sample.elf", "job_id": "job1"}

        with mock.patch.object(worker, "_run_qiling") as emulate:
            with self.assertRaises(RootfsNotReadyError) as ctx:
                worker.run_job(config)
        message = str(ctx.exception)
        self.assertIn(f"Emulation rootfs {self.rootfs} is not writable by the user running SandAnalyze", message)
        self.assertIn("private copy of the rootfs", message)
        self.assertIn("chmod -R u+w examples/rootfs", message)
        self.assertNotIn("docker", message)
        emulate.assert_not_called()

        with mock.patch.object(rootfs_setup, "BUNDLED_ROOTFS", self.shared.project), self.assertRaises(RootfsNotReadyError) as ctx:
            worker.run_job({**config, "mode": "reverseeasy_pe", "engine": "reverseeasy"})
        message = str(ctx.exception)
        self.assertIn("chown -R 10001:10001 /rootfs", message)
        self.assertNotIn("chmod", message)
        self.assertEqual(sorted(os.listdir(self.rootfs)), sorted(PROFILES))


class TestJobsThroughTheServer(unittest.TestCase):
    """The job manager and the debugger sessions start the workers; what those leave behind is checked here."""

    def setUp(self) -> None:
        self.shared = SharedRootfs(self)
        self.rootfs = self.shared.rootfs
        self.before = self.shared_files()
        for attr, value in (("rootfs_dir", self.rootfs), ("uploads_dir", self.shared.uploads)):
            self.addCleanup(setattr, web_app.manager, attr, getattr(web_app.manager, attr))
            setattr(web_app.manager, attr, value)

    def shared_files(self) -> dict[str, tuple[int, int, bytes]]:
        """The shared tree without the directory that holds the copies."""
        return {name: value for name, value in _tree(self.rootfs).items() if not name.startswith(SCRATCH_DIR + os.sep)}

    def _finish(self, job: SandboxJob) -> SandboxJob:
        self.addCleanup(job._process.stdout.close)
        for _ in range(600):
            if job.status in ("completed", "failed", "stopped") and PREFIX + job.id not in (_copies(self.rootfs) or []):
                return job
            time.sleep(0.05)
        web_app.manager.stop_job(job.id)
        self.fail("job did not finish")

    def _leftover(self, name: str, pid: int | None, mtime: float) -> str:
        path = os.path.join(_scratch(self.rootfs), PREFIX + name)
        _write(os.path.join(path, X64, "Windows", "System32", "ntdll.dll"), b"copy of the shared dll")
        if pid is not None:
            _write(os.path.join(path, "pid"), str(pid).encode())
        os.utime(path, (mtime, mtime))
        return path

    def test_the_worker_runs_whatever_engine_on_a_scratch_rootfs(self) -> None:
        seen: list[str] = []

        def emulate(config: dict, *args: object) -> int:
            seen.append(config["rootfs_base"])
            _write(os.path.join(config["rootfs_base"], X64, "bin", "dropped.exe"), b"dropped by the sample")
            return 0

        with mock.patch.object(worker, "_run_qiling", emulate), mock.patch("sandanalyze.reverseeasy.run_reverseeasy", emulate):
            for config in ({"mode": "windows_sandbox"}, {"mode": "reverseeasy_pe", "engine": "reverseeasy"}):
                with self.subTest(mode=config["mode"]):
                    rc = worker.run_job({**config, "rootfs_base": self.rootfs, "file_path": "sample.exe", "job_id": "job1"})
                    self.assertEqual(rc, 0)
        self.assertEqual(len(seen), 2)
        for view in seen:
            self.assertEqual(os.path.dirname(view), _scratch(self.rootfs))
            self.assertFalse(os.path.exists(view))
        self.assertEqual(_tree(self.rootfs), self.before)

    def test_the_server_deletes_the_copy_of_a_worker_that_was_killed(self) -> None:
        job = SandboxJob(id="killed0000", engine="qiling", mode="windows_sandbox", target="sample.exe", debugger="none", report_path="")
        job._process = subprocess.Popen([sys.executable, "-c", "print('[=] emulating', flush=True); import time; time.sleep(30)"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(job._process.stdout.close)
        self.addCleanup(job._process.kill)
        self.assertEqual(job._process.stdout.readline().strip(), "[=] emulating")
        _write(os.path.join(overlay_path(job.id, self.rootfs), X64, "bin", "sample.exe"), b"sample")
        web_app.manager._jobs[job.id] = job

        web_app.manager.stop_job(job.id)
        web_app.manager._stream_output(job, job._process)

        self.assertEqual(job.status, "stopped")
        self.assertNotEqual(job.return_code, 0)
        self.assertEqual(job.logs, ["[!] Terminating job..."])
        self.assertIsNone(_copies(self.rootfs))
        self.assertEqual(_tree(self.rootfs), self.before)

    def test_a_restart_removes_what_the_jobs_it_killed_left_and_so_does_the_next_job(self) -> None:
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        now = time.time()
        old = self._leftover("old0000000", dead.pid, now - 120)
        young = self._leftover("young00000", dead.pid, now)  # its worker died seconds before the server did
        live = self._leftover("live000000", os.getpid(), now - 120)

        SandboxManager(self.shared.project)

        self.assertFalse(os.path.exists(old))
        self.assertTrue(all(os.path.exists(path) for path in (young, live)))
        self.assertEqual(self.shared_files(), self.before)

        os.utime(young, (now - 120, now - 120))
        self._finish(web_app.manager.start_job({"mode": "reverseeasy_shellcode", "shellcode_hex": "c3", "timeout": 3000}))

        self.assertFalse(os.path.exists(young))
        self.assertTrue(os.path.exists(live))
        self.assertEqual(_copies(self.rootfs), [PREFIX + "live000000"])
        self.assertEqual(self.shared_files(), self.before)

    def test_copies_and_install_markers_are_not_listed_as_rootfs_profiles(self) -> None:
        _write(os.path.join(_scratch(self.rootfs), PREFIX + "running0", "pid"), b"1")
        _write(os.path.join(self.rootfs, ".installing-" + X64, "marker"), b"")

        status = web_app.manager.get_environment_status()

        self.assertEqual([item["name"] for item in status["rootfs"]], sorted(PROFILES))
        self.assertEqual(status["rootfs_count"], len(PROFILES))

    def test_an_ended_debugger_session_loses_its_copy(self) -> None:
        manager = QdbManager(self.shared.project, self.shared.uploads, self.rootfs)
        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen([sys.executable, "-c", "print('emulating', flush=True); import time; time.sleep(30)"], stdin=slave_fd, stdout=slave_fd, stderr=slave_fd)
        os.close(slave_fd)
        self.addCleanup(proc.kill)
        self.assertEqual(select.select([master_fd], [], [], 30)[0], [master_fd])  # "emulating" is in the terminal
        session_dir = os.path.join(manager.sessions_dir, "session")
        session = QdbSession(
            id="qdb_20260101_000000_abc123",
            target="sample.exe",
            mode="windows_sandbox",
            arch="x86_64",
            session_dir=session_dir,
            cast_path=os.path.join(session_dir, "session.cast"),
            log_path=os.path.join(session_dir, "session.log"),
            meta_path=os.path.join(session_dir, "meta.json"),
            _master_fd=master_fd,
            _process=proc,
        )
        _write(os.path.join(overlay_path(session.id, self.rootfs), X64, "bin", "sample.exe"), b"sample")
        reader = threading.Thread(target=manager._read_loop, args=(session,))
        reader.start()
        for _ in range(200):
            if session.get_output_text():
                break
            time.sleep(0.05)
        proc.terminate()
        proc.wait(timeout=10)
        reader.join(timeout=10)

        self.assertEqual((session.status, session.get_output_text().strip()), ("exited", "emulating"))
        self.assertIsNone(_copies(self.rootfs))
        self.assertEqual(_tree(self.rootfs), self.before)


class TestRealEmulation(unittest.TestCase):
    """A real Qiling job against the rootfs of this checkout: the shared tree must come out as it went in."""

    @unittest.skipUnless(importlib.util.find_spec("qiling"), "qiling is not installed")
    def test_an_emulated_program_cannot_leave_anything_in_the_shared_rootfs(self) -> None:
        rootfs = os.path.join(web_app.manager.project_root, "examples", "rootfs")
        sample = os.path.join(rootfs, LINUX, "bin", "x8664_hello_static")
        if not os.path.isfile(sample):
            self.skipTest("x8664_linux rootfs is not checked out")
        before = _tree(rootfs, LINUX)
        self.addCleanup(remove_stale_overlays, rootfs)

        with tempfile.TemporaryDirectory() as tmp:
            # The sample is uploaded under its own name: it used to be copied into the shared bin/.
            uploaded = os.path.join(tmp, "uploaded_hello.elf")
            shutil.copyfile(sample, uploaded)
            report = os.path.join(tmp, "report.json")
            with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):  # Qiling's log (it needs a real file)
                rc = worker.run_job({"mode": "linux_x86_64", "file_path": uploaded, "rootfs_base": rootfs, "job_id": "test000000", "timeout": 20000, "report_path": report})
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(report))

        self.assertFalse(os.path.exists(os.path.join(rootfs, LINUX, "bin", "uploaded_hello.elf")))
        self.assertEqual(_tree(rootfs, LINUX), before)
        self.assertIsNone(_copies(rootfs))
