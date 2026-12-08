"""Sandbox job manager, dual-backend profiles (Qiling + Speakeasy), and report storage."""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from sandanalyze.rootfs_overlay import overlay_path, remove_overlay, remove_stale_overlays
from sandanalyze.rootfs_setup import WINDOWS_PROFILES, bundled_rootfs_available, windows_rootfs_state

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


ANALYSIS_PROFILES = [
    {
        "id": "reverseeasy_pe",
        "engine": "reverseeasy",
        "name": "ReverseEasy Behavioral PE (Qiling+)",
        "os": "Windows",
        "archs": ["auto", "x86_64", "x86"],
        "description": "Deep behavioral Windows PE analysis combining Qiling emulation with anti-analysis bypasses (Sleep/IsDebuggerPresent), API hammering protection, RWX/injection alerts, and live in-memory IOC extraction.",
    },
    {
        "id": "windows_sandbox",
        "engine": "qiling",
        "name": "Windows PE Sandbox (Qiling)",
        "os": "Windows",
        "archs": ["auto", "x86_64", "x86"],
        "description": "Emulate Windows PE binaries in Qiling with QL_INTERCEPT API telemetry, rootfs DLLs, and GDB/QDB debugger support.",
    },
    {
        "id": "windows_disk",
        "engine": "qiling",
        "name": "Windows Disk / Raw Analyzer (Qiling)",
        "os": "Windows",
        "archs": ["x86"],
        "description": "Emulate disk-level malware or raw .bin payloads with a virtualized \\\\.\\PHYSICALDRIVE mapper.",
    },
    {
        "id": "android_arm64",
        "engine": "qiling",
        "name": "Android ARM64 (Qiling)",
        "os": "Android",
        "archs": ["arm64"],
        "description": "Emulate Android 64-bit ARM ELF binaries with FakeMaps and close() syscall protection.",
    },
    {
        "id": "android_arm",
        "engine": "qiling",
        "name": "Android ARM 32-bit (Qiling)",
        "os": "Android",
        "archs": ["arm"],
        "description": "Emulate Android 32-bit ARM ELF binaries with multithreaded Qiling OS32 profile.",
    },
    {
        "id": "ios_arm64",
        "engine": "qiling",
        "name": "iOS ARM64 (Qiling)",
        "os": "iOS",
        "archs": ["arm64"],
        "description": "Emulate iOS ARM64 Mach-O binaries inside arm64_ios rootfs.",
    },
    {
        "id": "macos_x86_64",
        "engine": "qiling",
        "name": "macOS x86_64 (Qiling)",
        "os": "macOS",
        "archs": ["x86_64"],
        "description": "Emulate macOS x86_64 Mach-O binaries inside x8664_macos rootfs.",
    },
    {
        "id": "linux_x86_64",
        "engine": "qiling",
        "name": "Linux x86_64 ELF (Qiling)",
        "os": "Linux",
        "archs": ["x86_64"],
        "description": "Emulate Linux x86_64 ELF binaries with optional ql.patch and state snapshots.",
    },
    {
        "id": "linux_x86",
        "engine": "qiling",
        "name": "Linux x86 ELF (Qiling)",
        "os": "Linux",
        "archs": ["x86"],
        "description": "Emulate 32-bit Linux x86 ELF binaries.",
    },
    {
        "id": "linux_arm",
        "engine": "qiling",
        "name": "Linux ARM Static (Qiling)",
        "os": "Linux",
        "archs": ["arm"],
        "description": "Emulate static Linux ARM ELF binaries with optional state save/restore.",
    },
    {
        "id": "linux_arm64",
        "engine": "qiling",
        "name": "Linux ARM64 ELF (Qiling)",
        "os": "Linux",
        "archs": ["arm64"],
        "description": "Emulate 64-bit Linux ARM64 (AArch64) ELF binaries inside arm64_linux rootfs.",
    },
    {
        "id": "linux_mipsel",
        "engine": "qiling",
        "name": "Linux MIPS32 Little-Endian (Qiling)",
        "os": "Linux",
        "archs": ["mips"],
        "description": "Emulate little-endian Linux MIPS32 ELF binaries inside mips32el_linux rootfs.",
    },
    {
        "id": "linux_mips",
        "engine": "qiling",
        "name": "Linux MIPS32 Big-Endian (Qiling)",
        "os": "Linux",
        "archs": ["mips"],
        "description": "Emulate big-endian Linux MIPS32 ELF binaries inside mips32_linux rootfs.",
    },
    {
        "id": "linux_powerpc",
        "engine": "qiling",
        "name": "Linux PowerPC ELF (Qiling)",
        "os": "Linux",
        "archs": ["powerpc"],
        "description": "Emulate Linux PowerPC (PPC32) ELF binaries inside powerpc_linux rootfs.",
    },
    {
        "id": "linux_riscv64",
        "engine": "qiling",
        "name": "Linux RISC-V 64-bit ELF (Qiling)",
        "os": "Linux",
        "archs": ["riscv64"],
        "description": "Emulate 64-bit Linux RISC-V ELF binaries inside riscv64_linux rootfs.",
    },
    {
        "id": "linux_riscv32",
        "engine": "qiling",
        "name": "Linux RISC-V 32-bit ELF (Qiling)",
        "os": "Linux",
        "archs": ["riscv32"],
        "description": "Emulate 32-bit Linux RISC-V ELF binaries inside riscv32_linux rootfs.",
    },
    {
        "id": "freebsd_x86_64",
        "engine": "qiling",
        "name": "FreeBSD x86_64 (Qiling)",
        "os": "FreeBSD",
        "archs": ["x86_64"],
        "description": "Emulate FreeBSD x86_64 ELF binaries.",
    },
    {
        "id": "shellcode",
        "engine": "qiling",
        "name": "Shellcode Runner (Qiling)",
        "os": "Multi-OS",
        "archs": ["x86", "x86_64", "arm", "arm64", "mips", "powerpc", "riscv32", "riscv64"],
        "description": "Emulate raw shellcode for Linux or Windows using Qiling.",
    },
    {
        "id": "reverseeasy_shellcode",
        "engine": "reverseeasy",
        "name": "ReverseEasy Shellcode (Qiling+)",
        "os": "Multi-OS",
        "archs": ["x86", "x86_64", "arm", "arm64"],
        "description": "Emulate shellcode with ReverseEasy behavioral alerts, API telemetry, and live memory IOC extraction.",
    },
]


# Client-supplied job settings; anything else in the request body is dropped before it reaches the worker.
_CLIENT_JOB_KEYS = frozenset({
    "mode", "arch", "debugger", "verbose", "timeout", "argv", "shellcode_hex", "target_os",
    "patch_target", "patch_hex", "patch_addr", "mem_snapshot", "max_api_count", "hook_getprocaddress",
    "drive_id", "capture_telemetry", "api_hammering", "anti_analysis_bypass",
})
_MIN_JOB_TIMEOUT_MS = 1000
_MAX_JOB_TIMEOUT_MS = 30 * 60 * 1000
# Both values name the emulation rootfs directory, so anything else is refused.
_SHELLCODE_OS = frozenset({"windows", "linux"})
_SHELLCODE_ARCHS = frozenset({"x86", "x86_64", "arm", "arm64", "mips", "powerpc", "riscv32", "riscv64"})


def _clamp_job_timeout(value: Any) -> int:
    """A request may lengthen or shorten the emulation timeout within sane bounds, never disable it."""
    try:
        timeout_ms = int(value or 0)
    except (TypeError, ValueError):
        timeout_ms = 0
    if timeout_ms <= 0:  # unset, zero or negative: the default applies
        timeout_ms = 5 * 60 * 1000
    return max(_MIN_JOB_TIMEOUT_MS, min(timeout_ms, _MAX_JOB_TIMEOUT_MS))


def _job_wall_limit(timeout_ms: int) -> float:
    max_wall = max(60, int(os.environ.get("SANDANALYZE_JOB_MAX_SECONDS", str(_MAX_JOB_TIMEOUT_MS // 1000))))
    return float(max(60, min(timeout_ms // 1000, max_wall)))


def worker_environment() -> dict[str, str]:
    """Minimal environment for emulation workers: no provider keys, tokens or other server secrets."""
    keep = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR")
    env = {key: value for key, value in os.environ.items() if key.upper() in keep}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


@dataclass
class SandboxJob:
    id: str
    engine: str
    mode: str
    target: str
    debugger: str
    report_path: str
    status: str = "running"  # running | completed | failed | stopped
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    return_code: int | None = None
    logs: list[str] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)
    _process: subprocess.Popen[str] | None = field(default=None, repr=False)

    def to_dict(self, include_logs: bool = True) -> dict[str, Any]:
        payload = {
            "id": self.id,
            "engine": self.engine,
            "mode": self.mode,
            "target": self.target,
            "debugger": self.debugger,
            "status": self.status,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "return_code": self.return_code,
            "log_count": len(self.logs),
            "has_report": os.path.isfile(self.report_path),
        }
        if include_logs:
            payload["logs"] = self.logs
        return payload


class SandboxManager:
    def __init__(self, project_root: str) -> None:
        self.project_root = os.path.abspath(project_root)
        self.uploads_dir = os.path.join(self.project_root, "uploads")
        self.reports_dir = os.path.join(self.project_root, "reports")
        self.rootfs_dir = os.path.join(self.project_root, "examples", "rootfs")
        self._jobs: dict[str, SandboxJob] = {}
        self._lock = threading.Lock()
        os.makedirs(self.uploads_dir, exist_ok=True)
        os.makedirs(self.reports_dir, exist_ok=True)
        remove_stale_overlays(self.rootfs_dir)  # copies of jobs that were running when the previous server process died

    def get_environment_status(self) -> dict[str, Any]:
        deps = {
            "qiling": importlib.util.find_spec("qiling") is not None,
            "capstone": importlib.util.find_spec("capstone") is not None,
            "pefile": importlib.util.find_spec("pefile") is not None,
            "flask": importlib.util.find_spec("flask") is not None,
        }
        rootfs_list: list[dict[str, Any]] = []
        if os.path.isdir(self.rootfs_dir):
            for name in sorted(os.listdir(self.rootfs_dir)):
                full = os.path.join(self.rootfs_dir, name)
                if os.path.isdir(full) and not name.startswith("."):  # scratch copies and install markers
                    rootfs_list.append({"name": name, "path": os.path.relpath(full, self.project_root)})

        windows = {
            arch: windows_rootfs_state(os.path.join(self.rootfs_dir, profile)) for arch, profile in WINDOWS_PROFILES.items()
        }

        return {
            "python_version": platform.python_version(),
            "python_executable": sys.executable,
            "os": platform.system(),
            "arch": platform.machine(),
            "dependencies": deps,
            "windows_rootfs_ready": any(state["ready"] for state in windows.values()),
            "windows_rootfs": windows,
            "windows_rootfs_bundled": bundled_rootfs_available(),
            "rootfs_count": len(rootfs_list),
            "rootfs": rootfs_list,
            "profiles": ANALYSIS_PROFILES,
        }

    def list_samples(self) -> list[dict[str, Any]]:
        samples: list[dict[str, Any]] = []
        if not os.path.isdir(self.uploads_dir):
            return samples
        for name in sorted(os.listdir(self.uploads_dir)):
            if name.startswith("."):
                continue
            full = os.path.join(self.uploads_dir, name)
            if os.path.isfile(full):
                stat = os.stat(full)
                samples.append({"name": name, "size": stat.st_size, "modified": stat.st_mtime})
        return samples

    def resolve_sample_path(self, filename: str) -> str:
        safe_name = os.path.basename(filename)
        full = os.path.abspath(os.path.join(self.uploads_dir, safe_name))
        if os.path.dirname(full) != os.path.abspath(self.uploads_dir):
            raise ValueError("Invalid filename")
        if not os.path.isfile(full):
            raise FileNotFoundError(f"Sample not found: {safe_name}")
        return full

    def start_job(self, config: dict[str, Any]) -> SandboxJob:
        max_jobs = max(1, int(os.environ.get("SANDANALYZE_MAX_JOBS", "4")))
        with self._lock:
            active_running = sum(1 for j in self._jobs.values() if j.status in ("queued", "running"))
        if active_running >= max_jobs:
            raise RuntimeError(
                f"Concurrent sandbox limit reached ({active_running}/{max_jobs} running). "
                f"Wait for a job to finish or raise SANDANALYZE_MAX_JOBS."
            )
        remove_stale_overlays(self.rootfs_dir)  # the sweep at start-up skips copies younger than a minute
        job_id = uuid.uuid4().hex[:10]
        mode = config.get("mode", "reverseeasy_pe")
        engine = "reverseeasy" if mode.startswith("reverseeasy_") else "qiling"
        debugger = "none" if engine == "reverseeasy" else config.get("debugger", "nodebug")
        report_path = os.path.join(self.reports_dir, f"{job_id}.json")

        # Only these keys may come from the client. Paths (sample, rootfs, report) are always
        # decided by the server, so a request can never point the emulated sample at another
        # directory.
        worker_cfg = {key: config[key] for key in _CLIENT_JOB_KEYS if key in config}
        worker_cfg["engine"] = engine
        worker_cfg["rootfs_base"] = self.rootfs_dir
        worker_cfg["job_id"] = job_id  # names the job's scratch rootfs
        worker_cfg["report_path"] = report_path
        timeout_ms = _clamp_job_timeout(worker_cfg.get("timeout"))
        worker_cfg["timeout"] = timeout_ms

        if mode not in ("shellcode", "reverseeasy_shellcode"):
            sample_name = config.get("filename", "")
            sample_path = self.resolve_sample_path(sample_name)
            worker_cfg["file_path"] = sample_path
            target_label = os.path.basename(sample_path)
        else:
            target_os = str(config.get("target_os") or ("windows" if engine == "reverseeasy" else "linux")).lower()
            arch = str(config.get("arch") or "x86").lower()
            if target_os not in _SHELLCODE_OS or arch not in _SHELLCODE_ARCHS:
                raise ValueError("Unsupported shellcode target_os or arch")
            target_label = f"shellcode ({target_os}/{arch})"

        job = SandboxJob(
            id=job_id,
            engine=engine,
            mode=mode,
            target=target_label,
            debugger=debugger,
            report_path=report_path,
            config=worker_cfg,
        )

        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "sandanalyze.worker", json.dumps(worker_cfg)],
            cwd=self.project_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=worker_environment(),
        )
        job._process = proc

        with self._lock:
            self._prune_jobs()
            self._jobs[job_id] = job

        reader = threading.Thread(target=self._stream_output, args=(job, proc), daemon=True)
        reader.start()
        # Emulation must never hang a job slot: a wall-clock limit applies even when the client
        # asked for no emulation timeout.
        deadline = _job_wall_limit(timeout_ms)
        threading.Thread(target=self._watchdog, args=(job, proc, deadline), daemon=True).start()
        return job

    def _watchdog(self, job: SandboxJob, proc: subprocess.Popen[str], deadline_s: float) -> None:
        start = time.monotonic()
        while proc.poll() is None:
            if time.monotonic() - start > deadline_s:
                with self._lock:
                    job.status = "stopped"
                    job.logs.append(f"[!] Job exceeded the {int(deadline_s)} s wall-clock limit and was terminated.")
                self.stop_job(job.id)
                return
            time.sleep(1)

    def _prune_jobs(self, keep: int = 200) -> None:
        """Bound memory: only the most recent finished jobs (and their logs) are remembered."""
        finished = sorted((j for j in self._jobs.values() if j.status in ("completed", "failed", "stopped")), key=lambda j: j.created_at)
        for job in finished[: max(0, len(finished) - keep)]:
            self._jobs.pop(job.id, None)

    def _stream_output(self, job: SandboxJob, proc: subprocess.Popen[str]) -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                clean_line = ANSI_ESCAPE_RE.sub("", line).rstrip("\n")
                with self._lock:
                    job.logs.append(clean_line)
                    if len(job.logs) > 2000:
                        job.logs = job.logs[-2000:]
        finally:
            rc = proc.wait()
            # The worker deletes its scratch rootfs itself; a killed one cannot.
            if path := overlay_path(job.id, self.rootfs_dir):
                remove_overlay(path)
            with self._lock:
                job.return_code = rc
                job.finished_at = time.time()
                if rc < 0 and job.status != "stopped":
                    sig_num = -rc
                    sig_names = {4: "SIGILL (Illegal Instruction)", 6: "SIGABRT", 11: "SIGSEGV"}
                    sig_label = sig_names.get(sig_num, f"signal {sig_num}")
                    job.logs.append(
                        f"[!] Worker crashed with native {sig_label} inside Unicorn/Qiling JIT. "
                        "On macOS Apple Silicon, 32-bit ARM emulation can hit Unicorn JIT bugs — "
                        "running SandAnalyze via Docker (docker compose up) is recommended for ARM/Linux targets."
                    )
                if job.status != "stopped":
                    job.status = "completed" if rc == 0 else "failed"

    def stop_job(self, job_id: str) -> SandboxJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            if job._process and job._process.poll() is None:
                job.status = "stopped"
                job.logs.append("[!] Terminating job...")
                job._process.terminate()
                try:
                    job._process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    job._process.kill()
            return job

    def get_job(self, job_id: str) -> SandboxJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def get_job_report(self, job_id: str) -> dict[str, Any] | None:
        job = self.get_job(job_id)
        if not job or not os.path.isfile(job.report_path):
            return None
        with open(job.report_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            ordered = sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)
            return [j.to_dict(include_logs=False) for j in ordered]
