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
                if os.path.isdir(full):
                    rootfs_list.append({"name": name, "path": os.path.relpath(full, self.project_root)})

        win64_dlls = os.path.isdir(os.path.join(self.rootfs_dir, "x8664_windows", "Windows", "System32"))
        win32_dlls = os.path.isdir(os.path.join(self.rootfs_dir, "x86_windows", "Windows", "System32"))

        return {
            "python_version": platform.python_version(),
            "python_executable": sys.executable,
            "os": platform.system(),
            "arch": platform.machine(),
            "dependencies": deps,
            "windows_rootfs_ready": win64_dlls or win32_dlls,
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
        if not full.startswith(os.path.abspath(self.uploads_dir)):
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
        job_id = uuid.uuid4().hex[:10]
        mode = config.get("mode", "reverseeasy_pe")
        engine = "reverseeasy" if mode.startswith("reverseeasy_") else "qiling"
        debugger = "none" if engine == "reverseeasy" else config.get("debugger", "nodebug")
        report_path = os.path.join(self.reports_dir, f"{job_id}.json")

        worker_cfg = dict(config)
        worker_cfg["engine"] = engine
        worker_cfg["rootfs_base"] = self.rootfs_dir
        worker_cfg["report_path"] = report_path

        if mode not in ("shellcode", "reverseeasy_shellcode"):
            sample_name = config.get("filename", "")
            sample_path = self.resolve_sample_path(sample_name)
            worker_cfg["file_path"] = sample_path
            target_label = os.path.basename(sample_path)
        else:
            target_label = f"shellcode ({config.get('target_os', 'windows' if engine == 'reverseeasy' else 'linux')}/{config.get('arch', 'x86')})"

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
        )
        job._process = proc

        with self._lock:
            self._jobs[job_id] = job

        reader = threading.Thread(target=self._stream_output, args=(job, proc), daemon=True)
        reader.start()
        return job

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
