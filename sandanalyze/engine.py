"""Sandbox job manager & environment diagnostics for SandAnalyze."""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


ANALYSIS_PROFILES = [
    {
        "id": "windows_sandbox",
        "name": "Windows PE Sandbox",
        "os": "Windows",
        "archs": ["auto", "x86_64", "x86"],
        "description": "Emulate Windows PE (.exe/.dll) binaries with automatic 32/64-bit detection, optional GetProcAddress hooking, and GDB/QDB debugging.",
    },
    {
        "id": "windows_disk",
        "name": "Windows Disk / Raw Analyzer",
        "os": "Windows",
        "archs": ["x86"],
        "description": "Emulate disk-level malware or raw .bin payloads with a virtualized \\\\.\\PHYSICALDRIVE mapper.",
    },
    {
        "id": "android_arm64",
        "name": "Android ARM64",
        "os": "Android",
        "archs": ["arm64"],
        "description": "Emulate Android 64-bit ARM ELF binaries with FakeMaps (/proc/self/task/2000/maps) and close() syscall protection.",
    },
    {
        "id": "android_arm",
        "name": "Android ARM (32-bit)",
        "os": "Android",
        "archs": ["arm"],
        "description": "Emulate Android 32-bit ARM ELF binaries with multithreaded Qiling OS32 profile.",
    },
    {
        "id": "ios_arm64",
        "name": "iOS ARM64",
        "os": "iOS",
        "archs": ["arm64"],
        "description": "Emulate iOS ARM64 Mach-O binaries inside the arm64_ios rootfs with syscall & memory map hooks.",
    },
    {
        "id": "linux_x86_64",
        "name": "Linux x86_64 ELF",
        "os": "Linux",
        "archs": ["x86_64"],
        "description": "Emulate Linux x86_64 ELF binaries with optional runtime memory/library patching (ql.patch).",
    },
    {
        "id": "linux_x86",
        "name": "Linux x86 ELF",
        "os": "Linux",
        "archs": ["x86"],
        "description": "Emulate 32-bit Linux x86 ELF binaries.",
    },
    {
        "id": "linux_arm",
        "name": "Linux ARM Static",
        "os": "Linux",
        "archs": ["arm"],
        "description": "Emulate static Linux ARM ELF binaries with optional memory snapshot save/restore.",
    },
    {
        "id": "freebsd_x86_64",
        "name": "FreeBSD x86_64",
        "os": "FreeBSD",
        "archs": ["x86_64"],
        "description": "Emulate FreeBSD x86_64 ELF binaries with dump-level instruction tracing.",
    },
    {
        "id": "shellcode",
        "name": "Shellcode Runner",
        "os": "Multi-OS",
        "archs": ["x86", "x86_64", "arm", "arm64"],
        "description": "Disassemble and emulate raw hex shellcode for Windows or Linux targets.",
    },
]


@dataclass
class SandboxJob:
    id: str
    mode: str
    target: str
    debugger: str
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
            "mode": self.mode,
            "target": self.target,
            "debugger": self.debugger,
            "status": self.status,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "return_code": self.return_code,
            "log_count": len(self.logs),
        }
        if include_logs:
            payload["logs"] = self.logs
        return payload


class SandboxManager:
    def __init__(self, project_root: str) -> None:
        self.project_root = os.path.abspath(project_root)
        self.exefiles_dir = os.path.join(self.project_root, "exefiles")
        self.rootfs_dir = os.path.join(self.project_root, "examples", "rootfs")
        self._jobs: dict[str, SandboxJob] = {}
        self._lock = threading.Lock()
        os.makedirs(self.exefiles_dir, exist_ok=True)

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
        if not os.path.isdir(self.exefiles_dir):
            return samples
        for name in sorted(os.listdir(self.exefiles_dir)):
            if name.startswith(".") or name.lower() == "readme.md":
                continue
            full = os.path.join(self.exefiles_dir, name)
            if os.path.isfile(full):
                stat = os.stat(full)
                samples.append(
                    {
                        "name": name,
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                    }
                )
        return samples

    def resolve_sample_path(self, filename: str) -> str:
        safe_name = os.path.basename(filename)
        full = os.path.abspath(os.path.join(self.exefiles_dir, safe_name))
        if not full.startswith(os.path.abspath(self.exefiles_dir)):
            raise ValueError("Invalid filename")
        if not os.path.isfile(full):
            raise FileNotFoundError(f"Sample not found: {safe_name}")
        return full

    def start_job(self, config: dict[str, Any]) -> SandboxJob:
        job_id = uuid.uuid4().hex[:10]
        mode = config.get("mode", "windows_sandbox")
        debugger = config.get("debugger", "nodebug")

        worker_cfg = dict(config)
        worker_cfg["rootfs_base"] = self.rootfs_dir

        if mode != "shellcode":
            sample_name = config.get("filename", "")
            sample_path = self.resolve_sample_path(sample_name)
            worker_cfg["file_path"] = sample_path
            target_label = os.path.basename(sample_path)
        else:
            target_label = f"shellcode ({config.get('target_os', 'linux')}/{config.get('arch', 'x86')})"

        job = SandboxJob(
            id=job_id,
            mode=mode,
            target=target_label,
            debugger=debugger,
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
                with self._lock:
                    job.logs.append(line.rstrip("\n"))
                    if len(job.logs) > 2000:
                        job.logs = job.logs[-2000:]
        finally:
            rc = proc.wait()
            with self._lock:
                job.return_code = rc
                job.finished_at = time.time()
                if job.status != "stopped":
                    job.status = "completed" if rc == 0 else "failed"

    def stop_job(self, job_id: str) -> SandboxJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            if job._process and job._process.poll() is None:
                job.status = "stopped"
                job.logs.append("[!] Terminating sandbox job by user request...")
                job._process.terminate()
                try:
                    job._process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    job._process.kill()
            return job

    def get_job(self, job_id: str) -> SandboxJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            ordered = sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)
            return [j.to_dict(include_logs=False) for j in ordered]
