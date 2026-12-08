"""Interactive QDB session manager with PTY I/O, asciinema v2 (.cast) and plain-text (.log) recording."""

from __future__ import annotations

import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from sandanalyze.engine import worker_environment
from sandanalyze.rootfs_overlay import overlay_path, remove_overlay

ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


_LOG_TAIL_BYTES = 512 * 1024


def _read_log_tail(path: str) -> str:
    """Return at most the last 512 KiB of a session log (a long debug session must not be slurped whole)."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if size > _LOG_TAIL_BYTES:
            f.seek(size - _LOG_TAIL_BYTES)
        data = f.read(_LOG_TAIL_BYTES)
    return data.decode("utf-8", errors="replace")


@dataclass
class QdbSession:
    id: str
    target: str
    mode: str
    arch: str
    session_dir: str
    cast_path: str
    log_path: str
    meta_path: str
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    status: str = "running"  # running | exited | stopped
    return_code: int | None = None
    command_count: int = 0
    _master_fd: int | None = field(default=None, repr=False)
    _process: subprocess.Popen[bytes] | None = field(default=None, repr=False)
    _output_buf: list[str] = field(default_factory=list, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def to_meta(self) -> dict[str, Any]:
        end_ts = self.finished_at or time.time()
        return {
            "id": self.id,
            "target": self.target,
            "mode": self.mode,
            "arch": self.arch,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "duration": round(max(0.0, end_ts - self.created_at), 2),
            "status": self.status,
            "return_code": self.return_code,
            "command_count": self.command_count,
            "has_cast": os.path.isfile(self.cast_path),
            "has_log": os.path.isfile(self.log_path),
        }

    def save_meta(self) -> None:
        os.makedirs(self.session_dir, exist_ok=True)
        with open(self.meta_path, "w", encoding="utf-8") as f:
            json.dump(self.to_meta(), f, indent=2)

    def get_output_text(self) -> str:
        with self._lock:
            return "".join(self._output_buf)


class QdbManager:
    def __init__(self, project_root: str, uploads_dir: str, rootfs_dir: str) -> None:
        self.project_root = os.path.abspath(project_root)
        self.uploads_dir = os.path.abspath(uploads_dir)
        self.rootfs_dir = os.path.abspath(rootfs_dir)
        self.sessions_dir = os.path.join(self.project_root, "sessions")
        os.makedirs(self.sessions_dir, exist_ok=True)
        self._active: dict[str, QdbSession] = {}
        self._lock = threading.Lock()

    def _resolve_sample(self, filename: str, uploads_dir: str | None = None) -> str:
        safe = os.path.basename(filename)
        base = os.path.abspath(uploads_dir) if uploads_dir else self.uploads_dir
        full = os.path.abspath(os.path.join(base, safe))
        if os.path.dirname(full) != base or not os.path.isfile(full):
            raise FileNotFoundError(f"Sample not found: {safe}")
        return full

    def start_session(self, config: dict[str, Any], uploads_dir: str | None = None) -> QdbSession:
        """Start an interactive debugger; `uploads_dir` is the active case workspace, not the default one."""
        sample_name = config.get("filename", "")
        if not sample_name:
            raise ValueError("Target binary is required")
        sample_path = self._resolve_sample(sample_name, uploads_dir)

        mode = config.get("mode", "windows_sandbox")
        if mode.startswith("reverseeasy_"):
            raise ValueError("QDB interactive debugger is only supported with standard Qiling profiles")

        arch = config.get("arch", "auto")
        sid = f"qdb_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        sdir = os.path.join(self.sessions_dir, sid)
        os.makedirs(sdir, exist_ok=True)

        cast_path = os.path.join(sdir, "session.cast")
        log_path = os.path.join(sdir, "session.log")
        meta_path = os.path.join(sdir, "meta.json")

        session = QdbSession(
            id=sid,
            target=os.path.basename(sample_path),
            mode=mode,
            arch=arch,
            session_dir=sdir,
            cast_path=cast_path,
            log_path=log_path,
            meta_path=meta_path,
        )

        # Write asciinema v2 header
        header = {
            "version": 2,
            "width": 110,
            "height": 32,
            "timestamp": int(session.created_at),
            "title": f"SandAnalyze QDB - {session.target} ({mode})",
            "env": {"TERM": "xterm-256color", "SHELL": "qdb"},
        }
        with open(cast_path, "w", encoding="utf-8") as cf:
            cf.write(json.dumps(header) + "\n")

        with open(log_path, "w", encoding="utf-8") as lf:
            lf.write(f"# SandAnalyze QDB Session {sid}\n")
            lf.write(f"# Target: {session.target} | Mode: {mode} | Arch: {arch}\n")
            lf.write(f"# Started: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(session.created_at))}\n\n")

        worker_cfg = {
            "engine": "qiling",
            "mode": mode,
            "file_path": sample_path,
            "arch": arch,
            "debugger": "qdb",
            "verbose": config.get("verbose", "default"),
            "argv": config.get("argv", ""),
            "rootfs_base": self.rootfs_dir,
            "capture_telemetry": False,
            "job_id": sid,  # names the session's scratch rootfs
        }

        master_fd, slave_fd = pty.openpty()
        # Emulation subprocesses never inherit provider keys or tokens from the server environment.
        env = worker_environment()
        env["TERM"] = "xterm-256color"

        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "sandanalyze.worker", json.dumps(worker_cfg)],
            cwd=self.project_root,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave_fd)

        session._master_fd = master_fd
        session._process = proc
        session.save_meta()

        with self._lock:
            self._active[sid] = session

        t = threading.Thread(target=self._read_loop, args=(session,), daemon=True)
        t.start()
        return session

    def _record_event(self, session: QdbSession, event_type: str, data: str) -> None:
        elapsed = round(max(0.0, time.time() - session.created_at), 6)
        try:
            with open(session.cast_path, "a", encoding="utf-8") as cf:
                cf.write(json.dumps([elapsed, event_type, data]) + "\n")
        except OSError:
            pass

        clean = strip_ansi(data).replace("\r\n", "\n").replace("\r", "")
        if clean:
            try:
                with open(session.log_path, "a", encoding="utf-8") as lf:
                    if event_type == "i":
                        lf.write(f"[INPUT +{elapsed:.2f}s] {clean}")
                        if not clean.endswith("\n"):
                            lf.write("\n")
                    else:
                        lf.write(clean)
            except OSError:
                pass

    def _read_loop(self, session: QdbSession) -> None:
        fd = session._master_fd
        proc = session._process
        try:
            while fd is not None:
                rlist, _, _ = select.select([fd], [], [], 0.2)
                if fd in rlist:
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    text = chunk.decode("utf-8", errors="replace")
                    with session._lock:
                        session._output_buf.append(text)
                        if len(session._output_buf) > 4000:
                            session._output_buf = session._output_buf[-4000:]
                    self._record_event(session, "o", text)
                elif proc is not None and proc.poll() is not None:
                    # Drain any remaining bytes
                    try:
                        r2, _, _ = select.select([fd], [], [], 0.05)
                        if fd in r2:
                            rem = os.read(fd, 4096)
                            if rem:
                                text = rem.decode("utf-8", errors="replace")
                                with session._lock:
                                    session._output_buf.append(text)
                                self._record_event(session, "o", text)
                    except OSError:
                        pass
                    break
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                session._master_fd = None
            rc = proc.wait() if proc is not None else 0
            # The worker deletes its scratch rootfs itself; one killed by a stop cannot.
            if path := overlay_path(session.id, self.rootfs_dir):
                remove_overlay(path)
            session.return_code = rc
            session.finished_at = time.time()
            if session.status != "stopped":
                session.status = "exited"
            session.save_meta()

    def send_input(self, session_id: str, data: str, newline: bool = True, ctrl_c: bool = False) -> dict[str, Any]:
        with self._lock:
            session = self._active.get(session_id)
        if not session:
            raise FileNotFoundError(f"Active session not found: {session_id}")
        if session._master_fd is None or session.status != "running":
            raise RuntimeError("Session is not running")

        payload = "\x03" if ctrl_c else (data + ("\n" if newline else ""))
        os.write(session._master_fd, payload.encode("utf-8"))
        session.command_count += 1
        self._record_event(session, "i", "^C\n" if ctrl_c else payload)
        session.save_meta()
        return session.to_meta()

    def stop_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            session = self._active.get(session_id)
        if not session:
            # If already exited/persisted, return its metadata instead of 404
            return self.get_session_state(session_id)
        session.status = "stopped"
        proc = session._process
        if proc and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
        if session._master_fd is not None:
            try:
                os.close(session._master_fd)
            except OSError:
                pass
            session._master_fd = None
        session.finished_at = time.time()
        session.save_meta()
        return session.to_meta()

    def _safe_session_dir(self, session_id: str) -> str:
        safe = os.path.basename(session_id)
        full = os.path.abspath(os.path.join(self.sessions_dir, safe))
        if not full.startswith(self.sessions_dir):
            raise ValueError("Invalid session id")
        return full

    def list_sessions(self) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        if os.path.isdir(self.sessions_dir):
            for name in os.listdir(self.sessions_dir):
                meta_path = os.path.join(self.sessions_dir, name, "meta.json")
                if os.path.isfile(meta_path):
                    try:
                        with open(meta_path, "r", encoding="utf-8") as f:
                            m = json.load(f)
                        # If server restarted while old session was marked running, mark as exited
                        if m.get("status") == "running" and name not in self._active:
                            m["status"] = "exited"
                        merged[name] = m
                    except Exception:
                        pass

        with self._lock:
            for sid, sess in self._active.items():
                merged[sid] = sess.to_meta()

        return sorted(merged.values(), key=lambda x: x.get("created_at", 0), reverse=True)

    def get_session_state(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            sess = self._active.get(session_id)
        if sess is not None:
            meta = sess.to_meta()
            meta["output"] = strip_ansi(sess.get_output_text())
            return meta

        sdir = self._safe_session_dir(session_id)
        meta_path = os.path.join(sdir, "meta.json")
        if not os.path.isfile(meta_path):
            return None
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        if meta.get("status") == "running":
            meta["status"] = "exited"
        log_path = os.path.join(sdir, "session.log")
        meta["output"] = _read_log_tail(log_path) if os.path.isfile(log_path) else ""
        return meta

    def get_cast_path(self, session_id: str) -> str | None:
        sdir = self._safe_session_dir(session_id)
        path = os.path.join(sdir, "session.cast")
        return path if os.path.isfile(path) else None

    def get_log_path(self, session_id: str) -> str | None:
        sdir = self._safe_session_dir(session_id)
        path = os.path.join(sdir, "session.log")
        return path if os.path.isfile(path) else None

    def get_cast_parsed(self, session_id: str) -> dict[str, Any] | None:
        path = self.get_cast_path(session_id)
        if not path:
            return None
        header: dict[str, Any] = {}
        events: list[list[Any]] = []
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if idx == 0 and isinstance(obj, dict):
                    header = obj
                elif isinstance(obj, list) and len(obj) >= 3:
                    events.append([obj[0], obj[1], strip_ansi(str(obj[2]))])
        return {"header": header, "events": events}

    def delete_session(self, session_id: str) -> bool:
        with self._lock:
            sess = self._active.get(session_id)
            if sess and sess.status == "running":
                self.stop_session(session_id)
            self._active.pop(session_id, None)
        sdir = self._safe_session_dir(session_id)
        if os.path.isdir(sdir):
            shutil.rmtree(sdir)
            return True
        return False
