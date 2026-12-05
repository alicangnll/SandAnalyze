"""Thread-pool Background Task Queue for Long-Running DFIR & RE Operations."""

from __future__ import annotations

import concurrent.futures
import secrets
import threading
import time
from typing import Any, Callable


class BackgroundTaskQueue:
    """Bounded in-memory background task executor with live status & result polling."""

    def __init__(self, max_workers: int = 4, max_history: int = 64) -> None:
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="sa-task")
        self._lock = threading.Lock()
        self._tasks: dict[str, dict[str, Any]] = {}
        self._max_history = max_history
        self._max_pending = 16

    def submit(self, kind: str, target: str, fn: Callable[[], Any]) -> dict[str, Any]:
        tid = f"task_{secrets.token_hex(6)}"
        now = time.time()
        rec: dict[str, Any] = {
            "id": tid,
            "kind": kind,
            "target": target,
            "status": "queued",
            "created_at": now,
            "started_at": None,
            "finished_at": None,
            "error": None,
            "result": None,
        }
        with self._lock:
            pending = sum(1 for t in self._tasks.values() if t["status"] in ("queued", "running"))
            if pending >= self._max_pending:
                raise RuntimeError(f"Background task queue is full ({pending} pending)")
            self._tasks[tid] = rec
            if len(self._tasks) > self._max_history:
                oldest = sorted(self._tasks.values(), key=lambda t: t["created_at"])
                for item in oldest[: len(self._tasks) - self._max_history]:
                    if item["status"] in ("completed", "failed"):
                        self._tasks.pop(item["id"], None)

        def _runner() -> None:
            with self._lock:
                rec["status"] = "running"
                rec["started_at"] = time.time()
            try:
                res = fn()
                with self._lock:
                    rec["result"] = res
                    rec["status"] = "completed"
                    rec["finished_at"] = time.time()
            except Exception as exc:
                with self._lock:
                    rec["error"] = str(exc)
                    rec["status"] = "failed"
                    rec["finished_at"] = time.time()

        self._pool.submit(_runner)
        return self._public_view(rec, include_result=False)

    def _public_view(self, rec: dict[str, Any], include_result: bool = False) -> dict[str, Any]:
        end_t = rec["finished_at"] or time.time()
        start_t = rec["started_at"] or rec["created_at"]
        out = {
            "id": rec["id"],
            "kind": rec["kind"],
            "target": rec["target"],
            "status": rec["status"],
            "elapsed_s": round(max(0.0, end_t - start_t), 3),
            "error": rec["error"],
        }
        if include_result:
            out["result"] = rec["result"]
        return out

    def list_tasks(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._tasks.values(), key=lambda t: t["created_at"], reverse=True)
            return [self._public_view(t, include_result=False) for t in items]

    def get_task(self, task_id: str, include_result: bool = True) -> dict[str, Any] | None:
        with self._lock:
            rec = self._tasks.get(task_id)
            if not rec:
                return None
            return self._public_view(rec, include_result=include_result)
