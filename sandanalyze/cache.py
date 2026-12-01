"""Thread-safe, mtime+size-keyed LRU cache with single-flight deduplication for team workloads.

Prevents redundant PE/ELF/DEX parsing, Capstone disassembly, CFG building, and Xref scanning
when multiple analysts inspect or browse the same binary concurrently.
"""

from __future__ import annotations

import os
import threading
from collections import OrderedDict
from typing import Any, Callable, TypeVar

T = TypeVar("T")


def file_fingerprint(path: str) -> tuple[str, int, int]:
    """Return an auto-invalidating (realpath, mtime_ns, size) key for a file on disk."""
    try:
        st = os.stat(path)
        return (os.path.realpath(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return (path, 0, 0)


class SingleFlightLRUCache:
    """Thread-safe bounded LRU cache with single-flight deduplication per key."""

    def __init__(self, maxsize: int = 256) -> None:
        self._maxsize = max(16, maxsize)
        self._lock = threading.Lock()
        self._store: OrderedDict[Any, Any] = OrderedDict()
        self._inflight: dict[Any, threading.Event] = {}
        self.hits = 0
        self.misses = 0

    def get_or_compute(self, key: Any, compute_fn: Callable[[], T]) -> T:
        while True:
            with self._lock:
                if key in self._store:
                    self._store.move_to_end(key)
                    self.hits += 1
                    return self._store[key]
                evt = self._inflight.get(key)
                if evt is None:
                    evt = threading.Event()
                    self._inflight[key] = evt
                    self.misses += 1
                    is_owner = True
                else:
                    is_owner = False

            if not is_owner:
                # Wait for the single in-flight computation to finish instead of duplicating CPU work
                evt.wait(timeout=60.0)
                continue

            try:
                value = compute_fn()
                with self._lock:
                    self._store[key] = value
                    self._store.move_to_end(key)
                    while len(self._store) > self._maxsize:
                        self._store.popitem(last=False)
                return value
            finally:
                with self._lock:
                    done_evt = self._inflight.pop(key, None)
                    if done_evt is not None:
                        done_evt.set()

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "size": len(self._store),
                "maxsize": self._maxsize,
                "hits": self.hits,
                "misses": self.misses,
            }


# Shared global caches across the multi-threaded team server
DEX_PARSE_CACHE = SingleFlightLRUCache(maxsize=24)
API_ANALYSIS_CACHE = SingleFlightLRUCache(maxsize=512)
