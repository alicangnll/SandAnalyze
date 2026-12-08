"""A private, throw-away rootfs for every emulation job.

Qiling writes into the rootfs it is given: the sample itself is copied into ``<rootfs>/bin``,
registry changes go to ``<rootfs>/registry``, and whatever the emulated program creates, overwrites
or deletes lands there too. On the shared rootfs that let one sample leave files behind for later
jobs and for every other case analysed on the same server.

So each job emulates in a scratch copy of the rootfs profiles it opens. The copy is a real copy:
nothing links it to the shared tree. Symbolic links would not work (Qiling refuses paths that
resolve outside the rootfs), and hard links or read-only bits would not isolate (Qiling's POSIX
layer lets the emulated program change file permissions). Only the profiles a job actually opens
are copied, into a hidden directory next to the shared profiles, on the same filesystem; a Windows
profile is about 660 MB and takes well under a second there. The copy is deleted when the job ends,
however the emulated program left its permissions; one whose worker was killed is deleted by the
server, or swept on a later start. The shared profiles themselves are only read, so they may be
read-only; the rootfs directory has to be writable, because that is where the copies are made.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import threading
import time
import uuid
from contextlib import contextmanager
from typing import Iterator

PREFIX = "sandanalyze-rootfs-"
SCRATCH_DIR = ".sandanalyze-jobs"
STALE_SECONDS = 24 * 3600
_FRESH_GRACE_S = 60
_SAFE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_LOCK = threading.Lock()
_sources: dict[str, str] = {}  # scratch directory -> the shared tree it was made from


class RootfsNotWritable(PermissionError):
    """The rootfs directory cannot hold the private copy a job emulates in."""


def overlay_path(job_id: str | None, rootfs: str) -> str | None:
    """Directory of the scratch rootfs that belongs to `job_id`, or None when the id cannot name one."""
    if not job_id or not _SAFE_ID_RE.fullmatch(job_id):
        return None
    return os.path.join(rootfs, SCRATCH_DIR, PREFIX + job_id)


def _copy_writable(source: str, target: str) -> None:
    """Copy a file with its owner's write bit set: a locked shared tree must not lock the copy too."""
    shutil.copyfile(source, target)
    os.chmod(target, stat.S_IMODE(os.stat(source).st_mode) | 0o600)


def use_rootfs(view: str, profile: str) -> str:
    """Path of `profile` inside a job's scratch rootfs, copied from the shared tree on first use."""
    target = os.path.join(view, profile)
    source = _sources.get(view)
    if source and not os.path.lexists(target):
        origin = os.path.join(source, profile)
        if os.path.isdir(origin):
            shutil.copytree(origin, target, symlinks=True, copy_function=_copy_writable)
            _unlock_directories(target)
    return target


def _unlock_directories(path: str) -> None:
    """Give the owner back full access to every directory below `path`."""
    pending = [path]
    while pending:
        current = pending.pop()
        # Set before the directory is read: one without read permission can be listed only afterwards.
        os.chmod(current, stat.S_IMODE(os.lstat(current).st_mode) | 0o700)
        with os.scandir(current) as entries:
            pending.extend(entry.path for entry in entries if entry.is_dir(follow_symlinks=False))


def shared_path(path: str) -> str:
    """`path` with the scratch rootfs of the running job replaced by the shared tree it copies from."""
    for view, source in _sources.items():
        if path == view or path.startswith(view + os.sep):
            return source + path[len(view):]
    return path


def _force_rmtree(path: str) -> None:
    """Delete a directory tree, however the emulated program left its permissions."""
    _unlock_directories(path)
    shutil.rmtree(path)


def remove_overlay(path: str) -> None:
    """Delete a scratch rootfs. A part that resists deletion stays for the next sweep of stale ones."""
    if not os.path.basename(path).startswith(PREFIX):
        return
    try:
        if os.path.lexists(path):
            _force_rmtree(path)
        os.rmdir(os.path.dirname(path))  # leave no empty scratch directory behind in the shared rootfs
    except OSError:
        pass


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _is_stale(path: str, now: float) -> bool:
    try:
        age = now - os.lstat(path).st_mtime
    except OSError:
        return False
    if age > STALE_SECONDS:  # process ids are reused; after a day a directory is dead either way
        return True
    if age < _FRESH_GRACE_S:  # its job may be between creating the directory and writing its process id
        return False
    try:
        with open(os.path.join(path, "pid"), encoding="ascii") as handle:
            pid = int(handle.read().strip())
    except (OSError, ValueError):
        return True  # never written completely: the job did not get as far as using the directory
    return not _process_alive(pid)


def remove_stale_overlays(rootfs: str) -> int:
    """Delete scratch rootfs directories under `rootfs` whose job is over; returns how many."""
    place = os.path.join(rootfs, SCRATCH_DIR)
    try:
        names = os.listdir(place)
    except OSError:
        return 0
    now = time.time()
    removed = 0
    for name in names:
        path = os.path.join(place, name)
        if name.startswith(PREFIX) and os.path.isdir(path) and not os.path.islink(path) and _is_stale(path, now):
            remove_overlay(path)
            removed += not os.path.lexists(path)
    return removed


@contextmanager
def job_rootfs(rootfs: str, job_id: str | None = None) -> Iterator[str]:
    """Yield the directory that holds a job's scratch rootfs and delete it when the job is over."""
    if not os.path.isdir(rootfs):
        yield rootfs  # nothing to emulate with: the job reports that exactly as it did before
        return
    place = os.path.join(rootfs, SCRATCH_DIR)
    try:
        os.makedirs(place, exist_ok=True)
    except OSError as exc:
        raise RootfsNotWritable(str(exc)) from exc
    with _LOCK:
        view = overlay_path(job_id, rootfs) or os.path.join(place, PREFIX + uuid.uuid4().hex)
        remove_overlay(view)  # a leftover of an earlier run with this id must not show through
        os.makedirs(view)
        with open(os.path.join(view, "pid"), "w", encoding="ascii") as handle:
            handle.write(str(os.getpid()))
        _sources[view] = rootfs
    try:
        yield view
    finally:
        with _LOCK:
            _sources.pop(view, None)
            remove_overlay(view)
