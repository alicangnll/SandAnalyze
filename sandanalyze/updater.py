"""Background GitHub Auto-Update Checker & One-Click Upgrader for SandAnalyze.

Uses Python stdlib (`urllib.request`, `subprocess`, `threading`) — zero extra dependencies.
Checks GitHub Releases + active branch HEAD in the background and performs safe
`git fetch` + `git pull --ff-only` (+ `pip install -r requirements.txt` if changed).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from typing import Any

from sandanalyze import __version__

_DEFAULT_REPO = "alicangnll/SandAnalyze"
_CHECK_INTERVAL_SEC = 1800  # 30 minutes


def _parse_semver(ver: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", (ver or "").strip())]
    return tuple(nums[:4]) if nums else (0,)


def _run_git(project_root: str, args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=project_root,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def _detect_github_repo(project_root: str) -> str:
    rc, out, _ = _run_git(project_root, ["remote", "get-url", "origin"], timeout=5)
    if rc == 0 and out:
        # Matches https://github.com/owner/repo(.git) or git@github.com:owner/repo(.git)
        m = re.search(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?$", out.strip())
        if m:
            return m.group(1)
    return _DEFAULT_REPO


def _read_version_from_disk(project_root: str) -> str:
    init_py = os.path.join(project_root, "sandanalyze", "__init__.py")
    try:
        with open(init_py, "r", encoding="utf-8") as f:
            m = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', f.read())
            if m:
                return m.group(1)
    except OSError:
        pass
    return __version__


def _github_get_json(url: str, timeout: int = 6) -> tuple[int, Any]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"SandAnalyze/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except Exception:
        return 0, None


class UpdateManager:
    """Thread-safe background GitHub update checker & one-click upgrader."""

    def __init__(self, project_root: str) -> None:
        self.project_root = os.path.abspath(project_root)
        self._lock = threading.Lock()
        self._upgrade_lock = threading.Lock()
        self._started = False
        self._state: dict[str, Any] = {
            "status": "idle",  # idle | checking | up_to_date | update_available | offline | upgrading | upgraded
            "update_available": False,
            "current_version": __version__,
            "latest_version": __version__,
            "current_sha": "",
            "latest_sha": "",
            "branch": "",
            "repo": _detect_github_repo(self.project_root),
            "release_url": "",
            "release_notes": "",
            "published_at": "",
            "checked_at": 0,
            "error": "",
            "restart_required": False,
        }

    def start_background_checker(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True

        def _loop() -> None:
            # Small delay so Flask binds immediately before any network call
            time.sleep(2.0)
            while True:
                try:
                    self.check_for_updates(force=True)
                except Exception:
                    pass
                time.sleep(_CHECK_INTERVAL_SEC)

        t = threading.Thread(target=_loop, name="sandanalyze-updater", daemon=True)
        t.start()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def check_for_updates(self, force: bool = False) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            if not force and self._state["checked_at"] and (now - self._state["checked_at"]) < 120:
                return dict(self._state)
            self._state["status"] = "checking"

        repo = _detect_github_repo(self.project_root)
        rc_b, branch, _ = _run_git(self.project_root, ["branch", "--show-current"], timeout=5)
        branch = branch if rc_b == 0 and branch else "main"
        rc_h, cur_sha, _ = _run_git(self.project_root, ["rev-parse", "--short", "HEAD"], timeout=5)
        _, cur_full_sha, _ = _run_git(self.project_root, ["rev-parse", "HEAD"], timeout=5)
        cur_ver = _read_version_from_disk(self.project_root)

        update_available = False
        latest_ver = cur_ver
        latest_sha = cur_sha
        release_url = f"https://github.com/{repo}"
        release_notes = ""
        published_at = ""
        err = ""
        online = False

        # 1. Check GitHub Latest Release
        latest_tag = ""
        code_rel, rel_data = _github_get_json(f"https://api.github.com/repos/{repo}/releases/latest")
        if code_rel == 200 and isinstance(rel_data, dict):
            online = True
            raw_tag = str(rel_data.get("tag_name") or "").strip()
            tag = raw_tag.lstrip("vV")
            if tag and _parse_semver(tag) > _parse_semver(cur_ver):
                update_available = True
                latest_ver = tag
                latest_tag = raw_tag
                release_url = str(rel_data.get("html_url") or release_url)
                release_notes = str(rel_data.get("body") or rel_data.get("name") or "")[:1200]
                published_at = str(rel_data.get("published_at") or "")

        # 2. Check active branch HEAD commit on GitHub (also catches non-release pushes)
        code_cmt, cmt_data = _github_get_json(f"https://api.github.com/repos/{repo}/commits/{branch}")
        if code_cmt == 200 and isinstance(cmt_data, dict):
            online = True
            rem_full = str(cmt_data.get("sha") or "")
            rem_short = rem_full[:7]
            if rem_short:
                latest_sha = rem_short
            if rem_full and cur_full_sha and rem_full != cur_full_sha:
                # Verify remote commit is NOT already an ancestor of local HEAD (don't flag when local is ahead!)
                rc_anc, _, _ = _run_git(self.project_root, ["merge-base", "--is-ancestor", rem_full, "HEAD"], timeout=5)
                if rc_anc != 0:
                    update_available = True
                    if not release_notes:
                        msg = str((cmt_data.get("commit") or {}).get("message") or "")
                        release_notes = msg[:800]
                    if not published_at:
                        published_at = str(((cmt_data.get("commit") or {}).get("committer") or {}).get("date") or "")
                    if release_url == f"https://github.com/{repo}":
                        release_url = str(cmt_data.get("html_url") or release_url)

        if not online:
            status = "offline"
            err = "GitHub unreachable or rate-limited."
        else:
            status = "update_available" if update_available else "up_to_date"

        with self._lock:
            self._state.update({
                "status": status,
                "update_available": update_available,
                "current_version": cur_ver,
                "latest_version": latest_ver,
                "latest_tag": latest_tag,
                "current_sha": cur_sha,
                "latest_sha": latest_sha,
                "branch": branch,
                "repo": repo,
                "release_url": release_url,
                "release_notes": release_notes,
                "published_at": published_at,
                "checked_at": int(time.time()),
                "error": err,
            })
            return dict(self._state)

    def _upgrade_via_zipball(self, repo: str, branch: str, latest_tag: str, old_ver: str) -> dict[str, Any]:
        """Fallback upgrader for Docker / ZIP installs where `.git` is not present.
        Downloads the GitHub Release/Branch ZIP archive and updates code files while
        strictly preserving user data (`uploads/`, `cases/`, `reports/`, `sessions/`, `yara/`, `annotations/`, `symbols/`, `.env`).
        """
        urls = []
        if latest_tag:
            urls.append(f"https://github.com/{repo}/archive/refs/tags/{latest_tag}.zip")
        urls.append(f"https://github.com/{repo}/archive/refs/heads/{branch}.zip")

        logs: list[str] = ["No .git directory detected (Docker / Release ZIP install) — using GitHub ZIP archive updater."]
        zip_bytes = b""
        used_url = ""
        for u in urls:
            try:
                req = urllib.request.Request(u, headers={"User-Agent": f"SandAnalyze/{old_ver}"})
                with urllib.request.urlopen(req, timeout=45) as resp:
                    if resp.status == 200:
                        zip_bytes = resp.read(64 * 1024 * 1024)
                        used_url = u
                        break
            except Exception as exc:
                logs.append(f"Download attempt failed ({u}): {exc}")

        if not zip_bytes:
            with self._lock:
                self._state["status"] = "update_available"
            return {"ok": False, "error": "Could not download GitHub release/branch ZIP archive.", "log": "\n".join(logs)}

        logs.append(f"Downloaded {len(zip_bytes)} bytes from {used_url}")

        req_path = os.path.join(self.project_root, "requirements.txt")
        old_req_hash = ""
        if os.path.isfile(req_path):
            with open(req_path, "rb") as rf:
                old_req_hash = hashlib.sha256(rf.read()).hexdigest()

        _SYNC_FILES = ("app.py", "requirements.txt", "README.md")
        _SYNC_DIRS = ("sandanalyze", "static", "templates", "tests")
        copied = 0

        with tempfile.TemporaryDirectory(prefix="sa_upgrade_") as tmp:
            tmp_real = os.path.realpath(tmp)
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                for info in zf.infolist():
                    target_path = os.path.realpath(os.path.join(tmp_real, info.filename))
                    if not (target_path == tmp_real or target_path.startswith(tmp_real + os.sep)):
                        return {"ok": False, "error": "Unsafe path detected in downloaded archive.", "log": "\n".join(logs)}
                zf.extractall(tmp_real)
            entries = [os.path.join(tmp_real, e) for e in os.listdir(tmp_real) if os.path.isdir(os.path.join(tmp_real, e))]
            if not entries:
                return {"ok": False, "error": "Downloaded archive has unexpected layout.", "log": "\n".join(logs)}
            src_root = entries[0]

            for fname in _SYNC_FILES:
                sf = os.path.join(src_root, fname)
                if os.path.isfile(sf):
                    shutil.copy2(sf, os.path.join(self.project_root, fname))
                    copied += 1

            for dname in _SYNC_DIRS:
                sd = os.path.join(src_root, dname)
                if not os.path.isdir(sd):
                    continue
                for root, _dirs, files in os.walk(sd):
                    rel = os.path.relpath(root, src_root)
                    dst_dir = os.path.join(self.project_root, rel)
                    os.makedirs(dst_dir, exist_ok=True)
                    for fn in files:
                        if fn.endswith(".pyc"):
                            continue
                        shutil.copy2(os.path.join(root, fn), os.path.join(dst_dir, fn))
                        copied += 1

        logs.append(f"Synced {copied} application files (user data & .env preserved).")

        pip_updated = False
        new_req_hash = ""
        if os.path.isfile(req_path):
            with open(req_path, "rb") as rf:
                new_req_hash = hashlib.sha256(rf.read()).hexdigest()
        if new_req_hash and new_req_hash != old_req_hash:
            try:
                p = subprocess.run(
                    [sys.executable, "-m", "pip", "install", "-r", req_path, "--quiet"],
                    cwd=self.project_root,
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                pip_updated = p.returncode == 0
                logs.append(f"$ pip install -r requirements.txt\n{p.stdout.strip() or p.stderr.strip() or 'OK'}")
            except Exception as exc:
                logs.append(f"$ pip install failed: {exc}")

        new_ver = _read_version_from_disk(self.project_root)
        with self._lock:
            self._state.update({
                "status": "upgraded",
                "update_available": False,
                "current_version": new_ver,
                "latest_version": new_ver,
                "restart_required": True,
                "checked_at": int(time.time()),
                "error": "",
            })
        return {
            "ok": True,
            "updated": True,
            "method": "zipball",
            "old_version": old_ver,
            "new_version": new_ver,
            "old_sha": "",
            "new_sha": latest_tag or branch,
            "pip_updated": pip_updated,
            "restart_required": True,
            "log": "\n".join(logs),
            "message": f"Updated {old_ver} -> {new_ver} via GitHub ZIP archive. Restart server to apply.",
        }

    def perform_upgrade(self) -> dict[str, Any]:
        """Pull latest changes from GitHub (`git pull --ff-only`, or GitHub ZIP fallback if `.git` is absent)."""
        if not self._upgrade_lock.acquire(blocking=False):
            return {"ok": False, "error": "Upgrade already in progress."}
        try:
            with self._lock:
                self._state["status"] = "upgrading"
                branch = self._state.get("branch") or "main"
                repo = self._state.get("repo") or _DEFAULT_REPO
                latest_tag = self._state.get("latest_tag") or ""

            old_ver = _read_version_from_disk(self.project_root)

            # Docker / Release ZIP installation (no .git folder) -> use safe GitHub ZIP archive updater
            if not os.path.isdir(os.path.join(self.project_root, ".git")):
                return self._upgrade_via_zipball(repo, branch, latest_tag, old_ver)

            _, old_sha, _ = _run_git(self.project_root, ["rev-parse", "--short", "HEAD"], timeout=5)
            _, old_full, _ = _run_git(self.project_root, ["rev-parse", "HEAD"], timeout=5)
            logs: list[str] = []

            # Fetch latest from origin
            rc_f, out_f, err_f = _run_git(self.project_root, ["fetch", "origin", "--tags"], timeout=45)
            logs.append(f"$ git fetch origin --tags\n{out_f or err_f or 'OK'}")
            if rc_f != 0:
                with self._lock:
                    self._state["status"] = "update_available"
                return {"ok": False, "error": f"git fetch failed: {err_f or out_f}", "log": "\n\n".join(logs)}

            # Fast-forward pull (never clobbers uncommitted local edits)
            rc_p, out_p, err_p = _run_git(self.project_root, ["pull", "--ff-only", "origin", branch], timeout=60)
            logs.append(f"$ git pull --ff-only origin {branch}\n{out_p or err_p or 'OK'}")
            if rc_p != 0:
                with self._lock:
                    self._state["status"] = "update_available"
                return {
                    "ok": False,
                    "error": f"git pull --ff-only failed (uncommitted changes or diverged branch): {err_p or out_p}",
                    "log": "\n\n".join(logs),
                }

            _, new_sha, _ = _run_git(self.project_root, ["rev-parse", "--short", "HEAD"], timeout=5)
            _, new_full, _ = _run_git(self.project_root, ["rev-parse", "HEAD"], timeout=5)
            new_ver = _read_version_from_disk(self.project_root)

            # Check if requirements.txt changed and install updated dependencies
            pip_updated = False
            if old_full and new_full and old_full != new_full:
                rc_d, changed, _ = _run_git(self.project_root, ["diff", "--name-only", old_full, new_full], timeout=10)
                if rc_d == 0 and "requirements.txt" in changed.splitlines():
                    req_path = os.path.join(self.project_root, "requirements.txt")
                    if os.path.isfile(req_path):
                        try:
                            p = subprocess.run(
                                [sys.executable, "-m", "pip", "install", "-r", req_path, "--quiet"],
                                cwd=self.project_root,
                                capture_output=True,
                                text=True,
                                timeout=180,
                            )
                            pip_updated = p.returncode == 0
                            logs.append(f"$ pip install -r requirements.txt\n{p.stdout.strip() or p.stderr.strip() or 'OK'}")
                        except Exception as exc:
                            logs.append(f"$ pip install failed: {exc}")

            updated = (new_full != old_full) or (new_ver != old_ver)
            with self._lock:
                self._state.update({
                    "status": "upgraded" if updated else "up_to_date",
                    "update_available": False,
                    "current_version": new_ver,
                    "latest_version": new_ver,
                    "current_sha": new_sha,
                    "latest_sha": new_sha,
                    "restart_required": updated,
                    "checked_at": int(time.time()),
                    "error": "",
                })

            return {
                "ok": True,
                "updated": updated,
                "old_version": old_ver,
                "new_version": new_ver,
                "old_sha": old_sha,
                "new_sha": new_sha,
                "pip_updated": pip_updated,
                "restart_required": updated,
                "log": "\n\n".join(logs),
                "message": (
                    f"Updated {old_ver} ({old_sha}) -> {new_ver} ({new_sha}). Restart server to apply."
                    if updated
                    else f"Already up to date ({new_ver} @ {new_sha})."
                ),
            }
        finally:
            self._upgrade_lock.release()


def schedule_server_restart(delay_sec: float = 0.8) -> None:
    """Gracefully re-exec the current Python server process after HTTP response flushes."""
    def _do_restart() -> None:
        time.sleep(delay_sec)
        os.execv(sys.executable, [sys.executable, *sys.argv])

    threading.Thread(target=_do_restart, name="sandanalyze-restart", daemon=True).start()
