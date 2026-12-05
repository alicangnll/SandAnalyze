"""Case Workspaces & Audit Log Manager for SandAnalyze.

Provides isolated DFIR case folders (`cases/<case_id>/`) with:
- Zero breaking changes: `"default"` maps to the existing `uploads/` directory.
- Per-case metadata (`case.json`) and append-only UTC audit trail (`audit.jsonl`).
- One-click Case Bundle ZIP export (metadata + audit log + case samples).
"""

from __future__ import annotations

import datetime
import io
import json
import os
import re
import shutil
import threading
import zipfile
from typing import Any


def _utc_now() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _slugify(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_-]+", "_", (name or "").strip()).strip("_").lower()
    return s[:48] or "case"


_MAX_CASE_EXPORT_BYTES = 2 * 1024 * 1024 * 1024


class CaseManager:
    def __init__(self, project_root: str, default_uploads_dir: str) -> None:
        self.project_root = os.path.abspath(project_root)
        self.default_uploads_dir = os.path.abspath(default_uploads_dir)
        self.cases_root = os.path.join(self.project_root, "cases")
        self._lock = threading.Lock()
        self._active_case = "default"
        os.makedirs(self.default_uploads_dir, exist_ok=True)
        os.makedirs(self.cases_root, exist_ok=True)

    @property
    def active_case_id(self) -> str:
        with self._lock:
            return self._active_case

    def get_case_uploads_dir(self, case_id: str | None = None) -> str:
        cid = case_id or self.active_case_id
        if cid == "default":
            return self.default_uploads_dir
        d = os.path.join(self.cases_root, _slugify(cid), "uploads")
        os.makedirs(d, exist_ok=True)
        return d

    def _audit_path(self, case_id: str | None = None) -> str:
        cid = case_id or self.active_case_id
        if cid == "default":
            return os.path.join(self.cases_root, "_default_audit.jsonl")
        cdir = os.path.join(self.cases_root, _slugify(cid))
        os.makedirs(cdir, exist_ok=True)
        return os.path.join(cdir, "audit.jsonl")

    def log_audit(self, action: str, detail: str = "", case_id: str | None = None) -> None:
        entry = {"timestamp": _utc_now(), "case": case_id or self.active_case_id, "action": action, "detail": detail[:300]}
        try:
            with open(self._audit_path(case_id), "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except OSError:
            pass

    def get_audit_log(self, case_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        p = self._audit_path(case_id)
        if not os.path.isfile(p):
            return []
        rows: list[dict[str, Any]] = []
        try:
            with open(p, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        rows.append(json.loads(line))
        except Exception:
            pass
        return rows[-limit:][::-1]

    def list_cases(self) -> list[dict[str, Any]]:
        active = self.active_case_id
        def_files = [f for f in os.listdir(self.default_uploads_dir) if not f.startswith(".")] if os.path.isdir(self.default_uploads_dir) else []
        out: list[dict[str, Any]] = [
            {
                "id": "default",
                "name": "Default Workspace",
                "description": "Shared uploads/ & exefiles/ workspace",
                "created_at": "",
                "sample_count": len(def_files),
                "active": active == "default",
            }
        ]
        if os.path.isdir(self.cases_root):
            for entry in sorted(os.listdir(self.cases_root)):
                cdir = os.path.join(self.cases_root, entry)
                meta_p = os.path.join(cdir, "case.json")
                if not os.path.isdir(cdir) or not os.path.isfile(meta_p):
                    continue
                try:
                    with open(meta_p, "r", encoding="utf-8") as f:
                        meta = json.load(f)
                    udir = os.path.join(cdir, "uploads")
                    cnt = len([x for x in os.listdir(udir) if not x.startswith(".")]) if os.path.isdir(udir) else 0
                    out.append({
                        "id": entry,
                        "name": meta.get("name") or entry,
                        "description": meta.get("description") or "",
                        "created_at": meta.get("created_at") or "",
                        "sample_count": cnt,
                        "active": active == entry,
                    })
                except Exception:
                    continue
        return out

    def create_case(self, name: str, description: str = "") -> dict[str, Any]:
        cid = _slugify(name)
        if cid == "default":
            raise ValueError("Cannot overwrite the default workspace.")
        cdir = os.path.join(self.cases_root, cid)
        if os.path.exists(cdir):
            raise ValueError(f"Case already exists: {cid}")
        os.makedirs(os.path.join(cdir, "uploads"), exist_ok=True)
        meta = {
            "id": cid,
            "name": name.strip() or cid,
            "description": description.strip(),
            "created_at": _utc_now(),
        }
        with open(os.path.join(cdir, "case.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        self.log_audit("case_created", f"Created case '{meta['name']}'", case_id=cid)
        return {**meta, "sample_count": 0, "active": False}

    def select_case(self, case_id: str) -> str:
        cid = "default" if case_id == "default" else _slugify(case_id)
        if cid != "default" and not os.path.isdir(os.path.join(self.cases_root, cid)):
            raise FileNotFoundError(f"Case not found: {case_id}")
        with self._lock:
            self._active_case = cid
        self.log_audit("case_selected", f"Switched active workspace to '{cid}'", case_id=cid)
        return self.get_case_uploads_dir(cid)

    def delete_case(self, case_id: str) -> bool:
        cid = _slugify(case_id)
        if cid == "default":
            raise ValueError("Cannot delete the default workspace.")
        cdir = os.path.join(self.cases_root, cid)
        if not os.path.isdir(cdir):
            return False
        shutil.rmtree(cdir)
        with self._lock:
            if self._active_case == cid:
                self._active_case = "default"
        return True

    def export_case_zip(self, case_id: str | None = None) -> tuple[str, bytes]:
        """Build the case archive in memory; the total input is capped so a request cannot exhaust RAM."""
        cid = case_id or self.active_case_id
        udir = self.get_case_uploads_dir(cid)
        members: list[tuple[str, str]] = []
        total = 0
        if cid != "default":
            mp = os.path.join(self.cases_root, _slugify(cid), "case.json")
            if os.path.isfile(mp):
                members.append((mp, "case.json"))
                total += os.path.getsize(mp)
        ap = self._audit_path(cid)
        if os.path.isfile(ap):
            members.append((ap, "audit.jsonl"))
            total += os.path.getsize(ap)
        if os.path.isdir(udir):
            for fn in sorted(os.listdir(udir)):
                fp = os.path.join(udir, fn)
                if os.path.isfile(fp):
                    size = os.path.getsize(fp)
                    if size > 32 * 1024 * 1024:
                        continue
                    total += size
                    if total > _MAX_CASE_EXPORT_BYTES:
                        raise ValueError(f"Case archive would exceed {_MAX_CASE_EXPORT_BYTES // (1024 * 1024)} MB; export large cases file by file.")
                    members.append((fp, f"samples/{fn}"))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fp, arcname in members:
                zf.write(fp, arcname)
        self.log_audit("case_export", f"files={len(members)} bytes={total} archive={buf.tell()}", case_id=cid)
        return f"sandanalyze_case_{cid}.zip", buf.getvalue()
