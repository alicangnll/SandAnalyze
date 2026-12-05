"""Pure-Python, Zero-Keyword Docker & OCI Container Image Forensics Engine.

Supports:
- `docker save` archives (`.tar`, `.tar.gz`, `.tgz` containing `manifest.json` + layer tars)
- OCI Image Layout archives (`oci-layout` + `index.json` + `blobs/sha256/...`)

Structural & Behavioral Forensics (ZERO keyword/signature lists):
- Full Image Config & Dockerfile Build History reconstruction (`Entrypoint`, `Cmd`, `Env`, `User`, `ExposedPorts`, `Labels`)
- Layer-by-Layer Filesystem Diff & Whiteout Recovery (`.wh.<file>` / `.wh..wh..opq`):
  identifies files added in an earlier layer and deleted in a later layer (still intact in earlier layer!)
- POSIX Permission Anomalies from `tarinfo.mode`: SUID (`04000`), SGID (`02000`), World-Writable (`0002`)
- Binary / Script Discovery per layer by binary magic (`\x7fELF`, `MZ`, Mach-O, `#!`)
- Mathematical High-Entropy ENV / Build-History Token Detection (`len >= 24`, Shannon `H >= 4.2`)
- 1-Click Extraction of any file (including deleted files from earlier layers) into `uploads/`
"""

from __future__ import annotations

import io
import json
import os
import stat
import tarfile
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE
from sandanalyze.heuristic_engine import shannon_entropy


_MAX_SCAN_MEMBERS = 50000
_MAX_LAYER_BYTES = 512 * 1024 * 1024
_MAX_LAYER_MEMBERS = 20000
_SMALL_MEMBER_BYTES = 16 * 1024 * 1024


def _open_tar(path: str) -> tarfile.TarFile:
    return tarfile.open(path, mode="r:*")


def _scan_members(tf: tarfile.TarFile, wanted: set[str], limit: int = _MAX_SCAN_MEMBERS) -> dict[str, tarfile.TarInfo]:
    """Forward scan for wanted member names; the full member list is never materialised in memory."""
    found: dict[str, tarfile.TarInfo] = {}
    for _ in range(limit):
        try:
            m = tf.next()
        except (tarfile.ReadError, EOFError, OSError):
            break
        if m is None:
            break
        key = m.name.lstrip("./")
        if key in wanted and key not in found:
            found[key] = m
            if len(found) == len(wanted):
                break
    return found


def _scan_names(tf: tarfile.TarFile, limit: int) -> list[str]:
    names: list[str] = []
    for _ in range(limit):
        try:
            m = tf.next()
        except (tarfile.ReadError, EOFError, OSError):
            break
        if m is None:
            break
        names.append(m.name.lstrip("./"))
    return names


def _member_bytes(tf: tarfile.TarFile, member: tarfile.TarInfo, max_bytes: int) -> bytes:
    if member.size > max_bytes:
        raise ValueError(
            f"Archive member '{member.name}' is {member.size} bytes; only members up to "
            f"{max_bytes // (1024 * 1024)} MB are read into memory"
        )
    fobj = tf.extractfile(member)
    return fobj.read(max_bytes + 1) if fobj else b""


def _read_member(path: str, name: str, max_bytes: int = _SMALL_MEMBER_BYTES) -> bytes:
    """Read one member by name with a bounded forward scan (fresh handle, seekable archive)."""
    with _open_tar(path) as tf:
        member = _scan_members(tf, {name.lstrip("./")}).get(name.lstrip("./"))
        if member is None:
            raise ValueError(f"Member not found in archive: {name}")
        return _member_bytes(tf, member, max_bytes)


def detect_docker_image(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect whether a file is a `docker save` or OCI container image archive."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(512)
        except OSError:
            head = b""

    # Quick magic check: gzip (1f 8b) or POSIX ustar tar (offset 257 == b'ustar') or .tar/.tgz ext
    ext = os.path.splitext(path)[1].lower()
    looks_tar = (
        head[:2] == b"\x1f\x8b"
        or (len(head) >= 265 and head[257:262] == b"ustar")
        or ext in (".tar", ".tgz", ".gz")
    )
    if not looks_tar:
        return {"is_docker": False, "format": "", "kind": ""}

    try:
        with _open_tar(path) as tf:
            names = _scan_names(tf, 200)  # a 60,000-entry gzip bomb costs 200 header reads, not 60,000 TarInfos
            name_set = set(names)
            if "manifest.json" in name_set and (
                any(n.endswith("layer.tar") or n.startswith("blobs/sha256/") or n.endswith(".json") for n in names if n != "manifest.json")
            ):
                return {"is_docker": True, "format": "Docker Image Archive (docker save)", "kind": "docker_save"}
            if "oci-layout" in name_set and "index.json" in name_set:
                return {"is_docker": True, "format": "OCI Container Image Layout", "kind": "oci"}
    except Exception:
        pass
    return {"is_docker": False, "format": "", "kind": ""}


def _read_tar_member_bytes(tf: tarfile.TarFile, member_name: str) -> bytes:
    """Read one of the members located by the current forward scan; layers are capped at 512 MB."""
    member = getattr(tf, "_sandanalyze_members", {}).get(member_name.lstrip("./"))
    if member is None:
        raise ValueError(f"Member not found in archive: {member_name}")
    return _member_bytes(tf, member, _MAX_LAYER_BYTES)


def _str_entropy(s: str) -> float:
    return shannon_entropy(s.encode("utf-8", errors="ignore")) if s else 0.0


def analyze_docker_image(path: str) -> dict[str, Any]:
    """Run full Docker/OCI container image forensic analysis (cached)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Docker image not found: {path}")
    st = os.stat(path)
    cache_key = f"docker:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_docker_uncached(path))


def _analyze_docker_uncached(path: str) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    det = detect_docker_image(path)
    fmt = det["format"] or "Docker / OCI Container Image"

    repo_tags: list[str] = []
    config_json: dict[str, Any] = {}
    layer_paths: list[str] = []

    with _open_tar(path) as tf:
        if det["kind"] == "docker_save":
            manifest_raw = _read_member(path, "manifest.json")
            manifest = json.loads(manifest_raw.decode("utf-8", errors="replace"))
            if isinstance(manifest, list) and manifest:
                entry = manifest[0]
                repo_tags = entry.get("RepoTags") or []
                cfg_name = entry.get("Config") or ""
                layer_paths = entry.get("Layers") or []
                if cfg_name:
                    try:
                        config_json = json.loads(_read_member(path, cfg_name).decode("utf-8", errors="replace"))
                    except Exception:
                        config_json = {}
        elif det["kind"] == "oci":
            idx = json.loads(_read_member(path, "index.json").decode("utf-8", errors="replace"))
            descs = idx.get("manifests") or []
            if descs:
                dig = (descs[0].get("digest") or "").replace("sha256:", "")
                if dig:
                    m_obj = json.loads(_read_member(path, f"blobs/sha256/{dig}").decode("utf-8", errors="replace"))
                    c_dig = ((m_obj.get("config") or {}).get("digest") or "").replace("sha256:", "")
                    if c_dig:
                        config_json = json.loads(_read_member(path, f"blobs/sha256/{c_dig}").decode("utf-8", errors="replace"))
                    for lyr in m_obj.get("layers") or []:
                        ld = (lyr.get("digest") or "").replace("sha256:", "")
                        if ld:
                            layer_paths.append(f"blobs/sha256/{ld}")

        # Parse image config & Dockerfile history
        cfg = config_json.get("config") or {}
        env_list: list[str] = cfg.get("Env") or []
        env_entries: list[dict[str, Any]] = []
        anomalies: list[dict[str, Any]] = []

        for e in env_list:
            k, v = e.split("=", 1) if "=" in e else (e, "")
            ent = round(_str_entropy(v), 2) if len(v) >= 16 else 0.0
            high_ent = len(v) >= 24 and "/" not in v and ":" not in v and ent >= 4.2
            env_entries.append({"key": k, "value": v, "entropy": ent, "high_entropy": high_ent})
            if high_ent:
                anomalies.append({
                    "severity": "high",
                    "category": "high_entropy_env",
                    "title": f"High-Entropy Value Baked Into ENV `{k}`",
                    "detail": f"len={len(v)}, Shannon H={ent} — potential secret/API token/key embedded in image config.",
                })

        img_user = str(cfg.get("User") or "").strip()
        if not img_user or img_user in ("0", "root", "0:0"):
            anomalies.append({
                "severity": "medium",
                "category": "root_execution",
                "title": "Container Runs as Root (UID 0)",
                "detail": f"Image config `User` is `{img_user or '(unset -> root)'}` — elevated runtime privilege.",
            })

        history: list[dict[str, Any]] = []
        for idx_h, h in enumerate(config_json.get("history") or []):
            cmd = (h.get("created_by") or "").strip()
            history.append({
                "index": idx_h,
                "created": h.get("created") or "",
                "created_by": cmd,
                "empty_layer": bool(h.get("empty_layer")),
            })
            # Check for high-entropy opaque token embedded directly in Dockerfile RUN/ENV instruction
            for tok in cmd.split():
                clean_t = tok.strip("\"'`;,")
                if "=" in clean_t:
                    clean_t = clean_t.split("=", 1)[1].strip("\"'")
                if len(clean_t) >= 28 and "/" not in clean_t and "\\" not in clean_t and _str_entropy(clean_t) >= 4.4:
                    anomalies.append({
                        "severity": "high",
                        "category": "high_entropy_history",
                        "title": f"High-Entropy Token in Build Layer #{idx_h}",
                        "detail": f"Opaque token (len={len(clean_t)}, H={_str_entropy(clean_t):.2f}) persisted in Dockerfile history.",
                    })
                    break

        # Inspect every layer tar (files, whiteouts/deleted files, SUID/SGID, ELF/PE/Mach-O/scripts)
        layers_info: list[dict[str, Any]] = []
        # One bounded forward scan locates the layer members; nothing else about the archive is materialised.
        tf._sandanalyze_members = _scan_members(tf, {lp.lstrip("./") for lp in layer_paths[:32]})  # type: ignore[attr-defined]
        all_files: list[dict[str, Any]] = []
        seen_file_layer: dict[str, dict[str, Any]] = {}  # norm_path -> first/last layer record
        whiteouts: list[dict[str, Any]] = []
        suid_files: list[dict[str, Any]] = []
        executables: list[dict[str, Any]] = []

        for l_idx, lp in enumerate(layer_paths[:32]):
            try:
                l_bytes = _read_tar_member_bytes(tf, lp)
            except Exception:
                continue
            l_file_cnt = 0
            l_wh_cnt = 0
            l_exec_cnt = 0
            try:
                with tarfile.open(fileobj=io.BytesIO(l_bytes), mode="r:*") as ltf:
                    while True:
                        if l_file_cnt >= _MAX_LAYER_MEMBERS:
                            break
                        try:
                            m = ltf.next()
                        except (tarfile.ReadError, EOFError, OSError):
                            break
                        if m is None:
                            break
                        if m.isdir():
                            continue
                        norm_p = "/" + m.name.lstrip("./")
                        base_n = os.path.basename(norm_p)
                        dir_n = os.path.dirname(norm_p)
                        l_file_cnt += 1

                        # Whiteout (file deleted in this layer — check if recoverable from earlier layer!)
                        if base_n.startswith(".wh."):
                            l_wh_cnt += 1
                            target_name = base_n[4:] if base_n != ".wh..wh..opq" else "(opaque dir)"
                            target_full = os.path.normpath(os.path.join(dir_n, target_name)) if target_name != "(opaque dir)" else dir_n
                            earlier = seen_file_layer.get(target_full)
                            whiteouts.append({
                                "deleted_in_layer": l_idx,
                                "target_path": target_full,
                                "whiteout_marker": norm_p,
                                "recoverable": earlier is not None,
                                "earlier_layer": earlier["layer_index"] if earlier else None,
                                "earlier_layer_path": earlier["layer_path"] if earlier else "",
                                "earlier_member": earlier["member"] if earlier else "",
                                "earlier_size": earlier["size"] if earlier else 0,
                            })
                            continue

                        mode_oct = oct(m.mode & 0o7777)
                        is_suid = bool(m.mode & stat.S_ISUID)
                        is_sgid = bool(m.mode & stat.S_ISGID)
                        is_ww = bool(m.mode & 0o0002) and not m.issym()

                        # Inspect binary magic for small/medium regular files
                        magic_kind = ""
                        if m.isfile() and m.size > 4:
                            try:
                                fobj = ltf.extractfile(m)
                                head16 = fobj.read(16) if fobj else b""
                                if head16[:4] == b"\x7fELF":
                                    magic_kind = "ELF Binary"
                                elif head16[:2] == b"MZ":
                                    magic_kind = "PE Binary"
                                elif head16[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
                                    magic_kind = "Mach-O Binary"
                                elif head16[:2] == b"#!":
                                    magic_kind = "Script (#!)"
                            except Exception:
                                pass

                        rec = {
                            "layer_index": l_idx,
                            "layer_path": lp,
                            "member": m.name,
                            "path": norm_p,
                            "size": m.size,
                            "mode": mode_oct,
                            "uid": m.uid,
                            "gid": m.gid,
                            "kind": magic_kind or ("Symlink" if m.issym() else "File"),
                            "suid": is_suid,
                            "sgid": is_sgid,
                        }
                        seen_file_layer[norm_p] = rec
                        if len(all_files) < 500:
                            all_files.append(rec)
                        if is_suid or is_sgid:
                            suid_files.append(rec)
                        if magic_kind and len(executables) < 120:
                            l_exec_cnt += 1
                            executables.append(rec)
                        if is_ww and magic_kind:
                            anomalies.append({
                                "severity": "high",
                                "category": "world_writable_executable",
                                "title": f"World-Writable Executable in Layer #{l_idx}",
                                "detail": f"{norm_p} ({magic_kind}, mode={mode_oct})",
                            })
            except Exception:
                pass

            layers_info.append({
                "index": l_idx,
                "path": lp,
                "size": len(l_bytes),
                "file_count": l_file_cnt,
                "whiteout_count": l_wh_cnt,
                "exec_count": l_exec_cnt,
            })

        # Structural whiteout forensics alert: files deleted in a later layer but STILL recoverable!
        recoverable_wh = [w for w in whiteouts if w["recoverable"]]
        if recoverable_wh:
            anomalies.append({
                "severity": "high",
                "category": "deleted_layer_files",
                "title": f"{len(recoverable_wh)} Deleted File(s) Still Recoverable in Earlier Layers",
                "detail": "Whiteout markers hid files in later layers, but raw bytes remain intact: "
                + ", ".join(w["target_path"] for w in recoverable_wh[:5]),
            })
        if suid_files:
            anomalies.append({
                "severity": "medium",
                "category": "suid_sgid_binaries",
                "title": f"{len(suid_files)} SUID/SGID File(s) Present in Image",
                "detail": ", ".join(f"{s['path']} ({s['mode']})" for s in suid_files[:6]),
            })

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "format": fmt,
        "kind": det["kind"],
        "repo_tags": repo_tags,
        "meta": {
            "os": config_json.get("os") or "linux",
            "arch": config_json.get("architecture") or "amd64",
            "created": config_json.get("created") or "",
            "author": config_json.get("author") or "",
            "user": str(cfg.get("User") or "root (default)"),
            "working_dir": cfg.get("WorkingDir") or "/",
            "entrypoint": cfg.get("Entrypoint") or [],
            "cmd": cfg.get("Cmd") or [],
            "exposed_ports": list((cfg.get("ExposedPorts") or {}).keys()),
            "volumes": list((cfg.get("Volumes") or {}).keys()),
            "labels": cfg.get("Labels") or {},
        },
        "env": env_entries,
        "history": history,
        "layers": layers_info,
        "whiteouts": whiteouts,
        "suid_files": suid_files,
        "executables": executables,
        "files": all_files,
        "anomalies": anomalies,
        "summary": {
            "layer_count": len(layers_info),
            "history_count": len(history),
            "file_count": len(all_files),
            "exec_count": len(executables),
            "suid_count": len(suid_files),
            "whiteout_count": len(whiteouts),
            "recoverable_deleted_count": len([w for w in whiteouts if w["recoverable"]]),
            "anomaly_count": len(anomalies),
        },
    }


def extract_docker_file(path: str, layer_path: str, member_path: str) -> tuple[str, bytes]:
    """Extract any file (including a deleted file from an earlier layer) from a Docker/OCI image."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Docker image not found: {path}")
    with _open_tar(path) as tf:
        l_bytes = _read_tar_member_bytes(tf, layer_path)
    with tarfile.open(fileobj=io.BytesIO(l_bytes), mode="r:*") as ltf:
        raw = _read_tar_member_bytes(ltf, member_path)
    safe_name = os.path.basename(member_path) or "docker_extracted.bin"
    return safe_name, raw
