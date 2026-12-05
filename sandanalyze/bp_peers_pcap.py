"""Flask Blueprint for SandAcquire Remote Endpoint Peering & Pure-Python PCAP Forensics.

Routes are JWT-protected by the app-wide guard except four machine-authenticated agent
endpoints (enroll + reverse poll/result/upload), which carry their own cryptographic auth.
"""

from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any

from flask import Blueprint, jsonify, request
from werkzeug.exceptions import HTTPException

from sandanalyze.auth_rbac import client_ip, public_endpoint
from sandanalyze.pcap_analyzer import analyze_pcap_file
from sandanalyze.peer_client import PeerRegistry, aes256_gcm_decrypt, aes256_gcm_encrypt, peer_pull_stream, peer_rpc


def create_peers_pcap_blueprint(base_dir: str, manager: Any, case_manager: Any, auth: Any) -> Blueprint:
    bp = Blueprint("peers_pcap", __name__)
    peer_registry = PeerRegistry(os.path.join(base_dir, "sessions", "peers.json"))

    # Auto-Enrollment & Per-Agent AES-256-GCM Key Store (sessions/reverse_agents.json)
    rev_store_path = os.path.join(base_dir, "sessions", "reverse_agents.json")
    rev_key_hex = (os.environ.get("SANDANALYZE_REVERSE_KEY") or "").strip()
    if len(rev_key_hex) != 64:
        rev_key_hex = secrets.token_hex(32)
    rev_key = bytes.fromhex(rev_key_hex)
    rev_lock = threading.Lock()
    rev_agents: dict[str, dict[str, Any]] = {}
    rev_keys: dict[str, str] = {}  # agent_id -> unique 64-hex AES-256-GCM key
    rev_tokens: dict[str, float] = {}  # token -> expires_epoch
    rev_queues: dict[str, list[dict[str, Any]]] = {}
    rev_waiters: dict[str, tuple[threading.Event, dict[str, Any]]] = {}

    if os.path.isfile(rev_store_path):
        try:
            with open(rev_store_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                rev_keys.update(saved.get("keys") or {})
                for aid, meta in (saved.get("agents") or {}).items():
                    rev_agents[aid] = meta
        except Exception:
            pass

    def _save_rev_store() -> None:
        """Persist agent keys readable by the service account only (0600)."""
        try:
            os.makedirs(os.path.dirname(rev_store_path), exist_ok=True)
            fd = os.open(rev_store_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"keys": rev_keys, "agents": rev_agents}, f, indent=2)
            os.chmod(rev_store_path, 0o600)
        except Exception:
            pass

    def _prune_stale_uploads(max_idle_sec: int = 3600) -> None:
        """Drop uploads that stopped mid-transfer; their partial files are not evidence."""
        now = time.time()
        for uid in [u for u, s in rev_uploads.items() if now - s.get("last", now) > max_idle_sec]:
            st = rev_uploads.pop(uid)
            try:
                os.remove(st["path"])
            except OSError:
                pass

    def _key_for_agent(aid: str) -> bytes:
        kh = rev_keys.get(aid)
        if kh and len(kh) == 64:
            return bytes.fromhex(kh)
        return rev_key

    def _rev_decode() -> tuple[dict[str, Any], bytes]:
        body = request.get_json(silent=True) or {}
        aid_hint = str(body.get("agent_id") or "").strip()
        k = _key_for_agent(aid_hint) if aid_hint else rev_key
        raw = base64.b64decode(body.get("enc", ""))
        return json.loads(aes256_gcm_decrypt(k, raw).decode("utf-8")), k

    def _agent_for_key(k: bytes) -> str:
        """The agent authenticated by key `k`. The AES-256-GCM key is the credential: ids in
        request bodies only select which key is tried and are never trusted as identity."""
        with rev_lock:
            for aid, kh in rev_keys.items():
                try:
                    if kh and bytes.fromhex(kh) == k:
                        return aid
                except ValueError:
                    continue
        return "master-key"

    def _rev_encode(obj: dict[str, Any], key_bytes: bytes | None = None):
        k = key_bytes or rev_key
        blob = aes256_gcm_encrypt(k, json.dumps(obj).encode("utf-8"))
        return jsonify({"enc": base64.b64encode(blob).decode("ascii")})

    @bp.route("/api/peers/enroll/token", methods=["POST"])
    def api_enroll_token():
        tok = f"SA-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        ttl = 600  # 10 minutes
        with rev_lock:
            now = time.time()
            # Prune expired tokens
            for k in [tk for tk, exp in rev_tokens.items() if exp < now]:
                del rev_tokens[k]
            rev_tokens[tok] = now + ttl
        return jsonify({"token": tok, "expires_in_sec": ttl})

    @bp.route("/api/peers/enroll", methods=["POST"])
    @public_endpoint
    def api_peer_enroll():
        """Agent enrollment: a short-lived enrollment token is exchanged for a per-agent AES-256-GCM key."""
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            body = {}
        tok = str(body.get("token") or "").strip().upper()[:128]
        env_tok = (os.environ.get("SANDANALYZE_ENROLL_TOKEN") or "").strip().upper()
        ip = client_ip(request.remote_addr, request.headers.get("X-Forwarded-For"))
        now = time.time()
        with rev_lock:
            valid_tok = (bool(env_tok) and hmac.compare_digest(tok.encode("utf-8"), env_tok.encode("utf-8"))) or (
                tok in rev_tokens and rev_tokens[tok] >= now
            )
        if not valid_tok:
            wait = auth.enroll_retry_after(ip)
            if wait:
                resp = jsonify({"error": f"Too many rejected enrollment attempts. Try again in {wait} seconds."})
                resp.status_code = 429
                resp.headers["Retry-After"] = str(wait)
                return resp
            auth.enroll_failed(ip)
            case_manager.log_audit("peer_enroll_rejected", f"from={ip or 'unknown'}")
            return jsonify({"error": "Invalid or expired enrollment token"}), 401
        hostname = str(body.get("hostname") or "endpoint").strip()
        os_name = str(body.get("os") or "unknown").strip()
        arch = str(body.get("arch") or "unknown").strip()
        version = str(body.get("version") or "").strip()
        safe_host = "".join(c if c.isalnum() or c == "-" else "-" for c in hostname.lower()).strip("-") or "agent"
        aid = f"{safe_host}-{secrets.token_hex(3)}"
        agent_key_hex = secrets.token_hex(32)
        with rev_lock:
            rev_keys[aid] = agent_key_hex
            rev_agents[aid] = {
                "agent_id": aid,
                "hostname": hostname[:64],
                "os": os_name[:32],
                "arch": arch[:32],
                "version": version[:48],
                "cwd": str(body.get("cwd") or "")[:260],
                "enrolled_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "last_seen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            _save_rev_store()
        case_manager.log_audit("peer_auto_enrolled", f"agent={aid} host={hostname[:64]} os={os_name}/{arch} from={ip or 'unknown'}")
        return jsonify({
            "ok": True,
            "agent_id": aid,
            "key_hex": agent_key_hex,
            "cipher": "AES-256-GCM",
            "poll_interval": 3,
        }), 201

    @bp.route("/api/peers/reverse/agents", methods=["GET"])
    def api_rev_agents():
        with rev_lock:
            if os.path.isfile(rev_store_path):
                try:
                    with open(rev_store_path, "r", encoding="utf-8") as f:
                        saved = json.load(f)
                    if isinstance(saved, dict):
                        disk_agents = saved.get("agents") or {}
                        disk_keys = saved.get("keys") or {}
                        # Remove any stale test/removed agents no longer present on disk
                        for aid in list(rev_agents.keys()):
                            if aid not in disk_agents and aid.startswith("win11-ir-"):
                                rev_agents.pop(aid, None)
                                rev_keys.pop(aid, None)
                        for aid, meta in disk_agents.items():
                            rev_agents.setdefault(aid, meta)
                        for aid, kh in disk_keys.items():
                            rev_keys.setdefault(aid, kh)
                except Exception:
                    pass
            return jsonify({"agents": list(rev_agents.values())})

    @bp.route("/api/peers/reverse/<agent_id>", methods=["DELETE"])
    def api_rev_delete(agent_id: str):
        with rev_lock:
            if agent_id not in rev_agents and agent_id not in rev_keys:
                return jsonify({"error": "Agent not found"}), 404
            rev_agents.pop(agent_id, None)
            rev_keys.pop(agent_id, None)
            _save_rev_store()
        case_manager.log_audit("peer_reverse_removed", f"agent={agent_id}")
        return jsonify({"ok": True})

    @bp.route("/api/peers/reverse/poll", methods=["POST"])
    @public_endpoint
    def api_rev_poll():
        try:
            data, k = _rev_decode()
        except HTTPException:
            raise
        except Exception:
            return jsonify({"error": "AES-256-GCM auth failed"}), 401
        aid = str(data.get("agent_id") or "").strip()
        if not aid:
            return jsonify({"error": "agent_id required"}), 400
        with rev_lock:
            prev = rev_agents.get(aid) or {}
            rev_agents[aid] = {
                **prev,
                "agent_id": aid,
                "hostname": data.get("hostname", prev.get("hostname", "")),
                "os": data.get("os", prev.get("os", "")),
                "arch": data.get("arch", prev.get("arch", "")),
                "version": data.get("version", prev.get("version", "")),
                "cwd": data.get("cwd", prev.get("cwd", "")),
                "active_job": data.get("active_job"),
                "last_seen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            tasks = rev_queues.pop(aid, [])
        return _rev_encode({"ok": True, "tasks": tasks}, k)

    @bp.route("/api/peers/reverse/result", methods=["POST"])
    @public_endpoint
    def api_rev_result():
        try:
            data, k = _rev_decode()
        except HTTPException:
            raise
        except Exception:
            return jsonify({"error": "AES-256-GCM auth failed"}), 401
        tid = str(data.get("task_id") or "")
        with rev_lock:
            waiter = rev_waiters.get(tid)
            if waiter:
                ev, box = waiter
                box["result"] = data.get("result")
                ev.set()
        return _rev_encode({"ok": True}, k)

    rev_uploads: dict[str, dict[str, Any]] = {}

    @bp.route("/api/peers/reverse/upload", methods=["POST"])
    @public_endpoint
    def api_rev_upload():
        """Receive AES-256-GCM encrypted file chunks pushed by an auto-enrolled agent into uploads/."""
        import hashlib as _hl
        import re as _re

        try:
            data, k = _rev_decode()
        except HTTPException:
            raise
        except Exception:
            return jsonify({"error": "AES-256-GCM auth failed"}), 401
        uid = str(data.get("upload_id") or "").strip()[:128]
        if not uid:
            return jsonify({"error": "upload_id required"}), 400
        chunk = base64.b64decode(data.get("data_b64") or "")
        eof = bool(data.get("eof"))
        owner = _agent_for_key(k)
        declared_total = int(data.get("total_size") or 0)
        max_total = max(64, int(os.environ.get("SANDANALYZE_MAX_UPLOAD_MB", "4096"))) * 1024 * 1024

        with rev_lock:
            _prune_stale_uploads()
            st = rev_uploads.get(uid)
            if st is not None and st["agent_id"] != owner:
                return jsonify({"error": "upload_id belongs to another agent"}), 403
            if st is None:
                raw_name = str(data.get("filename") or f"pulled_{int(time.time())}.raw")
                safe_name = _re.sub(r"[^a-zA-Z0-9._-]+", "_", os.path.basename(raw_name)).strip("._") or "pulled.raw"
                os.makedirs(manager.uploads_dir, exist_ok=True)
                dst = os.path.join(manager.uploads_dir, safe_name)
                if os.path.exists(dst):
                    stem, ext = os.path.splitext(safe_name)
                    safe_name = f"{stem}_{int(time.time())}{ext}"
                    dst = os.path.join(manager.uploads_dir, safe_name)
                st = {
                    "agent_id": owner,
                    "filename": safe_name,
                    "path": dst,
                    "size": 0,
                    "total_size": declared_total,
                    "sha": _hl.sha256(),
                    "last": time.time(),
                }
                rev_uploads[uid] = st

            # A pushed image can never grow past the evidence upload limit (or its own declared size).
            limit = min(max_total, declared_total) if declared_total > 0 else max_total
            if st["size"] + len(chunk) > limit:
                rev_uploads.pop(uid, None)
                try:
                    os.remove(st["path"])
                except OSError:
                    pass
                return jsonify({"error": "Upload exceeds its declared or configured size limit"}), 413

            # Appends happen under the lock: concurrent chunks of one upload must not interleave.
            if chunk:
                with open(st["path"], "ab") as f:
                    f.write(chunk)
                st["size"] += len(chunk)
                st["sha"].update(chunk)
            st["last"] = time.time()

            if eof:
                rev_uploads.pop(uid, None)
                sha_hex = st["sha"].hexdigest()
                done = {"filename": st["filename"], "size": st["size"], "sha256": sha_hex}
            else:
                done = None

        if done is None:
            return _rev_encode({"ok": True, "received": st["size"]}, k)
        case_manager.log_audit("peer_pulled_evidence", f"agent={owner} file={done['filename']} bytes={done['size']} sha256={done['sha256']}")
        return _rev_encode({"ok": True, **done}, k)

    @bp.route("/api/peers/reverse/<agent_id>/upload_progress", methods=["GET"])
    def api_rev_upload_progress(agent_id: str):
        with rev_lock:
            for st in rev_uploads.values():
                if st.get("agent_id") == agent_id:
                    return jsonify({
                        "active": True,
                        "filename": st.get("filename", ""),
                        "received": st.get("size", 0),
                        "total": st.get("total_size", 0),
                    })
        return jsonify({"active": False, "received": 0, "total": 0})

    @bp.route("/api/peers/reverse/<agent_id>/exec", methods=["POST"])
    def api_rev_exec(agent_id: str):
        payload = request.get_json(silent=True) or {}
        cmd = str(payload.get("cmd") or "").strip()
        if not cmd:
            return jsonify({"error": "cmd required"}), 400
        cmd_payload = payload.get("payload") or {}
        tid = secrets.token_hex(8)
        ev = threading.Event()
        box: dict[str, Any] = {}
        with rev_lock:
            if agent_id not in rev_agents:
                return jsonify({"error": "Reverse agent not connected"}), 404
            case_manager.log_audit("peer_remote_command", f"agent={agent_id} cmd={cmd[:40]}")
            rev_waiters[tid] = (ev, box)
            rev_queues.setdefault(agent_id, []).append({"id": tid, "cmd": cmd, "payload": cmd_payload})
        wait_sec = float(payload.get("timeout") or 20)
        if cmd == "net/capture":
            dur = int(cmd_payload.get("duration_sec") or 10)
            wait_sec = max(wait_sec, float(dur + 20))
        elif cmd == "fs/push":
            wait_sec = max(wait_sec, 300.0)
        ok = ev.wait(timeout=wait_sec)
        with rev_lock:
            rev_waiters.pop(tid, None)
        if not ok:
            return jsonify({"error": "Timed out waiting for reverse agent response"}), 504
        res = box.get("result") or {"ok": True}

        # Automatically persist captured PCAP from remote agent straight into active case uploads/
        if cmd == "net/capture" and isinstance(res, dict) and res.get("ok") and res.get("pcap_b64"):
            import hashlib as _hl
            import re as _re

            raw_pcap = base64.b64decode(res.pop("pcap_b64"))
            raw_name = str(res.get("filename") or f"capture_{agent_id}_{int(time.time())}.pcap")
            safe_name = _re.sub(r"[^a-zA-Z0-9._-]+", "_", os.path.basename(raw_name)).strip("._")
            if not safe_name.endswith(".pcap"):
                safe_name += ".pcap"
            os.makedirs(manager.uploads_dir, exist_ok=True)
            dst = os.path.join(manager.uploads_dir, safe_name)
            with open(dst, "wb") as f:
                f.write(raw_pcap)
            sha = _hl.sha256(raw_pcap).hexdigest()
            res["saved"] = True
            res["filename"] = safe_name
            res["size"] = len(raw_pcap)
            res["sha256"] = sha
            case_manager.log_audit("peer_pcap_captured", f"agent={agent_id} file={safe_name} bytes={len(raw_pcap)} sha256={sha}")

        return jsonify(res)


    @bp.route("/api/peers", methods=["GET", "POST"])
    def api_peers():
        if request.method == "GET":
            return jsonify({"peers": peer_registry.list_peers()})
        payload = request.get_json(silent=True) or {}
        if isinstance(payload.get("bundle"), str) and payload["bundle"].strip():
            try:
                b = json.loads(payload["bundle"])
                payload = {**b, **{k: v for k, v in payload.items() if k != "bundle" and v}}
            except Exception:
                return jsonify({"error": "Invalid JSON pairing bundle"}), 400
        url = (payload.get("url") or "").strip()
        key_hex = (payload.get("key_hex") or "").strip()
        name = (payload.get("name") or "").strip()
        tls_fp = (payload.get("tls_fingerprint") or payload.get("tls_fp") or "").strip()
        if not url or not key_hex:
            return jsonify({"error": "url and key_hex are required"}), 400
        try:
            rec = peer_registry.pair_peer(name=name, url=url, key_hex=key_hex, tls_fp=tls_fp)
            case_manager.log_audit("peer_paired", f"peer={rec['id']} url={rec['url']} os={rec.get('os')}")
            return jsonify({"peer": rec, "peers": peer_registry.list_peers()}), 201
        except Exception as exc:
            return jsonify({"error": f"Pairing failed: {exc}"}), 400

    @bp.route("/api/peers/<peer_id>", methods=["DELETE"])
    def api_peer_delete(peer_id: str):
        if not peer_registry.remove_peer(peer_id):
            return jsonify({"error": "Peer not found"}), 404
        case_manager.log_audit("peer_removed", f"peer={peer_id}")
        return jsonify({"ok": True, "peers": peer_registry.list_peers()})

    def _call_registered_peer(peer_id: str, endpoint: str, payload: dict | None = None, timeout: int = 25):
        peer = peer_registry.get_peer(peer_id)
        if not peer:
            return None, (jsonify({"error": "Peer not found"}), 404)
        try:
            res, _ = peer_rpc(
                peer["url"],
                peer["key_hex"],
                endpoint,
                payload or {},
                tls_fp=peer.get("tls_fingerprint", ""),
                timeout=timeout,
            )
            return res, None
        except Exception as exc:
            return None, (jsonify({"error": str(exc)}), 502)

    @bp.route("/api/peers/<peer_id>/ping", methods=["POST"])
    def api_peer_ping(peer_id: str):
        res, err = _call_registered_peer(peer_id, "/peer/v1/ping", {}, timeout=10)
        return err if err else jsonify(res)

    @bp.route("/api/peers/<peer_id>/devices", methods=["POST"])
    def api_peer_devices(peer_id: str):
        res, err = _call_registered_peer(peer_id, "/peer/v1/devices", {}, timeout=20)
        return err if err else jsonify(res)

    @bp.route("/api/peers/<peer_id>/fs/list", methods=["POST"])
    def api_peer_fs_list(peer_id: str):
        payload = request.get_json(silent=True) or {}
        res, err = _call_registered_peer(peer_id, "/peer/v1/fs/list", {"path": payload.get("path", "")}, timeout=20)
        return err if err else jsonify(res)

    @bp.route("/api/peers/<peer_id>/fs/inspect", methods=["POST"])
    def api_peer_fs_inspect(peer_id: str):
        payload = request.get_json(silent=True) or {}
        rpath = (payload.get("path") or "").strip()
        if not rpath:
            return jsonify({"error": "path is required"}), 400
        res, err = _call_registered_peer(peer_id, "/peer/v1/fs/inspect", {"path": rpath}, timeout=60)
        return err if err else jsonify(res)

    @bp.route("/api/peers/<peer_id>/fs/pull", methods=["POST"])
    def api_peer_fs_pull(peer_id: str):
        peer = peer_registry.get_peer(peer_id)
        if not peer:
            return jsonify({"error": "Peer not found"}), 404
        payload = request.get_json(silent=True) or {}
        rpath = (payload.get("path") or "").strip()
        max_mb = int(payload.get("max_mb") or 0)
        if not rpath:
            return jsonify({"error": "path is required"}), 400
        try:
            res = peer_pull_stream(
                peer["url"],
                peer["key_hex"],
                rpath,
                manager.uploads_dir,
                tls_fp=peer.get("tls_fingerprint", ""),
                max_mb=max_mb,
            )
            case_manager.log_audit("peer_pulled_evidence", f"peer={peer_id} file={res['filename']} sha256={res['sha256']}")
            return jsonify(res), 201
        except Exception as exc:
            return jsonify({"error": f"Encrypted pull failed: {exc}"}), 502

    @bp.route("/api/peers/<peer_id>/acquire", methods=["POST"])
    def api_peer_acquire(peer_id: str):
        payload = request.get_json(silent=True) or {}
        res, err = _call_registered_peer(peer_id, "/peer/v1/acquire", payload, timeout=20)
        if err:
            return err
        case_manager.log_audit("peer_acquire_started", f"peer={peer_id} mode={payload.get('mode')} source={payload.get('source')}")
        return jsonify(res), 202

    @bp.route("/api/peers/<peer_id>/job", methods=["GET", "POST"])
    def api_peer_job(peer_id: str):
        res, err = _call_registered_peer(peer_id, "/peer/v1/job", {}, timeout=15)
        return err if err else jsonify(res)

    return bp
