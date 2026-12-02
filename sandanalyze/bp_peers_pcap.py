"""Flask Blueprint for SandAcquire Remote Endpoint Peering & Pure-Python PCAP Forensics."""

from __future__ import annotations

import json
import os
from typing import Any

from flask import Blueprint, jsonify, request

from sandanalyze.pcap_analyzer import analyze_pcap_file
from sandanalyze.peer_client import PeerRegistry, peer_pull_stream, peer_rpc


def create_peers_pcap_blueprint(base_dir: str, manager: Any, case_manager: Any) -> Blueprint:
    bp = Blueprint("peers_pcap", __name__)
    peer_registry = PeerRegistry(os.path.join(base_dir, "sessions", "peers.json"))

    @bp.route("/api/pcap/<path:filename>", methods=["GET"])
    def api_pcap_analyze(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_pcap_file(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"PCAP analysis failed: {exc}"}), 500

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
            case_manager.record_audit("peer_paired", {"peer_id": rec["id"], "url": rec["url"], "os": rec.get("os")})
            return jsonify({"peer": rec, "peers": peer_registry.list_peers()}), 201
        except Exception as exc:
            return jsonify({"error": f"Pairing failed: {exc}"}), 400

    @bp.route("/api/peers/<peer_id>", methods=["DELETE"])
    def api_peer_delete(peer_id: str):
        if not peer_registry.remove_peer(peer_id):
            return jsonify({"error": "Peer not found"}), 404
        case_manager.record_audit("peer_removed", {"peer_id": peer_id})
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
            case_manager.record_audit(
                "peer_pulled_evidence",
                {"peer_id": peer_id, "remote_path": rpath, "filename": res["filename"], "sha256": res["sha256"]},
            )
            return jsonify(res), 201
        except Exception as exc:
            return jsonify({"error": f"Encrypted pull failed: {exc}"}), 502

    @bp.route("/api/peers/<peer_id>/acquire", methods=["POST"])
    def api_peer_acquire(peer_id: str):
        payload = request.get_json(silent=True) or {}
        res, err = _call_registered_peer(peer_id, "/peer/v1/acquire", payload, timeout=20)
        if err:
            return err
        case_manager.record_audit("peer_acquire_started", {"peer_id": peer_id, "mode": payload.get("mode"), "source": payload.get("source")})
        return jsonify(res), 202

    @bp.route("/api/peers/<peer_id>/job", methods=["GET", "POST"])
    def api_peer_job(peer_id: str):
        res, err = _call_registered_peer(peer_id, "/peer/v1/job", {}, timeout=15)
        return err if err else jsonify(res)

    return bp
