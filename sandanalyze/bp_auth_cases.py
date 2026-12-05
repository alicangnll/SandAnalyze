"""Flask Blueprint for Auth/RBAC, Cases, Symbols, YARA, Auto-Updater & Background Tasks."""

from __future__ import annotations

import io
import os
import tempfile
from typing import Any

from flask import Blueprint, g, jsonify, request, send_file
from werkzeug.utils import secure_filename

from sandanalyze.auth_rbac import SESSION_COOKIE, AuthError, client_ip, public_endpoint
from sandanalyze.updater import schedule_server_restart


def _cookie_is_secure(req: Any) -> bool:
    forwarded_proto = (req.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    return bool(req.is_secure or forwarded_proto == "https")


def _root_fs_readonly(root: str) -> bool:
    try:
        return bool(os.statvfs(root).f_flag & getattr(os, "ST_RDONLY", 0))
    except OSError:
        return False


def create_auth_cases_blueprint(
    base_dir: str,
    manager: Any,
    case_manager: Any,
    yara_manager: Any,
    update_manager: Any,
    task_queue: Any,
    auth: Any,
    annotations_store: Any,
) -> Blueprint:
    bp = Blueprint("auth_cases", __name__)

    # -----------------------------------------------------------------------
    # Authentication (JWT in HttpOnly cookie, or Bearer for API clients)
    # -----------------------------------------------------------------------
    @bp.route("/api/auth/login", methods=["POST"])
    @public_endpoint
    def api_auth_login():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid login request"}), 400
        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify({"error": "Invalid username or password"}), 401
        ip = client_ip(request.remote_addr, request.headers.get("X-Forwarded-For"))
        try:
            sess = auth.login(username, password, remote_addr=ip)
        except AuthError as exc:
            if exc.status_code == 401:
                # Never echo an unrecognised "username" verbatim: a password typed into the wrong box ends up here.
                who = username.strip()[:64] if auth.is_known_account(username) else "(unknown user)"
                case_manager.log_audit("auth_login_failed", f"Sign-in failed for {who} from {ip or 'unknown'}")
            resp = jsonify({"error": exc.message})
            resp.status_code = exc.status_code
            if exc.retry_after:
                resp.headers["Retry-After"] = str(exc.retry_after)
            return resp
        case_manager.log_audit("auth_login", f"User '{sess['username']}' ({sess['role']}) logged in from {ip or 'unknown'}")
        body: dict[str, Any] = {"ok": True, "username": sess["username"], "role": sess["role"], "expires_in": sess["expires_in"]}
        if payload.get("include_token") is True:
            body["token"] = sess["token"]
        resp = jsonify(body)
        resp.set_cookie(
            SESSION_COOKIE, sess["token"], max_age=sess["expires_in"], httponly=True,
            secure=_cookie_is_secure(request), samesite="Strict", path="/api",
        )
        return resp

    @bp.route("/api/auth/me", methods=["GET"])
    def api_auth_me():
        ident = g.auth
        return jsonify({
            "auth_enabled": True,
            "authenticated": True,
            "username": ident["username"],
            "role": ident["role"],
            "expires_at": ident["exp"],
        })

    @bp.route("/api/auth/logout", methods=["POST"])
    def api_auth_logout():
        auth.revoke(g.auth.get("jti"))
        case_manager.log_audit("auth_logout", f"User '{g.auth.get('username')}' signed out")
        resp = jsonify({"ok": True})
        resp.set_cookie(SESSION_COOKIE, "", expires=0, max_age=0, httponly=True, secure=_cookie_is_secure(request), samesite="Strict", path="/api")
        return resp

    @bp.route("/api/health", methods=["GET"])
    @public_endpoint
    def api_health():
        """Liveness probe for container orchestration; carries no version or environment detail."""
        return jsonify({"status": "ok"})

    # -----------------------------------------------------------------------
    # Symbol Profiles (Volatility ISF / PDB 7.00)
    # -----------------------------------------------------------------------
    @bp.route("/api/symbols", methods=["GET"])
    def api_symbols_list():
        from sandanalyze.symbol_loader import list_symbol_profiles

        return jsonify({"profiles": list_symbol_profiles(base_dir)})

    @bp.route("/api/symbols/parse/<path:filename>", methods=["GET"])
    def api_symbols_parse(filename: str):
        try:
            from sandanalyze.symbol_loader import parse_symbol_file

            path = manager.resolve_sample_path(filename)
            return jsonify(parse_symbol_file(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    # -----------------------------------------------------------------------
    # Isolated DFIR Case Workspaces
    # -----------------------------------------------------------------------
    @bp.route("/api/cases", methods=["GET", "POST"])
    def api_cases():
        if request.method == "POST":
            payload = request.get_json(silent=True) or {}
            name = (payload.get("name") or "").strip()
            desc = (payload.get("description") or "").strip()
            if not name:
                return jsonify({"error": "Case name is required"}), 400
            try:
                created = case_manager.create_case(name, desc)
                return jsonify({"case": created, "cases": case_manager.list_cases()}), 201
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
        return jsonify({"active_case": case_manager.active_case_id, "cases": case_manager.list_cases(), "audit": case_manager.get_audit_log(limit=30)})

    @bp.route("/api/cases/<case_id>/select", methods=["POST"])
    def api_cases_select(case_id: str):
        try:
            new_uploads = case_manager.select_case(case_id)
            manager.uploads_dir = new_uploads
            annotations_store.active_case = case_manager.active_case_id
            return jsonify({"active_case": case_manager.active_case_id, "cases": case_manager.list_cases()})
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404

    @bp.route("/api/cases/<case_id>", methods=["DELETE"])
    def api_cases_delete(case_id: str):
        try:
            ok = case_manager.delete_case(case_id)
            if not ok:
                return jsonify({"error": "Case not found"}), 404
            manager.uploads_dir = case_manager.get_case_uploads_dir()
            annotations_store.active_case = case_manager.active_case_id
            return jsonify({"active_case": case_manager.active_case_id, "cases": case_manager.list_cases()})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @bp.route("/api/cases/<case_id>/export", methods=["GET"])
    def api_cases_export(case_id: str):
        try:
            out_name, raw = case_manager.export_case_zip(case_id)
            return send_file(io.BytesIO(raw), as_attachment=True, download_name=out_name, mimetype="application/zip")
        except Exception as exc:
            return jsonify({"error": f"Case export failed: {exc}"}), 500

    # -----------------------------------------------------------------------
    # Background DFIR Task Queue
    # -----------------------------------------------------------------------
    @bp.route("/api/tasks", methods=["GET", "POST"])
    def api_tasks():
        if request.method == "GET":
            return jsonify({"tasks": task_queue.list_tasks()})
        payload = request.get_json(silent=True) or {}
        kind = str(payload.get("kind") or "").strip().lower()
        target = str(payload.get("filename") or payload.get("target") or "").strip()
        if not kind:
            return jsonify({"error": "Task 'kind' is required"}), 400
        try:
            if kind == "carve":
                from sandanalyze.file_carver import carve_raw_files

                path = manager.resolve_sample_path(target)
                max_mb = max(4, min(512, int(payload.get("max_mb") or 128)))
                task = task_queue.submit("carve", target, lambda: carve_raw_files(path, max_scan_mb=max_mb))
            elif kind == "memforensics":
                from sandanalyze.memory_forensics import analyze_memory_image

                path = manager.resolve_sample_path(target)
                task = task_queue.submit("memforensics", target, lambda: analyze_memory_image(path))
            elif kind == "mbr":
                from sandanalyze.mbr_analyzer import analyze_mbr_image

                path = manager.resolve_sample_path(target)
                task = task_queue.submit("mbr", target, lambda: analyze_mbr_image(path))
            elif kind == "pcap":
                from sandanalyze.pcap_analyzer import analyze_pcap_file

                path = manager.resolve_sample_path(target)
                keylog = str(payload.get("keylog") or "")
                if len(keylog) > 8 * 1024 * 1024:
                    return jsonify({"error": "SSLKEYLOGFILE content exceeds 8 MB"}), 413
                task = task_queue.submit("pcap", target, lambda: analyze_pcap_file(path, keylog_text=keylog))
            elif kind == "timeline":
                from sandanalyze.timeline_engine import build_super_timeline

                path = manager.resolve_sample_path(target)
                limit = min(max(10, int(payload.get("limit") or 500)), 1500)
                task = task_queue.submit("timeline", target, lambda: build_super_timeline([(target, path)], limit=limit))
            else:
                return jsonify({"error": f"Unsupported task kind: {kind}"}), 400
            return jsonify(task), 202
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Task submit failed: {exc}"}), 400

    @bp.route("/api/tasks/<task_id>", methods=["GET"])
    def api_task_detail(task_id: str):
        item = task_queue.get_task(task_id, include_result=True)
        if not item:
            return jsonify({"error": "Task not found"}), 404
        return jsonify(item)

    # -----------------------------------------------------------------------
    # Auto-Updater
    # -----------------------------------------------------------------------
    @bp.route("/api/update/status", methods=["GET"])
    def api_update_status():
        if request.args.get("force") == "1":
            return jsonify(update_manager.check_for_updates(force=True))
        st = update_manager.get_status()
        if not st.get("checked_at"):
            update_manager.start_background_checker()
        return jsonify(st)

    @bp.route("/api/update/check", methods=["POST"])
    def api_update_check():
        return jsonify(update_manager.check_for_updates(force=True))

    @bp.route("/api/update/upgrade", methods=["POST"])
    def api_update_upgrade():
        if _root_fs_readonly(base_dir):
            return jsonify({
                "ok": False,
                "error": "Immutable deployment: the application directory is read-only, so in-place upgrades are disabled. "
                         "Update by rebuilding the image: docker compose up --build -d",
            }), 409
        res = update_manager.perform_upgrade()
        return jsonify(res), (200 if res.get("ok") else 400)

    @bp.route("/api/update/restart", methods=["POST"])
    def api_update_restart():
        schedule_server_restart(delay_sec=0.8)
        return jsonify({"ok": True, "message": "Server restarting..."})

    # -----------------------------------------------------------------------
    # YARA Rule Import, Generator & Scanning
    # -----------------------------------------------------------------------
    @bp.route("/api/yara/generate/<path:filename>", methods=["POST"])
    def api_yara_generate_structural(filename: str):
        try:
            from sandanalyze.yara_generator import generate_structural_yara

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            res = generate_structural_yara(path, rule_name=str(payload.get("rule_name") or ""))
            if payload.get("save"):
                os.makedirs(yara_manager.yara_dir, exist_ok=True)
                dest = os.path.join(yara_manager.yara_dir, res["filename"])
                with open(dest, "w", encoding="utf-8") as f:
                    f.write(res["rule"])
                res["saved_as"] = res["filename"]
                case_manager.log_audit("yara_generated", f"Generated & saved {res['filename']} from {filename}")
            return jsonify(res)
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Structural YARA generation failed: {exc}"}), 500

    @bp.route("/api/yara/rules", methods=["GET"])
    def api_yara_list():
        return jsonify({**yara_manager.get_status(), "rules": yara_manager.list_rules()})

    @bp.route("/api/yara/upload", methods=["POST"])
    def api_yara_upload():
        if "file" not in request.files:
            return jsonify({"error": "No file part in request"}), 400
        f = request.files["file"]
        if not f.filename:
            return jsonify({"error": "Empty filename"}), 400
        with tempfile.TemporaryDirectory(prefix="sandanalyze_yara_up_") as tmp:
            tmp_path = os.path.join(tmp, os.path.basename(f.filename))
            f.save(tmp_path)
            try:
                res = yara_manager.import_file(tmp_path, f.filename)
                return jsonify(res), 201
            except (ValueError, RuntimeError) as exc:
                return jsonify({"error": str(exc)}), 400
            except Exception as exc:
                return jsonify({"error": f"Import failed: {exc}"}), 500

    @bp.route("/api/yara/fetch", methods=["POST"])
    def api_yara_fetch():
        payload = request.get_json(silent=True) or {}
        url = (payload.get("url") or "").strip()
        if not url:
            return jsonify({"error": "URL is required"}), 400
        try:
            res = yara_manager.fetch_from_url(url)
            return jsonify(res), 201
        except (ValueError, RuntimeError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Fetch failed: {exc}"}), 500

    @bp.route("/api/yara/rules/<path:rel_path>", methods=["DELETE"])
    def api_yara_delete(rel_path: str):
        try:
            ok = yara_manager.delete_rule(rel_path)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not ok:
            return jsonify({"error": "Rule not found"}), 404
        return jsonify({"message": f"Deleted {rel_path}"})

    @bp.route("/api/yara/save", methods=["POST"])
    def api_yara_save():
        payload = request.get_json(silent=True) or {}
        name = secure_filename((payload.get("filename") or "generated_rule.yar").strip())
        content = (payload.get("content") or "").strip()
        if not content:
            return jsonify({"error": "Rule content is required"}), 400
        if not name.endswith((".yar", ".yara")):
            name += ".yar"
        os.makedirs(yara_manager.yara_dir, exist_ok=True)
        dest = os.path.join(yara_manager.yara_dir, name)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(content + "\n")
        return jsonify({"saved": name, "path": dest, "rules": yara_manager.list_rules()}), 201

    @bp.route("/api/yara/scan/<path:filename>", methods=["POST"])
    def api_yara_scan(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            return jsonify(yara_manager.scan_binary(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"YARA scan failed: {exc}"}), 500

    return bp
