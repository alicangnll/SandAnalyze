"""SandAnalyze WebUI — Flask server and REST API."""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import gzip
import io
import json
from flask import Flask, Response, jsonify, render_template, request, send_file, stream_with_context
from werkzeug.utils import secure_filename

from sandanalyze import __version__
from sandanalyze.ai_agent import get_providers_status, list_provider_models, load_dotenv, run_ai_chat, stream_ai_chat
from sandanalyze.apk_decompiler import decompile_apk_project, export_apk_java_zip
from sandanalyze.cache import API_ANALYSIS_CACHE, DEX_PARSE_CACHE, file_fingerprint
from sandanalyze.cfg import analyze_cfg
from sandanalyze.decompiler import decompile_all_functions, decompile_function, search_decompiler_strings
from sandanalyze.engine import SandboxManager
from sandanalyze.inspector import (
    disassemble_bytes,
    extract_artifact,
    inspect_binary,
    read_hex_slice,
    search_binary,
)
from sandanalyze.mcp_server import SandAnalyzeMCP
from sandanalyze.qdb_manager import QdbManager
from sandanalyze.re_tools import (
    AnnotationsStore,
    analyze_xrefs,
    build_call_graph,
    diff_binaries,
    patch_binary,
    unpack_or_carve,
)
from sandanalyze.case_manager import CaseManager
from sandanalyze.updater import UpdateManager, schedule_server_restart
from sandanalyze.yara_engine import YaraManager

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(BASE_DIR)

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
_MAX_UPLOAD_MB = max(64, int(os.environ.get("SANDANALYZE_MAX_UPLOAD_MB", "4096")))
app.config["MAX_CONTENT_LENGTH"] = _MAX_UPLOAD_MB * 1024 * 1024  # Default 4 GB (for RAM/disk images)


@app.errorhandler(413)
def _handle_413(_err):
    return jsonify({"error": f"File too large. Maximum upload size is {_MAX_UPLOAD_MB} MB (set SANDANALYZE_MAX_UPLOAD_MB to raise)."}), 413


@app.before_request
def _optional_auth_guard():
    """Optional multi-user RBAC (`SANDANALYZE_USERS`) or Admin Token (`SANDANALYZE_AUTH_TOKEN`) guard."""
    from sandanalyze.auth_rbac import is_auth_enabled, resolve_request_identity, role_allows

    if not is_auth_enabled():
        return None
    if not (request.path.startswith("/api/") or request.path == "/mcp"):
        return None
    if request.path in ("/api/status", "/api/auth/login", "/api/auth/logout"):
        return None
    ident = resolve_request_identity(
        request.headers.get("Authorization") or "",
        request.headers.get("X-API-Key") or "",
        request.cookies.get("sa_auth_token") or "",
    )
    if not ident:
        return jsonify({"error": "Unauthorized — login via /api/auth/login or provide Bearer / X-API-Key."}), 401
    if not role_allows(ident["role"], request.method, request.path):
        return jsonify({"error": f"Forbidden — role '{ident['role']}' is not permitted to {request.method} {request.path}."}), 403
    return None


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp

manager = SandboxManager(BASE_DIR)
qdb_manager = QdbManager(BASE_DIR, manager.uploads_dir, manager.rootfs_dir)
yara_manager = YaraManager(BASE_DIR)
annotations_store = AnnotationsStore(BASE_DIR)
case_manager = CaseManager(BASE_DIR, manager.uploads_dir)
update_manager = UpdateManager(BASE_DIR)
mcp_server = SandAnalyzeMCP(manager, qdb_manager, yara_manager, annotations_store)


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    from sandanalyze.auth_rbac import authenticate_credentials

    payload = request.get_json(silent=True) or {}
    res = authenticate_credentials(str(payload.get("username") or ""), str(payload.get("password") or ""))
    if not res:
        return jsonify({"error": "Invalid username or password"}), 401
    case_manager.log_audit("auth_login", f"User '{res['username']}' ({res['role']}) logged in")
    resp = jsonify(res)
    resp.set_cookie("sa_auth_token", res["token"], httponly=True, samesite="Lax", max_age=86400)
    return resp


@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    from sandanalyze.auth_rbac import is_auth_enabled, resolve_request_identity

    if not is_auth_enabled():
        return jsonify({"auth_enabled": False, "username": "local", "role": "admin"})
    ident = resolve_request_identity(
        request.headers.get("Authorization") or "",
        request.headers.get("X-API-Key") or "",
        request.cookies.get("sa_auth_token") or "",
    )
    if not ident:
        return jsonify({"auth_enabled": True, "authenticated": False}), 401
    return jsonify({"auth_enabled": True, "authenticated": True, **ident})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    resp = jsonify({"ok": True})
    resp.delete_cookie("sa_auth_token")
    return resp


@app.route("/api/symbols", methods=["GET"])
def api_symbols_list():
    from sandanalyze.symbol_loader import list_symbol_profiles

    return jsonify({"profiles": list_symbol_profiles(BASE_DIR)})


@app.route("/api/symbols/parse/<path:filename>", methods=["GET"])
def api_symbols_parse(filename: str):
    try:
        from sandanalyze.symbol_loader import parse_symbol_file

        path = manager.resolve_sample_path(filename)
        return jsonify(parse_symbol_file(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/cases", methods=["GET", "POST"])
def api_cases():
    """List or create isolated DFIR Case Workspaces."""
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


@app.route("/api/cases/<case_id>/select", methods=["POST"])
def api_cases_select(case_id: str):
    try:
        new_uploads = case_manager.select_case(case_id)
        manager.uploads_dir = new_uploads
        return jsonify({"active_case": case_manager.active_case_id, "cases": case_manager.list_cases()})
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404


@app.route("/api/cases/<case_id>", methods=["DELETE"])
def api_cases_delete(case_id: str):
    try:
        ok = case_manager.delete_case(case_id)
        if not ok:
            return jsonify({"error": "Case not found"}), 404
        manager.uploads_dir = case_manager.get_case_uploads_dir()
        return jsonify({"active_case": case_manager.active_case_id, "cases": case_manager.list_cases()})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/cases/<case_id>/export", methods=["GET"])
def api_cases_export(case_id: str):
    try:
        out_name, raw = case_manager.export_case_zip(case_id)
        return send_file(io.BytesIO(raw), as_attachment=True, download_name=out_name, mimetype="application/zip")
    except Exception as exc:
        return jsonify({"error": f"Case export failed: {exc}"}), 500


@app.route("/api/yara/generate/<path:filename>", methods=["POST"])
def api_yara_generate_structural(filename: str):
    """Generate a relocation-safe structural YARA rule (Capstone opcodes + binary invariants)."""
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


@app.route("/api/update/status", methods=["GET"])
def api_update_status():
    if request.args.get("force") == "1":
        return jsonify(update_manager.check_for_updates(force=True))
    st = update_manager.get_status()
    if not st.get("checked_at"):
        # Trigger async check so first UI poll gets a result quickly without blocking
        update_manager.start_background_checker()
    return jsonify(st)


@app.route("/api/update/check", methods=["POST"])
def api_update_check():
    return jsonify(update_manager.check_for_updates(force=True))


@app.route("/api/update/upgrade", methods=["POST"])
def api_update_upgrade():
    res = update_manager.perform_upgrade()
    return jsonify(res), (200 if res.get("ok") else 400)


@app.route("/api/update/restart", methods=["POST"])
def api_update_restart():
    schedule_server_restart(delay_sec=0.8)
    return jsonify({"ok": True, "message": "Server restarting..."})


@app.route("/")
def index():
    return render_template("index.html", version=__version__)


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({"version": __version__, **manager.get_environment_status()})


@app.route("/api/samples", methods=["GET"])
def api_list_samples():
    return jsonify({"samples": manager.list_samples()})


@app.route("/api/samples/upload", methods=["POST"])
def api_upload_sample():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400
    filename = secure_filename(f.filename)
    if not filename:
        return jsonify({"error": "Invalid filename"}), 400
    dst = os.path.join(manager.uploads_dir, filename)
    f.save(dst)
    return jsonify({"message": "Uploaded successfully", "filename": filename}), 201


@app.route("/api/samples/<path:filename>", methods=["DELETE"])
def api_delete_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        os.remove(path)
        return jsonify({"message": f"Deleted {os.path.basename(path)}"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.after_request
def _compress_large_responses(response):
    """Gzip-compress large JSON/text responses (>2 KB) for fast multi-user team usage."""
    if (
        response.status_code < 200
        or response.status_code >= 300
        or response.direct_passthrough
        or "Content-Encoding" in response.headers
        or "gzip" not in request.headers.get("Accept-Encoding", "").lower()
    ):
        return response
    ct = response.content_type or ""
    if "text/event-stream" in ct or not any(t in ct for t in ("application/json", "text/", "javascript", "xml")):
        return response
    data = response.get_data()
    if len(data) < 2048:
        return response
    compressed = gzip.compress(data, compresslevel=5)
    response.set_data(compressed)
    response.headers["Content-Encoding"] = "gzip"
    response.headers["Content-Length"] = str(len(compressed))
    response.headers["Vary"] = "Accept-Encoding"
    return response


@app.route("/api/inspect/<path:filename>", methods=["GET"])
def api_inspect_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        fp = file_fingerprint(path)
        report = API_ANALYSIS_CACHE.get_or_compute(("inspect", fp), lambda: inspect_binary(path))
        return jsonify(report)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Inspection failed: {exc}"}), 500


@app.route("/api/inspect/<path:filename>/hex", methods=["GET"])
def api_inspect_hex(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        off_str = request.args.get("offset", "0").strip() or "0"
        len_str = request.args.get("length", "1024").strip() or "1024"
        offset = int(off_str, 0)
        length = int(len_str, 0)
        return jsonify(read_hex_slice(path, offset=offset, length=length))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": f"Invalid offset/length: {exc}"}), 400
    except Exception as exc:
        return jsonify({"error": f"Hex read failed: {exc}"}), 500


@app.route("/api/inspect/<path:filename>/search", methods=["POST"])
def api_inspect_search(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        query = str(payload.get("query", ""))
        mode = str(payload.get("mode", "ascii"))
        return jsonify(search_binary(path, query=query, mode=mode))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Search failed: {exc}"}), 500


@app.route("/api/inspect/<path:filename>/extract", methods=["GET", "POST"])
def api_inspect_extract(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        if request.method == "POST":
            payload = request.get_json(silent=True) or {}
            kind = str(payload.get("kind", "resource"))
            index = int(payload.get("index", 0))
            out_name, raw = extract_artifact(path, kind=kind, index=index)
            safe = secure_filename(out_name) or "extracted.bin"
            dst = os.path.join(manager.uploads_dir, safe)
            with open(dst, "wb") as f:
                f.write(raw)
            return jsonify({"message": f"Extracted to samples as {safe}", "filename": safe, "size": len(raw)}), 201
        kind = request.args.get("kind", "resource")
        index = int(request.args.get("index", "0"))
        out_name, raw = extract_artifact(path, kind=kind, index=index)
        return send_file(io.BytesIO(raw), as_attachment=True, download_name=out_name, mimetype="application/octet-stream")
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Extraction failed: {exc}"}), 500


@app.route("/api/cfg/<path:filename>", methods=["GET"])
def api_cfg_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        addr_param = request.args.get("addr")
        target_addr = int(addr_param, 0) if addr_param else None
        fp = file_fingerprint(path)
        renames_raw = annotations_store.get(filename).get("renames", {})
        renames_key = tuple(sorted(renames_raw.items()))

        def _compute_cfg():
            data = analyze_cfg(path, target_addr=target_addr)
            renames = {k.lower(): v for k, v in renames_raw.items()}
            for f in data.get("functions", []):
                if f["address"].lower() in renames:
                    f["name"] = renames[f["address"].lower()]
            if data.get("active_function") and data["active_function"]["address"].lower() in renames:
                data["active_function"]["name"] = renames[data["active_function"]["address"].lower()]
            return data

        return jsonify(API_ANALYSIS_CACHE.get_or_compute(("cfg", fp, target_addr, renames_key), _compute_cfg))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": f"Invalid address: {exc}"}), 400
    except Exception as exc:
        return jsonify({"error": f"CFG analysis failed: {exc}"}), 500


@app.route("/api/decompile/<path:filename>/search", methods=["GET"])
def api_decompile_search(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        q = request.args.get("q", "").strip()
        if not q:
            return jsonify({"query": "", "count": 0, "matches": []})
        fp = file_fingerprint(path)
        res = API_ANALYSIS_CACHE.get_or_compute(("dec_search", fp, q.lower()), lambda: search_decompiler_strings(path, q))
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"String search failed: {exc}"}), 500


@app.route("/api/decompile/<path:filename>", methods=["GET"])
def api_decompile_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        addr_param = request.args.get("addr")
        renames = annotations_store.get(filename).get("renames", {})
        renames_key = tuple(sorted(renames.items()))
        fp = file_fingerprint(path)
        if request.args.get("all") in ("1", "true", "yes"):
            res = API_ANALYSIS_CACHE.get_or_compute(
                ("dec_all", fp, renames_key),
                lambda: decompile_all_functions(path, custom_names=renames),
            )
            return jsonify(res)
        target_addr = int(addr_param, 0) if addr_param else None
        res = API_ANALYSIS_CACHE.get_or_compute(
            ("dec", fp, target_addr, renames_key),
            lambda: decompile_function(path, target_addr=target_addr, custom_names=renames),
        )
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": f"Invalid address: {exc}"}), 400
    except Exception as exc:
        return jsonify({"error": f"Decompilation failed: {exc}"}), 500


@app.route("/api/xrefs/<path:filename>", methods=["GET"])
def api_xrefs_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        renames = annotations_store.get(filename).get("renames", {})
        fp = file_fingerprint(path)
        renames_key = tuple(sorted(renames.items()))
        res = API_ANALYSIS_CACHE.get_or_compute(("xrefs", fp, renames_key), lambda: analyze_xrefs(path, renames=renames))
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Xrefs analysis failed: {exc}"}), 500


@app.route("/api/callgraph/<path:filename>", methods=["GET"])
def api_callgraph_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        renames = annotations_store.get(filename).get("renames", {})
        return jsonify(build_call_graph(path, renames=renames))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Call graph failed: {exc}"}), 500


@app.route("/api/patch/<path:filename>", methods=["POST"])
def api_patch_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        patches = payload.get("patches") or []
        out_name = payload.get("output_name")
        return jsonify(patch_binary(path, patches, manager.uploads_dir, out_filename=out_name)), 201
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Patch failed: {exc}"}), 500


@app.route("/api/diff", methods=["POST"])
def api_diff_samples():
    try:
        payload = request.get_json(silent=True) or {}
        file_a = str(payload.get("a", "")).strip()
        file_b = str(payload.get("b", "")).strip()
        if not file_a or not file_b:
            return jsonify({"error": "Both 'a' and 'b' sample filenames are required"}), 400
        path_a = manager.resolve_sample_path(file_a)
        path_b = manager.resolve_sample_path(file_b)
        return jsonify(diff_binaries(path_a, path_b))
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except Exception as exc:
        return jsonify({"error": f"Diff failed: {exc}"}), 500


@app.route("/api/unpack/<path:filename>", methods=["POST"])
def api_unpack_sample(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action", "carve")).strip().lower()
        return jsonify(unpack_or_carve(path, manager.uploads_dir, action=action)), 201
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except (ValueError, RuntimeError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Unpack/carve failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>/process", methods=["GET"])
def api_memforensics_process(filename: str):
    try:
        from sandanalyze.memory_forensics import inspect_memory_process

        path = manager.resolve_sample_path(filename)
        off_str = (request.args.get("offset") or "").strip()
        name = (request.args.get("name") or "").strip() or None
        off = int(off_str, 0) if off_str else None
        fp = file_fingerprint(path)
        res = API_ANALYSIS_CACHE.get_or_compute(
            ("mem_proc", fp, off, name or ""),
            lambda: inspect_memory_process(path, offset=off, name=name),
        )
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Process inspection failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>/module", methods=["GET"])
def api_memforensics_module(filename: str):
    """Deep inspection of a single carved in-memory PE/ELF/Mach-O module or kernel driver."""
    try:
        from sandanalyze.memory_forensics import inspect_memory_module

        path = manager.resolve_sample_path(filename)
        off_s = (request.args.get("offset") or "").strip()
        name = (request.args.get("name") or "").strip() or None
        idx_s = (request.args.get("index") or "").strip()
        off = int(off_s, 0) if off_s else None
        idx = int(idx_s) if idx_s.isdigit() else None
        return jsonify(inspect_memory_module(path, offset=off, name=name, index=idx))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Module inspection failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>/netitem", methods=["GET"])
def api_memforensics_netitem(filename: str):
    """ANY.RUN-style deep inspection of a single network connection, HTTP request, IP, domain, URL, or .onion."""
    try:
        from sandanalyze.memory_forensics import inspect_memory_network_item

        path = manager.resolve_sample_path(filename)
        off_s = (request.args.get("offset") or "").strip()
        indicator = (request.args.get("indicator") or "").strip()
        off = int(off_s, 0) if off_s else None
        return jsonify(inspect_memory_network_item(path, offset=off, indicator=indicator))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Network item inspection failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>/artifact", methods=["GET"])
def api_memforensics_artifact(filename: str):
    """Deep inspection of a single recovered command line, registry hive, or persistence key in RAM."""
    try:
        from sandanalyze.memory_forensics import inspect_memory_artifact

        path = manager.resolve_sample_path(filename)
        off_s = (request.args.get("offset") or "").strip()
        kind = (request.args.get("kind") or "artifact").strip()
        value = (request.args.get("value") or "").strip()
        off = int(off_s, 0) if off_s else None
        return jsonify(inspect_memory_artifact(path, offset=off, kind=kind, value=value))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Artifact inspection failed: {exc}"}), 500


@app.route("/api/doc/<path:filename>", methods=["GET"])
def api_doc(filename: str):
    """Analyze a PDF, Office OOXML/OLE2, or EML document."""
    try:
        from sandanalyze.doc_analyzer import analyze_document_file

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_document_file(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Document analysis failed: {exc}"}), 500


@app.route("/api/doc/<path:filename>/extract", methods=["POST"])
def api_doc_extract(filename: str):
    """Extract an embedded PDF stream, Office macro/OLE object, or email attachment into uploads/."""
    try:
        from sandanalyze.doc_analyzer import extract_document_artifact

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        idx = int(payload.get("index") or 0)
        out_name, raw = extract_document_artifact(path, index=idx)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Document extract failed: {exc}"}), 500


@app.route("/api/firmware/<path:filename>", methods=["GET"])
def api_firmware(filename: str):
    """Binwalk-style firmware/IoT image scan (SquashFS, U-Boot, DTB, CPIO, Gzip/XZ/ELF)."""
    try:
        from sandanalyze.firmware_analyzer import analyze_firmware_image

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_firmware_image(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Firmware scan failed: {exc}"}), 500


@app.route("/api/firmware/<path:filename>/extract", methods=["POST"])
def api_firmware_extract(filename: str):
    """Carve and extract a discovered firmware section into uploads/."""
    try:
        from sandanalyze.firmware_analyzer import extract_firmware_section

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        idx = int(payload.get("index") or 0)
        out_name, raw = extract_firmware_section(path, index=idx)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Firmware extract failed: {exc}"}), 500


@app.route("/api/export/<path:filename>", methods=["GET"])
def api_export_report(filename: str):
    """Export a standalone HTML DFIR Case Report or STIX 2.1 JSON CTI Bundle."""
    try:
        from sandanalyze.report_exporter import export_html_report, export_stix21_bundle
        from sandanalyze.timeline_engine import build_super_timeline

        path = manager.resolve_sample_path(filename)
        fmt = (request.args.get("format") or "html").strip().lower()
        insp = inspect_binary(path)
        if fmt == "stix":
            bundle = export_stix21_bundle(filename, insp)
            resp = app.response_class(
                response=json.dumps(bundle, indent=2),
                status=200,
                mimetype="application/json",
            )
            resp.headers["Content-Disposition"] = f'attachment; filename="{os.path.basename(filename)}.stix.json"'
            return resp
        tl = build_super_timeline([(filename, path)], limit=100)
        ann = annotations_store.get(filename) if "annotations_store" in globals() else {}
        notes = (ann or {}).get("notes", "") if isinstance(ann, dict) else ""
        html_doc = export_html_report(filename, insp, timeline=tl, notes=notes)
        resp = app.response_class(response=html_doc, status=200, mimetype="text/html; charset=utf-8")
        resp.headers["Content-Disposition"] = f'attachment; filename="{os.path.basename(filename)}_report.html"'
        return resp
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Report export failed: {exc}"}), 500


@app.route("/api/winartifact/<path:filename>", methods=["GET"])
def api_winartifact(filename: str):
    """Parse a standalone Windows DFIR artifact (regf Hive, $MFT, Prefetch .pf, .lnk, .evtx)."""
    try:
        from sandanalyze.win_artifacts import analyze_windows_artifact

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_windows_artifact(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Windows artifact parse failed: {exc}"}), 500


@app.route("/api/timeline/<path:filename>", methods=["GET"])
def api_timeline_single(filename: str):
    """Build a chronological UTC Super Timeline for a single sample."""
    try:
        from sandanalyze.timeline_engine import build_super_timeline

        path = manager.resolve_sample_path(filename)
        limit = int(request.args.get("limit") or 500)
        return jsonify(build_super_timeline([(filename, path)], limit=min(max(10, limit), 1500)))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Timeline failed: {exc}"}), 500


@app.route("/api/timeline", methods=["GET"])
def api_timeline_all():
    """Build a unified workspace-wide Super Timeline across uploaded samples."""
    try:
        from sandanalyze.timeline_engine import build_super_timeline

        limit = int(request.args.get("limit") or 600)
        samples = manager.list_samples()[:12]
        pairs = []
        for s in samples:
            try:
                pairs.append((s["name"], manager.resolve_sample_path(s["name"])))
            except Exception:
                pass
        return jsonify(build_super_timeline(pairs, limit=min(max(10, limit), 1500)))
    except Exception as exc:
        return jsonify({"error": f"Workspace timeline failed: {exc}"}), 500


@app.route("/api/mbr/<path:filename>", methods=["GET"])
def api_mbr(filename: str):
    """Parse a Master Boot Record (512-byte MBR) or MBR/GPT raw disk image."""
    try:
        from sandanalyze.mbr_analyzer import analyze_mbr_image

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_mbr_image(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"MBR/Disk analysis failed: {exc}"}), 500


@app.route("/api/docker/<path:filename>", methods=["GET"])
def api_docker(filename: str):
    """Analyze a Docker (`docker save`) or OCI container image archive."""
    try:
        from sandanalyze.docker_analyzer import analyze_docker_image

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_docker_image(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Docker image analysis failed: {exc}"}), 500


@app.route("/api/docker/<path:filename>/extract", methods=["POST"])
def api_docker_extract(filename: str):
    """Extract any file (including a deleted file from an earlier layer) from a Docker/OCI image into uploads/."""
    try:
        from sandanalyze.docker_analyzer import extract_docker_file

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        layer_path = (payload.get("layer_path") or "").strip()
        member = (payload.get("member") or "").strip()
        if not layer_path or not member:
            return jsonify({"error": "Missing layer_path or member"}), 400
        out_name, raw = extract_docker_file(path, layer_path, member)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Docker extract failed: {exc}"}), 500


@app.route("/api/pcap/<path:filename>", methods=["GET"])
def api_pcap(filename: str):
    """Analyze a PCAP or PCAPNG network capture."""
    try:
        from sandanalyze.pcap_analyzer import analyze_pcap_file

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_pcap_file(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"PCAP analysis failed: {exc}"}), 500


@app.route("/api/pcap/<path:filename>/flow", methods=["GET"])
def api_pcap_flow(filename: str):
    """Reassemble and inspect a single TCP/UDP flow from a PCAP/PCAPNG file."""
    try:
        from sandanalyze.pcap_analyzer import inspect_pcap_flow

        path = manager.resolve_sample_path(filename)
        flow_id = (request.args.get("id") or "").strip()
        if not flow_id:
            return jsonify({"error": "Missing flow id parameter"}), 400
        return jsonify(inspect_pcap_flow(path, flow_id))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"PCAP flow inspect failed: {exc}"}), 500


@app.route("/api/pcap/<path:filename>/extract", methods=["POST"])
def api_pcap_extract(filename: str):
    """Carve and extract a transferred binary/file object from a PCAP stream into uploads/."""
    try:
        from sandanalyze.pcap_analyzer import extract_pcap_object

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        idx = int(payload.get("index") or 0)
        out_name, raw = extract_pcap_object(path, index=idx)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"PCAP extract failed: {exc}"}), 500


@app.route("/api/ufed/<path:filename>", methods=["GET"])
def api_ufed(filename: str):
    """Analyze a Cellebrite UFED report/extraction (.ufdr, .ufd, .ufdx, .zip)."""
    try:
        from sandanalyze.ufed_analyzer import analyze_ufed_image

        path = manager.resolve_sample_path(filename)
        return jsonify(analyze_ufed_image(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"UFED analysis failed: {exc}"}), 500


@app.route("/api/ufed/<path:filename>/sqlite", methods=["GET"])
def api_ufed_sqlite(filename: str):
    """Query tables and rows of an embedded SQLite database inside a UFED archive."""
    try:
        from sandanalyze.ufed_analyzer import inspect_ufed_sqlite

        path = manager.resolve_sample_path(filename)
        member = (request.args.get("member") or "").strip()
        table = (request.args.get("table") or "").strip() or None
        limit = int(request.args.get("limit") or 100)
        if not member:
            return jsonify({"error": "Missing member parameter"}), 400
        return jsonify(inspect_ufed_sqlite(path, member, table=table, limit=limit))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"UFED SQLite inspect failed: {exc}"}), 500


@app.route("/api/ufed/<path:filename>/extract", methods=["POST"])
def api_ufed_extract(filename: str):
    """Extract a member file from a Cellebrite UFED archive into uploads/ for deep inspection."""
    try:
        from sandanalyze.ufed_analyzer import extract_ufed_file

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        member = (payload.get("member") or "").strip()
        if not member:
            return jsonify({"error": "Missing member path"}), 400
        out_name, raw = extract_ufed_file(path, member)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"UFED extract failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>", methods=["GET"])
def api_memforensics(filename: str):
    try:
        from sandanalyze.memory_forensics import analyze_memory_image

        path = manager.resolve_sample_path(filename)
        fp = file_fingerprint(path)
        res = API_ANALYSIS_CACHE.get_or_compute(("memforensics", fp), lambda: analyze_memory_image(path))
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Memory forensics failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>/procdump", methods=["POST"])
def api_memforensics_procdump(filename: str):
    """RAM Forensics 3.0: Live CR3 `procdump` / `dlldump` PE reconstruction into uploads/."""
    try:
        from sandanalyze.memory_forensics import dump_process_pe

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        off_raw = payload.get("offset")
        offset = int(str(off_raw), 0) if off_raw not in (None, "") else None
        name = (payload.get("name") or "").strip() or None
        base_raw = payload.get("base_va")
        base_va = int(str(base_raw), 0) if base_raw not in (None, "") else None
        out_name, raw, meta = dump_process_pe(path, offset=offset, name=name, base_va=base_va)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "meta": meta, "message": f"Reconstructed {safe} ({len(raw)} bytes, {meta['pages_mapped']}/{meta['pages_total']} pages)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Live procdump failed: {exc}"}), 500


@app.route("/api/disk/<path:filename>/fs", methods=["GET"])
def api_disk_fs(filename: str):
    """Browse a FAT16/FAT32, NTFS, or EXT2/3/4 partition inside a disk image (including deleted files)."""
    try:
        from sandanalyze.disk_fs import browse_disk_partition

        path = manager.resolve_sample_path(filename)
        off_raw = (request.args.get("offset") or "0").strip()
        part_off = int(off_raw, 0)
        return jsonify(browse_disk_partition(path, partition_offset=part_off))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Disk FS browse failed: {exc}"}), 500


_TEXT_EXTS = {
    ".txt", ".ini", ".cfg", ".conf", ".inf", ".log", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".js", ".ts", ".json", ".xml", ".yaml", ".yml", ".toml", ".html", ".htm",
    ".css", ".csv", ".md", ".py", ".sh", ".bash", ".zsh", ".reg", ".sql", ".c", ".h", ".cpp",
}


def _is_text_payload(filename: str, raw: bytes) -> bool:
    if not raw:
        return True
    sample = raw[:8192]
    if b"\x00" in sample:
        # Check UTF-16LE text (common in Windows .ini/.reg/.log)
        try:
            dec = sample.decode("utf-16-le")
            printable = sum(1 for ch in dec if ch.isprintable() or ch in "\r\n\t")
            if len(dec) >= 8 and (printable / len(dec)) >= 0.88:
                return True
        except Exception:
            pass
        return False
    ext = os.path.splitext(filename.lower())[1]
    if ext in _TEXT_EXTS:
        return True
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(sample)) >= 0.85


def _decode_text_payload(raw: bytes) -> str:
    sample = raw[:256 * 1024]
    if b"\x00" in sample[:256]:
        try:
            return sample.decode("utf-16-le", errors="replace").replace("\x00", "")
        except Exception:
            pass
    return sample.decode("utf-8", errors="replace")


@app.route("/api/disk/<path:filename>/view", methods=["GET"])
def api_disk_view(filename: str):
    """Smart Disk Image file handler: returns text preview JSON if text, or downloads raw binary if ?download=1."""
    try:
        from sandanalyze.disk_fs import extract_disk_file

        path = manager.resolve_sample_path(filename)
        part_off = int((request.args.get("offset") or "0").strip(), 0)
        file_id = (request.args.get("file_id") or "").strip()
        if not file_id:
            return jsonify({"error": "Missing file_id"}), 400
        out_name, raw = extract_disk_file(path, partition_offset=part_off, file_id=file_id)
        safe = os.path.basename(out_name) or "file.bin"
        if request.args.get("download") == "1":
            return Response(raw, mimetype="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{safe}"'})
        import hashlib as _hl
        is_txt = _is_text_payload(safe, raw)
        return jsonify({
            "ok": True,
            "filename": safe,
            "size": len(raw),
            "is_text": is_txt,
            "sha256": _hl.sha256(raw).hexdigest(),
            "text": _decode_text_payload(raw) if is_txt else "",
        })
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Disk file view failed: {exc}"}), 500


@app.route("/api/memforensics/<path:filename>/file", methods=["GET"])
def api_mem_file_view(filename: str):
    """Smart Memory Image file handler: locates in-memory PE/module or resident file slice; reads text or downloads binary."""
    try:
        import hashlib as _hl
        from sandanalyze.memory_forensics import analyze_memory_image, dump_process_pe

        path = manager.resolve_sample_path(filename)
        raw_path = (request.args.get("path") or "").strip()
        if not raw_path:
            return jsonify({"error": "Missing path"}), 400
        base = os.path.basename(raw_path.replace("\\", "/")) or "artifact.bin"
        base_low = base.lower()
        fp = file_fingerprint(path)
        mf = API_ANALYSIS_CACHE.get_or_compute(("memforensics", fp), lambda: analyze_memory_image(path))

        raw = b""
        source_note = ""

        # 1. Match against in-memory carved PE/ELF/Mach-O modules (malfind / dlldump)
        for mod in mf.get("modules", []):
            mname = os.path.basename(str(mod.get("name") or "").replace("\\", "/")).lower()
            if mname and (mname == base_low or base_low in mname):
                off = int(str(mod.get("offset") or "0"), 0)
                sz = min(max(int(mod.get("size") or 65536), 4096), 16 * 1024 * 1024)
                with open(path, "rb") as f:
                    f.seek(off)
                    raw = f.read(sz)
                source_note = f"In-memory module @ {mod.get('offset')} ({len(raw)} bytes)"
                break

        # 2. Match against live processes (CR3 procdump)
        if not raw:
            for proc in mf.get("processes", []):
                pname = str(proc.get("name") or "").lower()
                if pname and (pname == base_low or pname == os.path.splitext(base_low)[0]):
                    try:
                        poff = int(str(proc.get("offset") or "0"), 0) if proc.get("offset") else None
                        _, raw, _meta = dump_process_pe(path, offset=poff, name=proc["name"])
                        source_note = f"CR3 procdump ({proc['name']} @ {proc.get('offset')})"
                        break
                    except Exception:
                        pass

        # 3. Fallback: locate path string in memory image and extract resident page/context window
        if not raw:
            needles = [raw_path.encode("utf-16-le"), base.encode("utf-16-le"), raw_path.encode("utf-8"), base.encode("utf-8")]
            file_sz = os.path.getsize(path)
            found_off = -1
            with open(path, "rb") as f:
                chunk_sz = 4 * 1024 * 1024
                pos = 0
                while pos < min(file_sz, 256 * 1024 * 1024):
                    f.seek(pos)
                    buf = f.read(chunk_sz + 512)
                    if not buf:
                        break
                    for nd in needles:
                        idx = buf.find(nd)
                        if idx >= 0:
                            found_off = pos + idx
                            break
                    if found_off >= 0:
                        break
                    pos += chunk_sz
                if found_off >= 0:
                    page_start = found_off & ~0xFFF
                    f.seek(page_start)
                    raw = f.read(16384)
                    source_note = f"Resident RAM page @ 0x{page_start:x} (16 KiB window)"

        if not raw:
            return jsonify({"error": f"File '{base}' path was referenced in RAM metadata, but its binary/text pages are not resident in this memory dump."}), 404

        if request.args.get("download") == "1":
            return Response(raw, mimetype="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{base}"'})

        is_txt = _is_text_payload(base, raw)
        # For non-binary text extensions found as a RAM page slice, extract readable text runs cleanly
        text_out = ""
        if is_txt:
            text_out = _decode_text_payload(raw)
        elif os.path.splitext(base_low)[1] in _TEXT_EXTS:
            is_txt = True
            text_out = _decode_text_payload(raw)

        return jsonify({
            "ok": True,
            "filename": base,
            "size": len(raw),
            "is_text": is_txt,
            "source": source_note,
            "sha256": _hl.sha256(raw).hexdigest(),
            "text": text_out,
        })
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Memory file lookup failed: {exc}"}), 500


@app.route("/api/disk/<path:filename>/extract", methods=["POST"])
def api_disk_extract(filename: str):
    """Extract a regular or deleted file from a disk image partition into uploads/."""
    try:
        from sandanalyze.disk_fs import extract_disk_file

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        part_off = int(str(payload.get("offset") or "0"), 0)
        file_id = (payload.get("file_id") or "").strip()
        if not file_id:
            return jsonify({"error": "Missing file_id"}), 400
        out_name, raw = extract_disk_file(path, partition_offset=part_off, file_id=file_id)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Disk file extract failed: {exc}"}), 500


@app.route("/api/unix-artifact/<path:filename>", methods=["GET"])
def api_unix_artifact(filename: str):
    """Analyze Linux (utmp/wtmp/btmp, systemd .journal) or macOS (bplist00, .DS_Store, LC_CODE_SIGNATURE, TCC.db, Quarantine) forensic artifacts."""
    try:
        from sandanalyze.unix_artifacts import analyze_unix_artifact

        path = manager.resolve_sample_path(filename)
        fp = file_fingerprint(path)
        res = API_ANALYSIS_CACHE.get_or_compute(("unix_artifact", fp), lambda: analyze_unix_artifact(path))
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Linux/macOS artifact analysis failed: {exc}"}), 500


@app.route("/api/fingerprint/<path:filename>", methods=["GET"])
def api_fingerprint(filename: str):
    """PE Rich Header, pure-Python ASN.1 Authenticode, CTPH Fuzzy Hash & workspace similarity matches."""
    try:
        from sandanalyze.pe_fingerprint import analyze_pe_fingerprint

        path = manager.resolve_sample_path(filename)
        sample_dirs = [manager.uploads_dir, os.path.join(BASE_DIR, "exefiles")]
        return jsonify(analyze_pe_fingerprint(path, sample_dirs=sample_dirs))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Fingerprint analysis failed: {exc}"}), 500


@app.route("/api/carve/<path:filename>", methods=["GET"])
def api_carve(filename: str):
    """PhotoRec-style structural raw file carving on disk/RAM/firmware images."""
    try:
        from sandanalyze.file_carver import carve_raw_files

        path = manager.resolve_sample_path(filename)
        max_mb = max(4, min(512, int(request.args.get("max_mb") or 128)))
        fp = file_fingerprint(path)
        res = API_ANALYSIS_CACHE.get_or_compute(("carve", fp, max_mb), lambda: carve_raw_files(path, max_scan_mb=max_mb))
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Raw file carving failed: {exc}"}), 500


@app.route("/api/carve/<path:filename>/extract", methods=["POST"])
def api_carve_extract(filename: str):
    """Extract a carved file from a raw disk/RAM image into uploads/."""
    try:
        from sandanalyze.file_carver import extract_carved_file

        path = manager.resolve_sample_path(filename)
        payload = request.get_json(silent=True) or {}
        off = int(str(payload.get("offset") or "0"), 0)
        sz = int(payload.get("size") or 0)
        sname = (payload.get("suggested_name") or "").strip()
        if sz <= 0:
            return jsonify({"error": "Invalid size"}), 400
        out_name, raw = extract_carved_file(path, offset=off, size=sz, suggested_name=sname)
        safe = os.path.basename(out_name)
        dst = os.path.join(manager.uploads_dir, safe)
        with open(dst, "wb") as f:
            f.write(raw)
        return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Carved {safe} ({len(raw)} bytes)"})
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Carve extract failed: {exc}"}), 500


@app.route("/api/carve/<path:filename>/download", methods=["GET"])
def api_carve_download(filename: str):
    """Download a carved file directly to the user's browser."""
    try:
        from sandanalyze.file_carver import extract_carved_file

        path = manager.resolve_sample_path(filename)
        off = int((request.args.get("offset") or "0").strip(), 0)
        sz = int((request.args.get("size") or "0").strip())
        sname = (request.args.get("name") or "").strip()
        if sz <= 0:
            return jsonify({"error": "Invalid size"}), 400
        out_name, raw = extract_carved_file(path, offset=off, size=sz, suggested_name=sname)
        return send_file(io.BytesIO(raw), as_attachment=True, download_name=os.path.basename(out_name), mimetype="application/octet-stream")
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Carve download failed: {exc}"}), 500


@app.route("/api/decode", methods=["POST"])
def api_decode_pipeline():
    """CyberChef-style chained data decoding & crypto transformation pipeline."""
    try:
        import base64
        from sandanalyze.decoder_pipeline import run_decoder_pipeline

        payload = request.get_json(silent=True) or {}
        input_mode = str(payload.get("input_mode") or "text").lower()
        steps = payload.get("steps") or []
        if payload.get("sample"):
            path = manager.resolve_sample_path(str(payload["sample"]))
            off = max(0, int(str(payload.get("offset") or "0"), 0))
            length = max(1, min(4 * 1024 * 1024, int(payload.get("length") or 4096)))
            with open(path, "rb") as f:
                f.seek(off)
                raw = f.read(length)
        elif input_mode == "hex":
            import re as _re
            clean = _re.sub(r"[^0-9a-fA-F]", "", str(payload.get("data") or ""))
            if len(clean) % 2:
                clean = clean[:-1]
            raw = bytes.fromhex(clean)
        elif input_mode == "base64":
            raw = base64.b64decode(str(payload.get("data") or "").encode("ascii", errors="ignore"), validate=False)
        else:
            raw = str(payload.get("data") or "").encode("utf-8", errors="replace")

        res = run_decoder_pipeline(raw, steps)
        out_bytes = res.pop("output_bytes")
        if payload.get("save_as"):
            safe = secure_filename(str(payload["save_as"])) or "decoded_payload.bin"
            dst = os.path.join(manager.uploads_dir, safe)
            with open(dst, "wb") as f:
                f.write(out_bytes)
            res["saved_as"] = safe
        return jsonify(res)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Decoder pipeline failed: {exc}"}), 500


@app.route("/api/pivot-graph", methods=["GET"])
def api_pivot_graph():
    """Build a multi-sample case entity correlation / pivot graph across uploads/ and exefiles/."""
    try:
        from sandanalyze.pivot_graph import build_pivot_graph

        sample_dirs = [manager.uploads_dir, os.path.join(BASE_DIR, "exefiles")]
        return jsonify(build_pivot_graph(sample_dirs))
    except Exception as exc:
        return jsonify({"error": f"Pivot graph build failed: {exc}"}), 500


@app.route("/api/heuristics/<path:filename>", methods=["GET"])
def api_heuristics(filename: str):
    """Pattern-free structural, information-theoretic, Capstone semantic & behavioral heuristics."""
    try:
        from sandanalyze.heuristic_engine import analyze_binary_heuristics
        from sandanalyze.memory_forensics import analyze_memory_image, detect_memory_image

        path = manager.resolve_sample_path(filename)
        fp = file_fingerprint(path)

        def _compute():
            det = detect_memory_image(path)
            if det.get("is_memory_image"):
                mf = analyze_memory_image(path)
                return {"mode": "memory_image", "filename": filename, **(mf.get("heuristics") or {})}
            insp = inspect_binary(path)
            return {"mode": "binary", "filename": filename, **(insp.get("heuristics") or analyze_binary_heuristics(path, insp))}

        return jsonify(API_ANALYSIS_CACHE.get_or_compute(("heuristics", fp), _compute))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Heuristic analysis failed: {exc}"}), 500


@app.route("/api/apk/java/<path:filename>", methods=["GET"])
def api_apk_java(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        selected_file = request.args.get("file")
        fp = file_fingerprint(path)
        res = API_ANALYSIS_CACHE.get_or_compute(
            ("apk_java", fp, selected_file or ""),
            lambda: decompile_apk_project(path, selected_file=selected_file),
        )
        return jsonify(res)
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"APK Java decompilation failed: {exc}"}), 500


@app.route("/api/apk/java/<path:filename>/download", methods=["GET"])
def api_apk_java_download(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        out_name, raw = export_apk_java_zip(path)
        return send_file(io.BytesIO(raw), as_attachment=True, download_name=out_name, mimetype="application/zip")
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"APK Java export failed: {exc}"}), 500


@app.route("/api/annotations/<path:filename>", methods=["GET", "POST"])
def api_annotations(filename: str):
    try:
        manager.resolve_sample_path(filename)
        if request.method == "POST":
            payload = request.get_json(silent=True) or {}
            return jsonify(annotations_store.save(filename, payload))
        return jsonify(annotations_store.get(filename))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"Annotations failed: {exc}"}), 500


@app.route("/api/disasm/shellcode", methods=["POST"])
def api_disasm_shellcode():
    data = request.get_json(silent=True) or {}
    hex_str = (data.get("hex") or "").replace(" ", "").replace("\\x", "").replace("0x", "").strip()
    arch = data.get("arch", "x86")
    if not hex_str:
        return jsonify({"error": "Shellcode hex is empty"}), 400
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError as exc:
        return jsonify({"error": f"Invalid hex string: {exc}"}), 400
    insns = disassemble_bytes(raw, arch=arch, base_addr=0x10000, max_instructions=100)
    return jsonify({"size": len(raw), "arch": arch, "instructions": insns})


@app.route("/api/jobs", methods=["GET"])
def api_list_jobs():
    return jsonify({"jobs": manager.list_jobs()})


@app.route("/api/jobs", methods=["POST"])
def api_create_job():
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode")
    if not mode:
        return jsonify({"error": "Missing 'mode'"}), 400
    try:
        job = manager.start_job(payload)
        return jsonify(job.to_dict()), 201
    except (FileNotFoundError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Failed to start job: {exc}"}), 500


@app.route("/api/jobs/<job_id>", methods=["GET"])
def api_get_job(job_id: str):
    job = manager.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job.to_dict(include_logs=True))


@app.route("/api/jobs/<job_id>/stop", methods=["POST"])
def api_stop_job(job_id: str):
    job = manager.stop_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job.to_dict(include_logs=True))


@app.route("/api/jobs/<job_id>/report", methods=["GET"])
def api_get_job_report(job_id: str):
    report = manager.get_job_report(job_id)
    if report is None:
        return jsonify({"error": "Report not available yet"}), 404
    return jsonify(report)


@app.route("/api/jobs/<job_id>/report/download", methods=["GET"])
def api_download_job_report(job_id: str):
    job = manager.get_job(job_id)
    if not job or not os.path.isfile(job.report_path):
        return jsonify({"error": "Report not found"}), 404
    return send_file(job.report_path, as_attachment=True, download_name=f"sandanalyze_{job_id}_report.json")


# ---------------------------------------------------------------------------
# Interactive QDB Sessions & Asciinema (.cast) / Plain Log (.log) Endpoints
# ---------------------------------------------------------------------------
@app.route("/api/qdb/sessions", methods=["GET"])
def api_qdb_list_sessions():
    return jsonify({"sessions": qdb_manager.list_sessions()})


@app.route("/api/qdb/sessions", methods=["POST"])
def api_qdb_start_session():
    payload = request.get_json(silent=True) or {}
    try:
        sess = qdb_manager.start_session(payload)
        return jsonify(sess.to_meta()), 201
    except (FileNotFoundError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Failed to start QDB session: {exc}"}), 500


@app.route("/api/qdb/sessions/<session_id>", methods=["GET"])
def api_qdb_get_session(session_id: str):
    try:
        state = qdb_manager.get_session_state(session_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if state is None:
        return jsonify({"error": "QDB session not found"}), 404
    return jsonify(state)


@app.route("/api/qdb/sessions/<session_id>/input", methods=["POST"])
def api_qdb_send_input(session_id: str):
    payload = request.get_json(silent=True) or {}
    try:
        meta = qdb_manager.send_input(
            session_id,
            data=str(payload.get("data", "")),
            newline=bool(payload.get("newline", True)),
            ctrl_c=bool(payload.get("ctrl_c", False)),
        )
        return jsonify(meta)
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except (RuntimeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/qdb/sessions/<session_id>/stop", methods=["POST"])
def api_qdb_stop_session(session_id: str):
    meta = qdb_manager.stop_session(session_id)
    if meta is None:
        return jsonify({"error": "Active QDB session not found"}), 404
    return jsonify(meta)


@app.route("/api/qdb/sessions/<session_id>", methods=["DELETE"])
def api_qdb_delete_session(session_id: str):
    try:
        deleted = qdb_manager.delete_session(session_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not deleted:
        return jsonify({"error": "QDB session not found"}), 404
    return jsonify({"message": f"Deleted session {session_id}"})


@app.route("/api/qdb/sessions/<session_id>/cast", methods=["GET"])
def api_qdb_get_cast(session_id: str):
    try:
        cast_path = qdb_manager.get_cast_path(session_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not cast_path:
        return jsonify({"error": "Asciinema recording not found"}), 404
    if request.args.get("download") == "1":
        return send_file(cast_path, as_attachment=True, download_name=f"{session_id}.cast", mimetype="application/x-asciicast")
    parsed = qdb_manager.get_cast_parsed(session_id)
    return jsonify(parsed)


@app.route("/api/qdb/sessions/<session_id>/log", methods=["GET"])
def api_qdb_get_log(session_id: str):
    try:
        log_path = qdb_manager.get_log_path(session_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not log_path:
        return jsonify({"error": "Log file not found"}), 404
    if request.args.get("download") == "1":
        return send_file(log_path, as_attachment=True, download_name=f"{session_id}.log", mimetype="text/plain")
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        return jsonify({"id": session_id, "log": f.read()})


# ---------------------------------------------------------------------------
# MCP JSON-RPC 2.0 Server & AI Assistant Endpoints
# ---------------------------------------------------------------------------
@app.route("/mcp", methods=["POST"])
def api_mcp_jsonrpc():
    payload = request.get_json(silent=True) or {}
    return jsonify(mcp_server.handle_jsonrpc(payload))


@app.route("/api/ai/tools", methods=["GET"])
def api_ai_tools():
    return jsonify(
        {
            "endpoint": "/mcp",
            "stdio_cmd": "python3 -m sandanalyze.mcp_server",
            "tools": mcp_server.list_tools(),
            "providers": get_providers_status(),
        }
    )


@app.route("/api/ai/providers", methods=["GET"])
def api_ai_providers():
    return jsonify({"providers": get_providers_status()})


@app.route("/api/ai/models/<provider_id>", methods=["GET"])
def api_ai_models(provider_id: str):
    try:
        return jsonify(list_provider_models(provider_id))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/ai/chat/stream", methods=["POST"])
def api_ai_chat_stream():
    payload = request.get_json(silent=True) or {}

    def _gen():
        for evt in stream_ai_chat(mcp_server, payload):
            yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"

    return Response(
        stream_with_context(_gen()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.route("/api/ai/tool-call", methods=["POST"])
def api_ai_tool_call():
    payload = request.get_json(silent=True) or {}
    name = payload.get("name", "")
    args = payload.get("arguments") or {}
    if not name:
        return jsonify({"error": "Missing tool name"}), 400
    res = mcp_server.call_tool(name, args)
    return jsonify(res)


@app.route("/api/ai/chat", methods=["POST"])
def api_ai_chat():
    payload = request.get_json(silent=True) or {}
    try:
        result = run_ai_chat(mcp_server, payload)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"AI Assistant error: {exc}"}), 500


# ---------------------------------------------------------------------------
# YARA Rule Import (ZIP/RAR/TAR.GZ/TAR.BZ2/7Z/URL) & Scanning Endpoints
# ---------------------------------------------------------------------------
@app.route("/api/yara/rules", methods=["GET"])
def api_yara_list():
    return jsonify({**yara_manager.get_status(), "rules": yara_manager.list_rules()})


@app.route("/api/yara/upload", methods=["POST"])
def api_yara_upload():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400
    import tempfile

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


@app.route("/api/yara/fetch", methods=["POST"])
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


@app.route("/api/yara/rules/<path:rel_path>", methods=["DELETE"])
def api_yara_delete(rel_path: str):
    try:
        ok = yara_manager.delete_rule(rel_path)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not ok:
        return jsonify({"error": "Rule not found"}), 404
    return jsonify({"message": f"Deleted {rel_path}"})


@app.route("/api/yara/save", methods=["POST"])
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


@app.route("/api/yara/scan/<path:filename>", methods=["POST"])
def api_yara_scan(filename: str):
    try:
        path = manager.resolve_sample_path(filename)
        return jsonify(yara_manager.scan_binary(path))
    except FileNotFoundError:
        return jsonify({"error": "Sample not found"}), 404
    except Exception as exc:
        return jsonify({"error": f"YARA scan failed: {exc}"}), 500


# ---------------------------------------------------------------------------
# Modular Blueprints: SandAcquire Remote Endpoint Peering & PCAP Forensics
# ---------------------------------------------------------------------------
from sandanalyze.bp_peers_pcap import create_peers_pcap_blueprint

app.register_blueprint(create_peers_pcap_blueprint(BASE_DIR, manager, case_manager))


def main() -> None:
    parser = argparse.ArgumentParser(description="SandAnalyze WebUI Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5050")))
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    update_manager.start_background_checker()
    print(f"SandAnalyze v{__version__} listening on http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
