"""Flask Blueprint for Static RE, Decompiler, Sandbox Emulation, QDB & MCP/AI Assistant."""

from __future__ import annotations

import hashlib
import io
import json
import os
from typing import Any

from flask import Blueprint, Response, jsonify, request, send_file, stream_with_context
from werkzeug.utils import secure_filename

from sandanalyze.ai_agent import get_providers_status, list_provider_models, run_ai_chat, stream_ai_chat
from sandanalyze.apk_decompiler import decompile_apk_project, export_apk_java_zip
from sandanalyze.cache import API_ANALYSIS_CACHE, file_fingerprint
from sandanalyze.cfg import analyze_cfg
from sandanalyze.decompiler import decompile_all_functions, decompile_function, search_decompiler_strings
from sandanalyze.inspector import (
    disassemble_bytes,
    extract_artifact,
    inspect_binary,
    read_hex_slice,
    search_binary,
)
from sandanalyze.re_tools import (
    analyze_xrefs,
    build_call_graph,
    diff_binaries,
    patch_binary,
    unpack_or_carve,
)


def create_re_sandbox_blueprint(
    manager: Any,
    qdb_manager: Any,
    annotations_store: Any,
    mcp_server: Any,
    case_manager: Any,
) -> Blueprint:
    bp = Blueprint("re_sandbox", __name__)

    # -----------------------------------------------------------------------
    # Samples Management
    # -----------------------------------------------------------------------
    @bp.route("/api/samples", methods=["GET"])
    def api_list_samples():
        return jsonify({"samples": manager.list_samples()})

    @bp.route("/api/samples/upload", methods=["POST"])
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
        digest = hashlib.sha256()
        with open(dst, "rb") as hf:
            for block in iter(lambda: hf.read(1024 * 1024), b""):
                digest.update(block)
        case_manager.log_audit("sample_upload", f"file={filename} bytes={os.path.getsize(dst)} sha256={digest.hexdigest()}")
        return jsonify({"message": "Uploaded successfully", "filename": filename}), 201

    @bp.route("/api/samples/<path:filename>", methods=["DELETE"])
    def api_delete_sample(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            os.remove(path)
            case_manager.log_audit("sample_delete", f"file={os.path.basename(path)}")
            return jsonify({"message": f"Deleted {os.path.basename(path)}"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    # -----------------------------------------------------------------------
    # Static Inspector, CFG, Decompiler, Xrefs, Patch/Diff/Unpack, APK, Annotations
    # -----------------------------------------------------------------------
    @bp.route("/api/inspect/<path:filename>", methods=["GET"])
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

    @bp.route("/api/inspect/<path:filename>/hex", methods=["GET"])
    def api_inspect_hex(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            off_str = request.args.get("offset", "0").strip() or "0"
            len_str = request.args.get("length", "1024").strip() or "1024"
            return jsonify(read_hex_slice(path, offset=int(off_str, 0), length=int(len_str, 0)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": f"Invalid offset/length: {exc}"}), 400
        except Exception as exc:
            return jsonify({"error": f"Hex read failed: {exc}"}), 500

    @bp.route("/api/inspect/<path:filename>/search", methods=["POST"])
    def api_inspect_search(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            return jsonify(search_binary(path, query=str(payload.get("query", "")), mode=str(payload.get("mode", "ascii"))))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Search failed: {exc}"}), 500

    @bp.route("/api/inspect/<path:filename>/extract", methods=["GET", "POST"])
    def api_inspect_extract(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            if request.method == "POST":
                payload = request.get_json(silent=True) or {}
                out_name, raw = extract_artifact(path, kind=str(payload.get("kind", "resource")), index=int(payload.get("index", 0)))
                safe = secure_filename(out_name) or "extracted.bin"
                dst = os.path.join(manager.uploads_dir, safe)
                with open(dst, "wb") as f:
                    f.write(raw)
                return jsonify({"message": f"Extracted to samples as {safe}", "filename": safe, "size": len(raw)}), 201
            out_name, raw = extract_artifact(path, kind=request.args.get("kind", "resource"), index=int(request.args.get("index", "0")))
            return send_file(io.BytesIO(raw), as_attachment=True, download_name=out_name, mimetype="application/octet-stream")
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Extraction failed: {exc}"}), 500

    @bp.route("/api/cfg/<path:filename>", methods=["GET"])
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

    @bp.route("/api/decompile/<path:filename>/search", methods=["GET"])
    def api_decompile_search(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            q = request.args.get("q", "").strip()
            if not q:
                return jsonify({"query": "", "count": 0, "matches": []})
            fp = file_fingerprint(path)
            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("dec_search", fp, q.lower()), lambda: search_decompiler_strings(path, q)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"String search failed: {exc}"}), 500

    @bp.route("/api/decompile/<path:filename>", methods=["GET"])
    def api_decompile_sample(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            addr_param = request.args.get("addr")
            renames = annotations_store.get(filename).get("renames", {})
            renames_key = tuple(sorted(renames.items()))
            fp = file_fingerprint(path)
            if request.args.get("all") in ("1", "true", "yes"):
                return jsonify(API_ANALYSIS_CACHE.get_or_compute(("dec_all", fp, renames_key), lambda: decompile_all_functions(path, custom_names=renames)))
            target_addr = int(addr_param, 0) if addr_param else None
            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("dec", fp, target_addr, renames_key), lambda: decompile_function(path, target_addr=target_addr, custom_names=renames)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": f"Invalid address: {exc}"}), 400
        except Exception as exc:
            return jsonify({"error": f"Decompilation failed: {exc}"}), 500

    @bp.route("/api/xrefs/<path:filename>", methods=["GET"])
    def api_xrefs_sample(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            renames = annotations_store.get(filename).get("renames", {})
            fp = file_fingerprint(path)
            renames_key = tuple(sorted(renames.items()))
            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("xrefs", fp, renames_key), lambda: analyze_xrefs(path, renames=renames)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Xrefs analysis failed: {exc}"}), 500

    # Focused analyzers ported from Spectra. Each is computed once per file state.
    _DEEP_ANALYSES = {
        "capabilities": ("sandanalyze.api_catalogs", "analyze_capabilities"),
        "dangerous_calls": ("sandanalyze.api_catalogs", "audit_dangerous_calls"),
        "crypto": ("sandanalyze.crypto_detect", "detect_crypto_constants"),
        "libraries": ("sandanalyze.lib_fingerprint", "fingerprint_libraries_in_file"),
        "pinning": ("sandanalyze.ssl_pinning", "detect_ssl_pinning"),
    }

    @bp.route("/api/inspect/<path:filename>/deep/<analysis>", methods=["GET"])
    def api_deep_analysis(filename: str, analysis: str):
        target = _DEEP_ANALYSES.get(analysis)
        if not target:
            return jsonify({"error": f"Unknown analysis '{analysis}'", "available": sorted(_DEEP_ANALYSES)}), 404
        try:
            path = manager.resolve_sample_path(filename)
            fp = file_fingerprint(path)

            def _compute():
                import importlib

                return getattr(importlib.import_module(target[0]), target[1])(path)

            return jsonify(API_ANALYSIS_CACHE.get_or_compute((f"deep:{analysis}", fp), _compute))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"{analysis} analysis failed: {exc}"}), 500

    @bp.route("/api/jobs/<job_id>/capabilities", methods=["GET"])
    def api_job_capabilities(job_id: str):
        """Map the API calls a finished sandbox job observed to capabilities and ATT&CK techniques."""
        report = manager.get_job_report(job_id)
        if report is None:
            return jsonify({"error": "Job report not available yet"}), 404
        from sandanalyze.api_catalogs import map_observed_apis

        return jsonify(map_observed_apis(entry.get("api", "") for entry in report.get("apis") or []))

    @bp.route("/api/callgraph/<path:filename>", methods=["GET"])
    def api_callgraph_sample(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            renames = annotations_store.get(filename).get("renames", {})
            return jsonify(build_call_graph(path, renames=renames))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Call graph failed: {exc}"}), 500

    @bp.route("/api/patch/<path:filename>", methods=["POST"])
    def api_patch_sample(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            result = patch_binary(path, payload.get("patches") or [], manager.uploads_dir, out_filename=payload.get("output_name"))
            case_manager.log_audit("binary_patch", f"source={os.path.basename(path)} patches={len(payload.get('patches') or [])} output={result.get('filename', '')}")
            return jsonify(result), 201
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Patch failed: {exc}"}), 500

    @bp.route("/api/diff", methods=["POST"])
    def api_diff_samples():
        try:
            payload = request.get_json(silent=True) or {}
            file_a = str(payload.get("a", "")).strip()
            file_b = str(payload.get("b", "")).strip()
            if not file_a or not file_b:
                return jsonify({"error": "Both 'a' and 'b' sample filenames are required"}), 400
            return jsonify(diff_binaries(manager.resolve_sample_path(file_a), manager.resolve_sample_path(file_b)))
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 404
        except Exception as exc:
            return jsonify({"error": f"Diff failed: {exc}"}), 500

    @bp.route("/api/unpack/<path:filename>", methods=["POST"])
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

    @bp.route("/api/apk/java/<path:filename>", methods=["GET"])
    def api_apk_java(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            selected_file = request.args.get("file")
            fp = file_fingerprint(path)
            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("apk_java", fp, selected_file or ""), lambda: decompile_apk_project(path, selected_file=selected_file)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"APK Java decompilation failed: {exc}"}), 500

    @bp.route("/api/apk/java/<path:filename>/download", methods=["GET"])
    def api_apk_java_download(filename: str):
        try:
            path = manager.resolve_sample_path(filename)
            out_name, raw = export_apk_java_zip(path)
            return send_file(io.BytesIO(raw), as_attachment=True, download_name=out_name, mimetype="application/zip")
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"APK Java export failed: {exc}"}), 500

    @bp.route("/api/annotations/<path:filename>", methods=["GET", "POST"])
    def api_annotations(filename: str):
        try:
            manager.resolve_sample_path(filename)
            if request.method == "POST":
                return jsonify(annotations_store.save(filename, request.get_json(silent=True) or {}))
            return jsonify(annotations_store.get(filename))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Annotations failed: {exc}"}), 500

    @bp.route("/api/disasm/shellcode", methods=["POST"])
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
        return jsonify({"size": len(raw), "arch": arch, "instructions": disassemble_bytes(raw, arch=arch, base_addr=0x10000, max_instructions=100)})

    # -----------------------------------------------------------------------
    # Sandbox Jobs
    # -----------------------------------------------------------------------
    @bp.route("/api/jobs", methods=["GET"])
    def api_list_jobs():
        return jsonify({"jobs": manager.list_jobs()})

    @bp.route("/api/jobs", methods=["POST"])
    def api_create_job():
        payload = request.get_json(silent=True) or {}
        if not payload.get("mode"):
            return jsonify({"error": "Missing 'mode'"}), 400
        try:
            job = manager.start_job(payload)
            case_manager.log_audit("sandbox_job_start", f"job={job.id} mode={job.mode} target={job.target}")
            return jsonify(job.to_dict()), 201
        except (FileNotFoundError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Failed to start job: {exc}"}), 500

    @bp.route("/api/jobs/<job_id>", methods=["GET"])
    def api_get_job(job_id: str):
        job = manager.get_job(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        return jsonify(job.to_dict(include_logs=True))

    @bp.route("/api/jobs/<job_id>/stop", methods=["POST"])
    def api_stop_job(job_id: str):
        job = manager.stop_job(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        case_manager.log_audit("sandbox_job_stop", f"job={job.id}")
        return jsonify(job.to_dict(include_logs=True))

    @bp.route("/api/jobs/<job_id>/report", methods=["GET"])
    def api_get_job_report(job_id: str):
        report = manager.get_job_report(job_id)
        if report is None:
            return jsonify({"error": "Report not available yet"}), 404
        return jsonify(report)

    @bp.route("/api/jobs/<job_id>/report/download", methods=["GET"])
    def api_download_job_report(job_id: str):
        job = manager.get_job(job_id)
        if not job or not os.path.isfile(job.report_path):
            return jsonify({"error": "Report not found"}), 404
        return send_file(job.report_path, as_attachment=True, download_name=f"sandanalyze_{job_id}_report.json")

    # -----------------------------------------------------------------------
    # Interactive QDB & Asciinema (.cast) / Plain Log (.log)
    # -----------------------------------------------------------------------
    @bp.route("/api/qdb/sessions", methods=["GET"])
    def api_qdb_list_sessions():
        return jsonify({"sessions": qdb_manager.list_sessions()})

    @bp.route("/api/qdb/sessions", methods=["POST"])
    def api_qdb_start_session():
        payload = request.get_json(silent=True) or {}
        try:
            sess = qdb_manager.start_session(payload, uploads_dir=manager.uploads_dir)
            case_manager.log_audit("qdb_session_start", f"session={sess.id} target={sess.target} mode={sess.mode}")
            return jsonify(sess.to_meta()), 201
        except (FileNotFoundError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Failed to start QDB session: {exc}"}), 500

    @bp.route("/api/qdb/sessions/<session_id>", methods=["GET"])
    def api_qdb_get_session(session_id: str):
        try:
            state = qdb_manager.get_session_state(session_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if state is None:
            return jsonify({"error": "QDB session not found"}), 404
        return jsonify(state)

    @bp.route("/api/qdb/sessions/<session_id>/input", methods=["POST"])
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

    @bp.route("/api/qdb/sessions/<session_id>/stop", methods=["POST"])
    def api_qdb_stop_session(session_id: str):
        meta = qdb_manager.stop_session(session_id)
        if meta is None:
            return jsonify({"error": "Active QDB session not found"}), 404
        case_manager.log_audit("qdb_session_stop", f"session={session_id}")
        return jsonify(meta)

    @bp.route("/api/qdb/sessions/<session_id>", methods=["DELETE"])
    def api_qdb_delete_session(session_id: str):
        try:
            deleted = qdb_manager.delete_session(session_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not deleted:
            return jsonify({"error": "QDB session not found"}), 404
        return jsonify({"message": f"Deleted session {session_id}"})

    @bp.route("/api/qdb/sessions/<session_id>/cast", methods=["GET"])
    def api_qdb_get_cast(session_id: str):
        try:
            cast_path = qdb_manager.get_cast_path(session_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not cast_path:
            return jsonify({"error": "Asciinema recording not found"}), 404
        if request.args.get("download") == "1":
            return send_file(cast_path, as_attachment=True, download_name=f"{session_id}.cast", mimetype="application/x-asciicast")
        return jsonify(qdb_manager.get_cast_parsed(session_id))

    @bp.route("/api/qdb/sessions/<session_id>/log", methods=["GET"])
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

    # -----------------------------------------------------------------------
    # MCP JSON-RPC 2.0 & SSE AI Assistant
    # -----------------------------------------------------------------------
    @bp.route("/mcp", methods=["POST"])
    def api_mcp_jsonrpc():
        return jsonify(mcp_server.handle_jsonrpc(request.get_json(silent=True) or {}))

    @bp.route("/api/ai/tools", methods=["GET"])
    def api_ai_tools():
        return jsonify({
            "endpoint": "/mcp",
            "stdio_cmd": "python3 -m sandanalyze.mcp_server",
            "tools": mcp_server.list_tools(),
            "providers": get_providers_status(),
        })

    @bp.route("/api/ai/providers", methods=["GET"])
    def api_ai_providers():
        return jsonify({"providers": get_providers_status()})

    @bp.route("/api/ai/models/<provider_id>", methods=["GET"])
    def api_ai_models(provider_id: str):
        try:
            return jsonify(list_provider_models(provider_id))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @bp.route("/api/ai/chat/stream", methods=["POST"])
    def api_ai_chat_stream():
        payload = request.get_json(silent=True) or {}

        def _gen():
            for evt in stream_ai_chat(mcp_server, payload):
                yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"

        return Response(
            stream_with_context(_gen()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
        )

    @bp.route("/api/ai/tool-call", methods=["POST"])
    def api_ai_tool_call():
        payload = request.get_json(silent=True) or {}
        name = payload.get("name", "")
        args = payload.get("arguments") or {}
        if not name:
            return jsonify({"error": "Missing tool name"}), 400
        return jsonify(mcp_server.call_tool(name, args))

    @bp.route("/api/ai/chat", methods=["POST"])
    def api_ai_chat():
        payload = request.get_json(silent=True) or {}
        try:
            return jsonify(run_ai_chat(mcp_server, payload))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"AI Assistant error: {exc}"}), 500

    return bp
