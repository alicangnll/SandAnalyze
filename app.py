"""SandAnalyze WebUI — Modular Flask Server & REST API Entrypoint."""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import gzip

from flask import Flask, jsonify, render_template, request

from sandanalyze import __version__
from sandanalyze.ai_agent import load_dotenv
from sandanalyze.bp_auth_cases import create_auth_cases_blueprint
from sandanalyze.bp_dfir import create_dfir_blueprint
from sandanalyze.bp_peers_pcap import create_peers_pcap_blueprint
from sandanalyze.bp_re_sandbox import create_re_sandbox_blueprint
from sandanalyze.case_manager import CaseManager
from sandanalyze.engine import SandboxManager
from sandanalyze.mcp_server import SandAnalyzeMCP
from sandanalyze.qdb_manager import QdbManager
from sandanalyze.re_tools import AnnotationsStore
from sandanalyze.task_queue import BackgroundTaskQueue
from sandanalyze.updater import UpdateManager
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


manager = SandboxManager(BASE_DIR)
qdb_manager = QdbManager(BASE_DIR, manager.uploads_dir, manager.rootfs_dir)
yara_manager = YaraManager(BASE_DIR)
annotations_store = AnnotationsStore(BASE_DIR)
case_manager = CaseManager(BASE_DIR, manager.uploads_dir)
update_manager = UpdateManager(BASE_DIR)
task_queue = BackgroundTaskQueue(max_workers=4)
mcp_server = SandAnalyzeMCP(manager, qdb_manager, yara_manager, annotations_store)


@app.route("/")
def index():
    return render_template("index.html", version=__version__)


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({"version": __version__, **manager.get_environment_status()})


# Register Modular Blueprints
app.register_blueprint(create_auth_cases_blueprint(BASE_DIR, manager, case_manager, yara_manager, update_manager, task_queue))
app.register_blueprint(create_dfir_blueprint(BASE_DIR, manager, annotations_store))
app.register_blueprint(create_re_sandbox_blueprint(manager, qdb_manager, annotations_store, mcp_server))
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
