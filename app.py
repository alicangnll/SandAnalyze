"""SandAnalyze WebUI — Modular Flask Server & REST API Entrypoint."""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

import argparse
import gzip
import secrets
from typing import Any

from flask import Flask, g, jsonify, render_template, request

from sandanalyze import __version__
from sandanalyze.ai_agent import load_dotenv
from sandanalyze.auth_rbac import BOOTSTRAP_USERNAME, SAFE_METHODS, SESSION_COOKIE, AuthManager, is_same_origin, role_allows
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
_MAX_UPLOAD_BYTES = _MAX_UPLOAD_MB * 1024 * 1024  # Default 4 GB (for RAM/disk images)
app.config["MAX_CONTENT_LENGTH"] = _MAX_UPLOAD_BYTES
_MiB = 1024 * 1024

# Request bodies are read into memory before anything else happens, so every surface that is
# reachable without a session gets a small per-endpoint cap; authenticated JSON APIs are capped
# well below the evidence-upload limit. Only the two multipart upload routes and the agent
# command route (file push to an endpoint) may use the full limit.
_AGENT_BODY_LIMIT = max(8, int(os.environ.get("SANDANALYZE_AGENT_MAX_BODY_MB", "128"))) * _MiB
_PUBLIC_BODY_LIMITS = {
    "auth_cases.api_auth_login": 8 * 1024,
    "peers_pcap.api_peer_enroll": 8 * 1024,
    "peers_pcap.api_rev_poll": 256 * 1024,
    "peers_pcap.api_rev_result": _AGENT_BODY_LIMIT,
    "peers_pcap.api_rev_upload": _AGENT_BODY_LIMIT,
}
_LARGE_BODY_ENDPOINTS = frozenset({"re_sandbox.api_upload_sample", "auth_cases.api_yara_upload", "peers_pcap.api_rev_exec"})
_JSON_BODY_LIMIT = 256 * _MiB

# Routes reachable without a JWT: the sign-in shell with its static assets, plus views
# flagged with @public_endpoint (finalized after the blueprints are registered below).
_PUBLIC_ENDPOINTS: frozenset[str] = frozenset({"static", "index"})
_CSP_DOCUMENT = (
    "default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; "
    "worker-src 'self' blob:; child-src 'self' blob:; "
    "base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'self'"
)
_CSP_LOCKED_DOWN = "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'self'"


@app.errorhandler(413)
def _handle_413(_err):
    return jsonify({"error": f"File too large. Maximum upload size is {_MAX_UPLOAD_MB} MB (set SANDANALYZE_MAX_UPLOAD_MB to raise)."}), 413


def _is_api_path(path: str) -> bool:
    return path.startswith("/api/") or path == "/mcp"


def _bearer_token(req: Any) -> str | None:
    scheme, _, credentials = req.headers.get("Authorization", "").partition(" ")
    credentials = credentials.strip()
    return credentials if scheme.lower() == "bearer" and credentials else None


def _unauthorized() -> Any:
    resp = jsonify({"error": "Authentication required — sign in via POST /api/auth/login and send the JWT as Bearer or session cookie."})
    resp.status_code = 401
    resp.headers["WWW-Authenticate"] = 'Bearer realm="SandAnalyze"'
    return resp


@app.before_request
def _auth_guard():
    """Deny by default: every endpoint requires a valid JWT unless it is explicitly public."""
    endpoint = request.endpoint
    view = app.view_functions.get(endpoint) if endpoint else None
    if endpoint in _PUBLIC_ENDPOINTS or getattr(view, "_sa_public", False):
        limit = _PUBLIC_BODY_LIMITS.get(endpoint)
        if limit is not None:
            request.max_content_length = limit
            if not _within_body_limit():
                return _payload_too_large()
        return None
    identity = auth.authenticate(_bearer_token(request), request.cookies.get(SESSION_COOKIE))
    if not identity:
        # Unknown non-API paths fall through to a plain 404; API paths never reveal their route layout.
        if endpoint is None and not _is_api_path(request.path):
            return None
        return _unauthorized()
    request.max_content_length = _MAX_UPLOAD_BYTES if endpoint in _LARGE_BODY_ENDPOINTS else _JSON_BODY_LIMIT
    if not _within_body_limit():
        return _payload_too_large()
    g.auth = identity
    # Cookie-authenticated state changes must originate from this origin (CSRF defense in depth).
    if (
        request.method not in SAFE_METHODS
        and identity["via"] == "cookie"
        and not is_same_origin(
            request.headers.get("Origin"),
            request.headers.get("Host"),
            request.headers.get("Sec-Fetch-Site"),
            request.headers.get("X-Forwarded-Host"),
        )
    ):
        return jsonify({"error": "Cross-origin request rejected"}), 403
    if not role_allows(identity["role"], request.method, request.path):
        return jsonify({"error": f"Forbidden — role '{identity['role']}' is not permitted to {request.method} {request.path}."}), 403
    return None


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
    resp.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    is_html = resp.content_type.split(";")[0].strip().lower() == "text/html"
    nonce = g.get("csp_nonce") or (secrets.token_urlsafe(18) if is_html else None)
    resp.headers.setdefault("Content-Security-Policy", _CSP_DOCUMENT.format(nonce=nonce) if nonce else _CSP_LOCKED_DOWN)
    if request.path == "/" or _is_api_path(request.path):
        resp.headers["Cache-Control"] = "no-store"
    forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    if request.is_secure or forwarded_proto == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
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

# Fresh bootstrap admin password and JWT signing key on every start (invalidates all earlier sessions).
auth = AuthManager()


def _print_bootstrap_credentials(password: str) -> None:
    if os.environ.get("SANDANALYZE_QUIET_BOOT"):
        return
    print(
        "\n".join([
            "=" * 72,
            " SandAnalyze bootstrap admin account (regenerated on every start)",
            f"   username : {BOOTSTRAP_USERNAME}",
            f"   password : {password}",
            " Show again with: docker compose logs sandanalyze",
            "=" * 72,
        ]),
        flush=True,
    )


_print_bootstrap_credentials(auth.rotate_secrets())


def _within_body_limit() -> bool:
    """Declared bodies over the limit are refused before a handler reads anything."""
    limit = request.max_content_length
    return limit is None or request.content_length is None or request.content_length <= limit


def _payload_too_large() -> Any:
    resp = jsonify({"error": f"Request body exceeds the limit allowed for this endpoint ({request.max_content_length} bytes)."})
    resp.status_code = 413
    return resp


@app.route("/")
def index():
    g.csp_nonce = secrets.token_urlsafe(18)
    return render_template("index.html", version=__version__, csp_nonce=g.csp_nonce)


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({"version": __version__, **manager.get_environment_status()})


# Register Modular Blueprints
app.register_blueprint(create_auth_cases_blueprint(BASE_DIR, manager, case_manager, yara_manager, update_manager, task_queue, auth, annotations_store))
app.register_blueprint(create_dfir_blueprint(BASE_DIR, manager, annotations_store))
app.register_blueprint(create_re_sandbox_blueprint(manager, qdb_manager, annotations_store, mcp_server, case_manager))
app.register_blueprint(create_peers_pcap_blueprint(BASE_DIR, manager, case_manager, auth))

_PUBLIC_ENDPOINTS = frozenset(
    {"static", "index", *(name for name, view in app.view_functions.items() if getattr(view, "_sa_public", False))}
)


def main() -> None:
    parser = argparse.ArgumentParser(description="SandAnalyze WebUI Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5050")))
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    if args.debug and args.host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("Refusing to expose the Werkzeug debugger on a non-loopback address.")

    update_manager.start_background_checker()
    print(f"SandAnalyze v{__version__} listening on http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
