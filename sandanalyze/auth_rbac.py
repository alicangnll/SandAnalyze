"""Role-Based Access Control (RBAC) & Signed Session Auth for SandAnalyze.

Optional zero-friction design:
- When neither `SANDANALYZE_USERS` nor `SANDANALYZE_AUTH_TOKEN` is set, all endpoints
  remain open for local solo use.
- `SANDANALYZE_USERS` format: `alice:pass123:admin,bob:secret:analyst,eve:read:viewer`
- `SANDANALYZE_AUTH_TOKEN`: backwards-compatible admin API token.
- Roles:
  - `viewer`  : read-only (`GET` allowed; mutating `POST`/`DELETE` blocked with 403)
  - `analyst` : read + upload + decode + YARA + case create/select + dynamic runs
  - `admin`   : full access including system upgrade, server restart, and case deletion
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

_VALID_ROLES = ("viewer", "analyst", "admin")
_SESSION_SECRET = os.environ.get("SANDANALYZE_SESSION_SECRET") or secrets.token_hex(32)


def _parse_users_env() -> dict[str, tuple[str, str]]:
    """Parse `user:password:role,...` into `{user: (password, role)}`."""
    raw = (os.environ.get("SANDANALYZE_USERS") or "").strip()
    users: dict[str, tuple[str, str]] = {}
    if not raw:
        return users
    for item in raw.split(","):
        parts = [p.strip() for p in item.split(":")]
        if len(parts) >= 2 and parts[0] and parts[1]:
            role = parts[2].lower() if len(parts) >= 3 and parts[2].lower() in _VALID_ROLES else "analyst"
            users[parts[0]] = (parts[1], role)
    return users


def is_auth_enabled() -> bool:
    return bool((os.environ.get("SANDANALYZE_AUTH_TOKEN") or "").strip() or _parse_users_env())


def sign_session_token(username: str, role: str, ttl_sec: int = 86400) -> str:
    payload = json.dumps({"u": username, "r": role, "exp": int(time.time()) + ttl_sec}, separators=(",", ":")).encode()
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(_SESSION_SECRET.encode(), b64.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{b64}.{sig}"


def verify_session_token(token: str) -> dict[str, str] | None:
    if not token or "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(_SESSION_SECRET.encode(), b64.encode(), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * ((-len(b64)) % 4)
        obj = json.loads(base64.urlsafe_b64decode(b64 + pad))
        if int(obj.get("exp", 0)) < int(time.time()):
            return None
        return {"username": str(obj["u"]), "role": str(obj["r"])}
    except Exception:
        return None


def authenticate_credentials(username: str, password: str) -> dict[str, Any] | None:
    users = _parse_users_env()
    if username in users:
        stored_pw, role = users[username]
        if hmac.compare_digest(password, stored_pw):
            return {"username": username, "role": role, "token": sign_session_token(username, role)}
    return None


def resolve_request_identity(auth_header: str, api_key: str, cookie_token: str) -> dict[str, str] | None:
    """Resolve authenticated identity `{username, role}` from Bearer, X-API-Key, or signed cookie."""
    admin_tok = (os.environ.get("SANDANALYZE_AUTH_TOKEN") or "").strip()
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""

    for cand in (bearer, api_key, cookie_token):
        if not cand:
            continue
        if admin_tok and hmac.compare_digest(cand, admin_tok):
            return {"username": "api-admin", "role": "admin"}
        sess = verify_session_token(cand)
        if sess:
            return sess
    return None


def role_allows(role: str, method: str, path: str) -> bool:
    """Check whether `role` is permitted to invoke `(method, path)`."""
    if role == "admin":
        return True
    if path in ("/api/update/upgrade", "/api/update/restart") or (method == "DELETE" and path.startswith("/api/cases/")):
        return False
    if role == "analyst":
        return True
    # viewer: read-only GETs + auth endpoints
    if role == "viewer":
        return method.upper() == "GET" or path.startswith("/api/auth/")
    return False
