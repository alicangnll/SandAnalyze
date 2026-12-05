"""JWT (HS256) Authentication, Per-Boot Bootstrap Admin & RBAC for SandAnalyze.

Authentication is always on:
- Every process start creates a fresh bootstrap `admin` account with a cryptographically
  random password (printed once to stdout) and a fresh JWT signing key, so a restart
  invalidates every password and session issued before it.
- Endpoints accept a signed JWT (RFC 7519, HS256) through `Authorization: Bearer <jwt>` or the
  HttpOnly `sa_auth_token` cookie. A token is only honored while it is also present in the
  in-memory session registry, so logout and restart revoke it immediately.
- Optional additional accounts: `SANDANALYZE_USERS="alice:pass123:admin,bob:secret:analyst,eve:read:viewer"`
  (the bootstrap account always owns the `admin` username).
- Roles: `viewer` (GET only) < `analyst` (no upgrade / restart / case deletion) < `admin`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from typing import Any
from urllib.parse import urlsplit

_VALID_ROLES = ("viewer", "analyst", "admin")
SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS"))
_PBKDF2_ITERATIONS = 600_000
_PASSWORD_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_PASSWORD_GROUPS = 5
_PASSWORD_GROUP_LEN = 5
_MAX_SESSIONS = 32
_MAX_TOKEN_LEN = 2048
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

BOOTSTRAP_USERNAME = "admin"
SESSION_COOKIE = "sa_auth_token"
JWT_ISSUER = "sandanalyze"

# (per-client failures, total failures, window seconds)
_LOGIN_LIMITS = (5, 50, 600)
_ENROLL_LIMITS = (10, 200, 600)


class AuthError(Exception):
    """Authentication failure carrying the HTTP status to return."""

    def __init__(self, status_code: int, message: str, retry_after: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.retry_after = retry_after


def public_endpoint(fn):
    """Mark a view as reachable without a JWT (it must authenticate its caller itself)."""
    fn._sa_public = True
    return fn


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _hash_password(password: str, *, iterations: int = _PBKDF2_ITERATIONS) -> tuple[bytes, int, bytes]:
    salt = secrets.token_bytes(16)
    return salt, iterations, hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def _verify_password(record: tuple[bytes, int, bytes], password: str) -> bool:
    salt, iterations, expected = record
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def _generate_password() -> str:
    groups = ("".join(secrets.choice(_PASSWORD_ALPHABET) for _ in range(_PASSWORD_GROUP_LEN)) for _ in range(_PASSWORD_GROUPS))
    return "-".join(groups)


def _session_ttl() -> int:
    raw = (os.environ.get("SANDANALYZE_SESSION_TTL_MINUTES") or "").strip()
    try:
        minutes = int(raw) if raw else 480
    except ValueError:
        minutes = 480
    return max(5, min(minutes, 1440)) * 60


def _trusted_proxy_networks() -> list[Any]:
    nets: list[Any] = []
    for part in (os.environ.get("SANDANALYZE_TRUSTED_PROXIES") or "").split(","):
        part = part.strip()
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass
    return nets


def client_ip(remote_addr: str | None, forwarded_for: str | None) -> str:
    """Resolve the client IP; `X-Forwarded-For` is honored only when the peer is a trusted proxy."""
    addr = (remote_addr or "").strip()
    nets = _trusted_proxy_networks()
    if nets and addr and forwarded_for:
        try:
            peer = ipaddress.ip_address(addr)
        except ValueError:
            return addr
        if any(peer in net for net in nets):
            hops = [hop.strip() for hop in forwarded_for.split(",") if hop.strip()]
            for hop in reversed(hops):
                try:
                    candidate = ipaddress.ip_address(hop)
                except ValueError:
                    break
                if not any(candidate in net for net in nets):
                    return str(candidate)
    return addr


def is_same_origin(
    origin: str | None, host: str | None, sec_fetch_site: str | None, forwarded_host: str | None = None
) -> bool:
    """True when a browser-initiated request originates from the page that holds the session."""
    origin = (origin or "").strip()
    if origin:
        netloc = urlsplit(origin).netloc.lower()
        # Browsers set Origin themselves and cannot add X-Forwarded-Host, so a proxy-rewritten
        # Host (nginx default) is still recognized without weakening the check against CSRF.
        expected = {(host or "").strip().lower(), (forwarded_host or "").split(",")[0].strip().lower()}
        return bool(netloc) and netloc in expected
    return (sec_fetch_site or "").strip().lower() in ("", "same-origin", "none")


class _FailureThrottle:
    """Sliding-window failure throttle combining a per-client limit with a global ceiling."""

    def __init__(self, per_key: int, total: int, window_sec: int) -> None:
        self._per_key = per_key
        self._total = total
        self._window = window_sec
        self._events: deque[tuple[float, str]] = deque()
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            key_hits = [ts for ts, evt_key in self._events if evt_key == key]
            # A client without failures of its own is never locked out because of what others did;
            # the ceiling only slows down clients that already failed in this window.
            if not key_hits:
                return 0
            if len(key_hits) >= self._per_key:
                cutoff = key_hits[-self._per_key]
            elif len(self._events) >= self._total:
                cutoff = self._events[0][0]
            else:
                return 0
            return max(1, int(round(cutoff + self._window - now)) + 1)

    def record(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            self._prune(now)
            self._events.append((now, key))
            while len(self._events) > self._total * 20:  # bound memory under distributed flooding
                self._events.popleft()

    def clear(self, key: str) -> None:
        with self._lock:
            self._events = deque(evt for evt in self._events if evt[1] != key)

    def _prune(self, now: float) -> None:
        while self._events and self._events[0][0] + self._window <= now:
            self._events.popleft()


class AuthManager:
    """Per-process credential store, JWT signer/verifier and session registry."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._jwt_secret = secrets.token_bytes(32)
        # Placeholder record: verifies false for every password until the first rotate_secrets().
        self._admin_password: tuple[bytes, int, bytes] = (secrets.token_bytes(16), _PBKDF2_ITERATIONS, secrets.token_bytes(32))
        self._dummy_password: tuple[bytes, int, bytes] = (secrets.token_bytes(16), _PBKDF2_ITERATIONS, secrets.token_bytes(32))
        self._sessions: dict[str, dict[str, Any]] = {}
        self._env_accounts: tuple[str, dict[str, tuple[tuple[bytes, int, bytes], str]]] = ("", {})
        self._login_throttle = _FailureThrottle(*_LOGIN_LIMITS)
        self._enroll_throttle = _FailureThrottle(*_ENROLL_LIMITS)
        self._kdf_slots = threading.BoundedSemaphore(4)
        # No usable credentials until rotate_secrets() runs: authentication fails closed.

    def rotate_secrets(self) -> str:
        """Create a fresh bootstrap admin password and JWT key; revokes every active session."""
        password = _generate_password()
        admin_record = _hash_password(password)
        with self._lock:
            self._jwt_secret = secrets.token_bytes(32)
            self._admin_password = admin_record
            self._sessions.clear()
        return password

    # ------------------------------------------------------------------
    # Session registry
    # ------------------------------------------------------------------
    def _prune_sessions(self, now: int) -> None:
        for jti in [j for j, sess in self._sessions.items() if sess["exp"] <= now]:
            self._sessions.pop(jti, None)

    def issue_session(self, username: str, role: str, ttl_sec: int | None = None, remote_addr: str = "") -> dict[str, Any]:
        if not username or role not in _VALID_ROLES:
            raise ValueError("Invalid session identity")
        ttl = _session_ttl() if ttl_sec is None else int(ttl_sec)
        now = int(time.time())
        jti = secrets.token_urlsafe(18)
        header = {"alg": "HS256", "typ": "JWT"}
        claims = {"iss": JWT_ISSUER, "sub": username, "role": role, "jti": jti, "iat": now, "nbf": now, "exp": now + ttl}
        with self._lock:
            self._prune_sessions(now)
            while len(self._sessions) >= _MAX_SESSIONS:
                oldest = min(self._sessions, key=lambda j: self._sessions[j]["exp"])
                self._sessions.pop(oldest, None)
            self._sessions[jti] = {"username": username, "role": role, "iat": now, "exp": now + ttl, "addr": remote_addr}
        return {
            "token": self._sign_jwt(header, claims),
            "username": username,
            "role": role,
            "jti": jti,
            "expires_in": ttl,
            "exp": now + ttl,
        }

    def revoke(self, jti: str | None) -> None:
        if jti:
            with self._lock:
                self._sessions.pop(jti, None)

    def revoke_all(self) -> None:
        with self._lock:
            self._sessions.clear()

    # ------------------------------------------------------------------
    # JWT (RFC 7519, HS256)
    # ------------------------------------------------------------------
    def _sign_jwt(self, header: dict[str, str], claims: dict[str, Any]) -> str:
        signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64u_encode(json.dumps(claims, separators=(',', ':')).encode())}"
        signature = hmac.new(self._jwt_secret, signing_input.encode("ascii"), hashlib.sha256).digest()
        return f"{signing_input}.{_b64u_encode(signature)}"

    def verify_token(self, token: str | None) -> dict[str, Any] | None:
        """Validate signature, fixed algorithm, time claims and session registry; return the session or None."""
        if not token or len(token) > _MAX_TOKEN_LEN:
            return None
        parts = token.split(".")
        if len(parts) != 3 or not all(_B64URL_RE.fullmatch(part) for part in parts):
            return None
        try:
            header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
            claims = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
            signature = _b64u_decode(parts[2])
        except ValueError:
            return None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            return None
        if header.get("alg") != "HS256" or header.get("typ") != "JWT" or len(header) != 2:
            return None
        expected = hmac.new(self._jwt_secret, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, signature):
            return None

        def _int_claim(name: str) -> int | None:
            value = claims.get(name)
            return value if isinstance(value, int) and not isinstance(value, bool) else None

        now = int(time.time())
        exp, iat, nbf = _int_claim("exp"), _int_claim("iat"), _int_claim("nbf")
        username, role, jti = claims.get("sub"), claims.get("role"), claims.get("jti")
        if exp is None or iat is None or nbf is None or exp <= now or nbf > now or iat > now or exp <= iat:
            return None
        if claims.get("iss") != JWT_ISSUER or not isinstance(username, str) or not username or role not in _VALID_ROLES or not isinstance(jti, str):
            return None
        with self._lock:
            self._prune_sessions(now)
            sess = self._sessions.get(jti)
            if not sess or sess["username"] != username or sess["role"] != role or sess["exp"] != exp:
                return None
        return {"username": username, "role": role, "jti": jti, "exp": exp}

    def authenticate(self, bearer_token: str | None, cookie_token: str | None) -> dict[str, Any] | None:
        """Resolve a request identity; an explicit Bearer token never falls back to the cookie."""
        if bearer_token:
            sess = self.verify_token(bearer_token)
            return {**sess, "via": "bearer"} if sess else None
        if cookie_token:
            sess = self.verify_token(cookie_token)
            return {**sess, "via": "cookie"} if sess else None
        return None

    # ------------------------------------------------------------------
    # Password sign-in
    # ------------------------------------------------------------------
    def _password_record(self, username: str) -> tuple[tuple[bytes, int, bytes], str]:
        if username == BOOTSTRAP_USERNAME:
            with self._lock:
                return self._admin_password, "admin"
        raw = (os.environ.get("SANDANALYZE_USERS") or "").strip()
        with self._lock:
            cached_raw, cached = self._env_accounts
        if cached_raw == raw:
            accounts = cached
        else:
            accounts = {}
            for item in raw.split(","):
                fields = [field.strip() for field in item.split(":")]
                if len(fields) >= 2 and fields[0] and fields[1] and fields[0] != BOOTSTRAP_USERNAME:
                    role = fields[2].lower() if len(fields) >= 3 and fields[2].lower() in _VALID_ROLES else "analyst"
                    accounts[fields[0]] = (_hash_password(fields[1]), role)
            with self._lock:
                self._env_accounts = (raw, accounts)
        if username in accounts:
            return accounts[username]
        return self._dummy_password, "viewer"

    def is_known_account(self, username: str) -> bool:
        """True for the bootstrap admin or a configured account (used to keep mistyped passwords out of the audit log)."""
        record, _role = self._password_record((username or "").strip())
        return record is not self._dummy_password

    def login(self, username: str, password: str, remote_addr: str = "") -> dict[str, Any]:
        username = (username or "").strip()
        if len(username) > 64 or len(password or "") > 1024:
            raise AuthError(401, "Invalid username or password")
        wait = self._login_throttle.retry_after(remote_addr)
        if wait:
            raise AuthError(429, f"Too many failed sign-in attempts. Try again in {wait} seconds.", retry_after=wait)
        if not self._kdf_slots.acquire(blocking=False):
            raise AuthError(429, "Sign-in is busy. Try again shortly.")
        try:
            record, role = self._password_record(username)
            valid = _verify_password(record, password)
        finally:
            self._kdf_slots.release()
        if not valid:
            self._login_throttle.record(remote_addr)
            raise AuthError(401, "Invalid username or password")
        self._login_throttle.clear(remote_addr)
        return self.issue_session(username, role, remote_addr=remote_addr)

    def enroll_retry_after(self, remote_addr: str) -> int:
        return self._enroll_throttle.retry_after(remote_addr)

    def enroll_failed(self, remote_addr: str) -> None:
        self._enroll_throttle.record(remote_addr)


def role_allows(role: str, method: str, path: str) -> bool:
    """Check whether `role` is permitted to invoke `(method, path)`."""
    if role == "admin":
        return True
    if path in ("/api/update/upgrade", "/api/update/restart") or (method == "DELETE" and path.startswith("/api/cases/")):
        return False
    if role == "analyst":
        return True
    if role == "viewer":
        return method.upper() in SAFE_METHODS or path.startswith("/api/auth/")
    return False
