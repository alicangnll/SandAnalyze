"""Authentication & transport hardening regression tests.

Covers the per-boot bootstrap admin account, JWT (HS256) issuance and validation, session
revocation, sign-in throttling, the default-deny endpoint guard, CSRF origin checks, cookie
attributes, role enforcement, machine-authenticated SandAcquire agent endpoints and the
security headers / Content-Security-Policy.

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
import unittest
from collections import deque

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app  # noqa: E402
from auth_helpers import admin_client, admin_password  # noqa: E402
from sandanalyze.auth_rbac import (  # noqa: E402
    BOOTSTRAP_USERNAME,
    JWT_ISSUER,
    AuthError,
    AuthManager,
    _ENROLL_LIMITS,
    _FailureThrottle,
    _LOGIN_LIMITS,
    client_ip,
    is_same_origin,
)

AGENT_ENDPOINTS = {
    "peers_pcap.api_peer_enroll",
    "peers_pcap.api_rev_poll",
    "peers_pcap.api_rev_result",
    "peers_pcap.api_rev_upload",
}
LOGIN_ENDPOINTS = {"auth_cases.api_auth_login", "auth_cases.api_health"}


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _claims(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _forge(secret: bytes, header: dict, claims: dict) -> str:
    signing_input = f"{_b64u(json.dumps(header, separators=(',', ':')).encode())}.{_b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    import hashlib
    import hmac

    return f"{signing_input}.{_b64u(hmac.new(secret, signing_input.encode(), hashlib.sha256).digest())}"


def _api_rules():
    """Yield (rule, path, methods) for every non-public route with a concrete URL."""
    for rule in sorted(web_app.app.url_map.iter_rules(), key=lambda r: r.rule):
        if rule.endpoint in web_app._PUBLIC_ENDPOINTS:
            continue
        built = rule.build({name: "x" for name in rule.arguments})  # str, or (path|query) tuple depending on Werkzeug
        path = built if isinstance(built, str) else next(part for part in built if part.startswith("/"))
        yield rule, path, sorted(rule.methods - {"HEAD", "OPTIONS"})


class TestJwtTokens(unittest.TestCase):
    def setUp(self) -> None:
        self.auth = AuthManager()
        self.password = self.auth.rotate_secrets()

    def test_valid_token_roundtrip_via_bearer_and_cookie(self) -> None:
        sess = self.auth.login(BOOTSTRAP_USERNAME, self.password, "10.0.0.1")
        claims = _claims(sess["token"])
        self.assertEqual(claims["iss"], JWT_ISSUER)
        self.assertEqual(claims["sub"], "admin")
        self.assertEqual(claims["exp"] - claims["iat"], 28800)
        for k in ("jti", "nbf", "role"):
            self.assertIn(k, claims)

        ident = self.auth.authenticate(sess["token"], None)
        self.assertEqual((ident["username"], ident["role"], ident["via"]), ("admin", "admin", "bearer"))
        ident = self.auth.authenticate(None, sess["token"])
        self.assertEqual(ident["via"], "cookie")
        # An explicit Bearer credential never falls back to the cookie.
        self.assertIsNone(self.auth.authenticate("not-a-jwt", sess["token"]))
        self.assertIsNone(self.auth.authenticate(None, None))

    def test_tampered_forged_and_downgraded_tokens_are_rejected(self) -> None:
        admin = self.auth.issue_session("admin", "admin")
        viewer = self.auth.issue_session("v", "viewer")
        a_h, a_p, a_s = admin["token"].split(".")
        v_h, v_p, v_s = viewer["token"].split(".")
        now = int(time.time())
        base = _claims(admin["token"])

        self.assertIsNone(self.auth.verify_token(f"{v_h}.{a_p}.{v_s}"))  # admin payload, someone else's signature
        self.assertIsNone(self.auth.verify_token(f"{a_h}.{v_p}.{a_s}"))
        self.assertIsNone(self.auth.verify_token("eyJhbGciOiJub25lIn0.e30."))  # alg=none
        self.assertIsNone(self.auth.verify_token("eyJhbGciOiJub25lIn0.e30.AAAA"))
        self.assertIsNone(self.auth.verify_token("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.AAAA"))  # empty claims
        self.assertIsNone(self.auth.verify_token(_forge(b"attacker-controlled-key", {"alg": "HS256", "typ": "JWT"}, base)))
        self.assertIsNone(self.auth.verify_token(_forge(b"", {"alg": "HS256", "typ": "JWT"}, base)))
        # Wrong algorithm or extra header keys are refused even with a valid signature.
        self.assertIsNone(self.auth.verify_token(self.auth._sign_jwt({"alg": "HS384", "typ": "JWT"}, base)))
        self.assertIsNone(self.auth.verify_token(self.auth._sign_jwt({"alg": "HS256", "typ": "JWT", "jku": "http://x"}, base)))
        # Correctly signed, but outside its lifetime or outside the session registry.
        self.assertIsNone(self.auth.verify_token(self.auth.issue_session("admin", "admin", ttl_sec=-5)["token"]))
        future = self.auth._sign_jwt({"alg": "HS256", "typ": "JWT"}, {**base, "iat": now + 600, "nbf": now + 600, "exp": now + 900})
        self.assertIsNone(self.auth.verify_token(future))
        self.assertIsNone(self.auth.verify_token(self.auth._sign_jwt({"alg": "HS256", "typ": "JWT"}, {**base, "jti": "never-issued"})))
        self.assertIsNone(self.auth.verify_token(self.auth._sign_jwt({"alg": "HS256", "typ": "JWT"}, {**base, "iss": "other"})))
        self.assertIsNone(self.auth.verify_token(self.auth._sign_jwt({"alg": "HS256", "typ": "JWT"}, {**base, "exp": str(base["exp"])})))
        self.assertIsNone(self.auth.verify_token(self.auth._sign_jwt({"alg": "HS256", "typ": "JWT"}, {**base, "role": "root"})))
        # Structurally malformed values.
        for junk in ("", "a.b", "a.b.c.d", f"{a_h}.{a_p}", f"{a_h}.{a_p}.{a_s}extra", f"{a_h}!.{a_p}.{a_s}", "A" * 5000, "Ünicode.token.sig"):
            self.assertIsNone(self.auth.verify_token(junk))
        self.assertIsNone(self.auth.verify_token(None))

    def test_logout_and_restart_revoke_sessions(self) -> None:
        first = self.auth.issue_session("admin", "admin")
        second = self.auth.issue_session("admin", "admin")
        self.auth.revoke(first["jti"])
        self.assertIsNone(self.auth.verify_token(first["token"]))
        self.assertIsNotNone(self.auth.verify_token(second["token"]))

        old_password = self.password
        self.password = self.auth.rotate_secrets()  # what every server start does
        self.assertIsNone(self.auth.verify_token(second["token"]))
        with self.assertRaises(AuthError) as ctx:
            self.auth.login(BOOTSTRAP_USERNAME, old_password, "10.0.0.2")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(self.auth.login(BOOTSTRAP_USERNAME, self.password, "10.0.0.2")["role"], "admin")

    def test_bootstrap_password_is_random_and_never_retained(self) -> None:
        def _leaves(obj: object) -> str:
            if isinstance(obj, (str, bytes)):
                return obj.decode("latin-1") if isinstance(obj, bytes) else obj
            if isinstance(obj, dict):
                return "".join(_leaves(k) + _leaves(v) for k, v in obj.items())
            if isinstance(obj, (list, tuple, set, frozenset, deque)):
                return "".join(_leaves(v) for v in obj)
            return ""

        previous = self.password
        other = self.auth.rotate_secrets()
        self.assertNotEqual(other, previous)
        self.assertRegex(other, r"^[A-Z2-9]{5}(-[A-Z2-9]{5}){4}$")
        state = _leaves(vars(self.auth))  # only salt / iterations / derived key survive, never the plaintext
        self.assertNotIn(other, state)
        self.assertNotIn(previous, state)


class TestSignInThrottle(unittest.TestCase):
    def setUp(self) -> None:
        self.auth = AuthManager()
        self.password = self.auth.rotate_secrets()

    def test_lockout_after_repeated_failures_and_recovery(self) -> None:
        for _ in range(5):
            with self.assertRaises(AuthError) as ctx:
                self.auth.login(BOOTSTRAP_USERNAME, "wrong", "203.0.113.5")
            self.assertEqual(ctx.exception.status_code, 401)
        # Even the correct password is refused while the client is throttled.
        with self.assertRaises(AuthError) as ctx:
            self.auth.login(BOOTSTRAP_USERNAME, self.password, "203.0.113.5")
        self.assertEqual(ctx.exception.status_code, 429)
        self.assertGreater(ctx.exception.retry_after, 0)
        self.assertEqual(self.auth.login(BOOTSTRAP_USERNAME, self.password, "203.0.113.6")["username"], "admin")

        # Age the failures out of the sliding window: the client may sign in again.
        with self.auth._login_throttle._lock:
            aged = deque((ts - _LOGIN_LIMITS[2] - 1, key) for ts, key in self.auth._login_throttle._events)
            self.auth._login_throttle._events = aged
        self.assertEqual(self.auth.login(BOOTSTRAP_USERNAME, self.password, "203.0.113.5")["username"], "admin")

    def test_env_accounts_cannot_shadow_bootstrap_admin(self) -> None:
        # Oversized credentials are refused before any key derivation runs.
        with self.assertRaises(AuthError) as ctx:
            self.auth.login(BOOTSTRAP_USERNAME, "A" * 5000)
        self.assertEqual(ctx.exception.status_code, 401)

        os.environ["SANDANALYZE_USERS"] = "admin:hijack:admin,ana:secret:analyst,bad:pw:rootrole"
        try:
            with self.assertRaises(AuthError):
                self.auth.login("admin", "hijack")
            self.assertEqual(self.auth.login("admin", self.password)["role"], "admin")
            self.assertEqual(self.auth.login("ana", "secret")["role"], "analyst")
            self.assertEqual(self.auth.login("bad", "pw")["role"], "analyst")  # unknown role degrades to analyst
            for _ in range(3):
                with self.assertRaises(AuthError):
                    self.auth.login("ghost", "anything", "198.51.100.%d" % _)
        finally:
            os.environ.pop("SANDANALYZE_USERS", None)

    def test_origin_and_client_ip_helpers(self) -> None:
        self.assertTrue(is_same_origin("http://127.0.0.1:5050", "127.0.0.1:5050", "same-origin"))
        self.assertTrue(is_same_origin("https://sandanalyze.internal", "SandAnalyze.Internal", "same-origin"))
        self.assertFalse(is_same_origin("http://127.0.0.1:8000", "127.0.0.1:5050", "same-site"))
        self.assertFalse(is_same_origin("http://127.0.0.1:5050.evil.example", "127.0.0.1:5050", "cross-site"))
        self.assertFalse(is_same_origin("null", "127.0.0.1:5050", None))
        self.assertFalse(is_same_origin("", "127.0.0.1:5050", "cross-site"))
        self.assertTrue(is_same_origin(None, "127.0.0.1:5050", "same-origin"))
        self.assertTrue(is_same_origin(None, "127.0.0.1:5050", None))  # non-browser client presenting the cookie
        # Reverse proxy that rewrites Host (nginx default) but forwards the original one.
        self.assertTrue(is_same_origin("https://sa.internal", "127.0.0.1:5050", "same-origin", "sa.internal"))
        self.assertFalse(is_same_origin("https://evil.example", "127.0.0.1:5050", "cross-site", "sa.internal, evil.example"))

        self.assertEqual(client_ip("10.0.0.9", "1.2.3.4, 5.6.7.8"), "10.0.0.9")  # XFF is untrusted by default
        os.environ["SANDANALYZE_TRUSTED_PROXIES"] = "172.18.0.0/16"
        try:
            self.assertEqual(client_ip("172.18.0.1", "203.0.113.9, 10.0.0.1"), "10.0.0.1")
            self.assertEqual(client_ip("172.18.0.1", "203.0.113.9"), "203.0.113.9")
            self.assertEqual(client_ip("10.0.0.9", "203.0.113.9"), "10.0.0.9")  # peer is not the trusted proxy
            self.assertEqual(client_ip("172.18.0.1", "not-an-ip"), "172.18.0.1")
        finally:
            os.environ.pop("SANDANALYZE_TRUSTED_PROXIES", None)


class TestEndpointGuard(unittest.TestCase):
    def setUp(self) -> None:
        # Isolate in-memory throttles so deliberate failures in one test never bleed into another.
        web_app.auth._login_throttle = _FailureThrottle(*_LOGIN_LIMITS)
        web_app.auth._enroll_throttle = _FailureThrottle(*_ENROLL_LIMITS)

    def tearDown(self) -> None:
        self.setUp()
        os.environ.pop("SANDANALYZE_USERS", None)

    def test_public_surface_is_exactly_login_and_machine_authenticated_agents(self) -> None:
        self.assertEqual(set(web_app._PUBLIC_ENDPOINTS), {"static", "index"} | AGENT_ENDPOINTS | LOGIN_ENDPOINTS)

    def test_every_other_endpoint_requires_a_jwt(self) -> None:
        client = web_app.app.test_client()
        checked = 0
        for rule, path, methods in _api_rules():
            for method in methods:
                resp = client.open(path, method=method, json={})
                self.assertEqual(resp.status_code, 401, f"{method} {rule.rule} is reachable without a JWT")
                self.assertEqual(resp.headers.get("WWW-Authenticate", ""), 'Bearer realm="SandAnalyze"')
                checked += 1
        self.assertGreater(checked, 100)
        # Unknown API paths answer 401 rather than 404, so anonymous probing maps nothing.
        self.assertEqual(client.get("/api/does-not-exist").status_code, 401)
        self.assertEqual(client.post("/api/does-not-exist").status_code, 401)
        with client.get("/static/style.css") as static_asset:
            self.assertEqual(static_asset.status_code, 200)

    def test_viewer_is_read_only_on_every_endpoint(self) -> None:
        os.environ["SANDANALYZE_USERS"] = "vwr:viewer-pw:viewer"
        client = web_app.app.test_client()
        self.assertEqual(client.post("/api/auth/login", json={"username": "vwr", "password": "viewer-pw"}).status_code, 200)
        self.assertEqual(client.get("/api/auth/me").get_json()["role"], "viewer")
        denied = 0
        for rule, path, methods in _api_rules():
            for method in methods:
                if method == "GET" or rule.endpoint == "auth_cases.api_auth_logout":
                    continue
                resp = client.open(path, method=method, json={})
                if rule.rule == "/mcp":
                    # The session cookie is scoped to /api, so MCP over HTTP demands an explicit Bearer JWT.
                    self.assertEqual(resp.status_code, 401, f"viewer cookie reached {method} /mcp")
                else:
                    self.assertEqual(resp.status_code, 403, f"viewer reached {method} {rule.rule}")
                denied += 1
        self.assertGreater(denied, 40)
        self.assertEqual(client.get("/api/samples").status_code, 200)

    def test_analyst_cannot_upgrade_restart_or_delete_cases(self) -> None:
        os.environ["SANDANALYZE_USERS"] = "ana:analyst-pw:analyst"
        client = web_app.app.test_client()
        client.post("/api/auth/login", json={"username": "ana", "password": "analyst-pw"})
        self.assertEqual(client.post("/api/update/upgrade").status_code, 403)
        self.assertEqual(client.post("/api/update/restart").status_code, 403)
        self.assertEqual(client.delete("/api/cases/nope").status_code, 403)
        self.assertEqual(client.get("/api/status").status_code, 200)

    def test_login_sets_hardened_cookie_and_bearer_flow_for_api_clients(self) -> None:
        client = admin_client()
        resp = client.post("/api/auth/login", json={"username": "admin", "password": admin_password()})
        self.assertEqual(resp.status_code, 200)
        cookie = resp.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/api", cookie)
        self.assertIn("Max-Age=28800", cookie)
        self.assertNotIn("Secure", cookie)  # plain HTTP on localhost: a Secure cookie could never be sent back
        self.assertNotIn("token", resp.get_json())  # the JWT is not exposed to page JavaScript

        self.assertEqual(client.get("/api/status").status_code, 200)
        self.assertEqual(client.get("/api/auth/me").get_json()["username"], "admin")

        # API / MCP clients opt in to the raw JWT and send it as a Bearer header.
        token = client.post("/api/auth/login", json={"username": "admin", "password": admin_password(), "include_token": True}).get_json()["token"]
        api = web_app.app.test_client()
        self.assertEqual(api.get("/api/status").status_code, 401)
        self.assertEqual(api.get("/api/status", headers={"Authorization": f"Bearer {token}"}).status_code, 200)
        self.assertEqual(api.get("/api/status", headers={"Authorization": f"bearer {token}"}).status_code, 200)
        self.assertEqual(api.get("/api/status", headers={"Authorization": f"Basic {token}"}).status_code, 401)
        self.assertEqual(api.get("/api/status", headers={"Authorization": "Bearer not.a.jwt"}).status_code, 401)
        self.assertEqual(api.get("/api/status", headers={"X-API-Key": "unit-test-secret-token"}).status_code, 401)
        # Flip one payload character: the signature no longer matches.
        pos, orig = 20, token[20]
        tampered = f"{token[:pos]}{'B' if orig == 'A' else 'A'}{token[pos + 1 :]}"
        self.assertEqual(api.get("/api/status", headers={"Authorization": f"Bearer {tampered}"}).status_code, 401)

    def test_cookie_is_marked_secure_behind_a_tls_proxy(self) -> None:
        resp = web_app.app.test_client().post(
            "/api/auth/login", json={"username": "admin", "password": admin_password()}, headers={"X-Forwarded-Proto": "https"}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("; Secure", resp.headers["Set-Cookie"])

    def test_logout_revokes_the_session(self) -> None:
        client = admin_client()
        token = client.post("/api/auth/login", json={"username": "admin", "password": admin_password(), "include_token": True}).get_json()["token"]
        self.assertEqual(client.post("/api/auth/logout").status_code, 200)
        self.assertEqual(client.get("/api/auth/me").status_code, 401)
        self.assertEqual(web_app.app.test_client().get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code, 401)

    def test_cross_origin_cookie_requests_are_rejected(self) -> None:
        client = admin_client()
        body = {"data": "SGk=", "steps": [{"op": "from_base64"}]}
        for headers in ({"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://127.0.0.1:8000"}, {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(client.post("/api/decode", json=body, headers=headers).status_code, 403, headers)
        self.assertEqual(client.post("/api/decode", json=body, headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"}).status_code, 200)
        self.assertEqual(client.post("/api/decode", json=body).status_code, 200)  # same-origin browser request
        self.assertEqual(client.post("/api/decode", json=body, headers={"Origin": "https://sa.internal", "X-Forwarded-Host": "sa.internal"}).status_code, 200)
        self.assertEqual(client.get("/api/auth/me", headers={"Origin": "https://evil.example"}).status_code, 200)  # safe methods
        # A foreign Origin never revokes the session either.
        self.assertEqual(client.post("/api/auth/logout", headers={"Origin": "https://evil.example"}).status_code, 403)
        self.assertEqual(client.get("/api/auth/me").status_code, 200)

    def test_login_is_rate_limited_over_http(self) -> None:
        client = web_app.app.test_client()
        for _ in range(5):
            self.assertEqual(client.post("/api/auth/login", json={"username": "admin", "password": "nope"}).status_code, 401)
        resp = client.post("/api/auth/login", json={"username": "admin", "password": admin_password()})
        self.assertEqual(resp.status_code, 429)
        self.assertGreater(int(resp.headers["Retry-After"]), 0)
        # Only JSON sign-in is understood: cross-site HTML forms never reach the credential store.
        self.assertEqual(client.post("/api/auth/login", data={"username": "admin", "password": "x"}).status_code, 400)
        self.assertEqual(client.post("/api/auth/login", json=["admin", "x"]).status_code, 400)

    def test_agent_endpoints_authenticate_without_a_jwt(self) -> None:
        anon = web_app.app.test_client()
        for path in ("/api/peers/reverse/poll", "/api/peers/reverse/result", "/api/peers/reverse/upload"):
            self.assertEqual(anon.post(path, json={"agent_id": "ghost", "enc": "AAAA"}).status_code, 401, path)
            self.assertEqual(anon.post(path).status_code, 401, path)
        self.assertEqual(anon.post("/api/peers/enroll", json={"token": "SA-0000-0000"}).status_code, 401)
        # The session cookie alone grants nothing on agent endpoints, and UI peer endpoints stay JWT-only.
        admin = admin_client()
        self.assertEqual(admin.post("/api/peers/reverse/poll", json={"agent_id": "ghost", "enc": "AAAA"}).status_code, 401)
        self.assertEqual(anon.post("/api/peers/enroll/token").status_code, 401)
        self.assertEqual(anon.get("/api/peers/reverse/agents").status_code, 401)
        # The legacy unauthenticated master-key bootstrap endpoint no longer exists.
        gone = admin.get("/api/peers/reverse/config")
        self.assertIn(gone.status_code, (404, 405))
        self.assertNotIn("key_hex", gone.get_data(as_text=True))

    def test_security_headers_and_csp_nonce(self) -> None:
        client = admin_client()
        page = client.get("/")
        csp = page.headers["Content-Security-Policy"]
        nonce = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", csp).group(1)
        html = page.get_data(as_text=True)
        self.assertEqual(html.count(f'nonce="{nonce}"'), 7)  # every script tag carries the per-response nonce
        self.assertNotIn("<script>", html)
        self.assertNotIn("unsafe-inline", csp.split(";")[1])  # script-src has no unsafe-inline
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertIn("form-action 'self'", csp)
        self.assertNotEqual(csp, client.get("/").headers["Content-Security-Policy"])  # nonce rotates per response
        self.assertEqual(page.headers["Cache-Control"], "no-store")

        health = client.get("/api/health")
        self.assertEqual(health.get_json(), {"status": "ok"})
        self.assertEqual(health.headers["Content-Security-Policy"], web_app._CSP_LOCKED_DOWN)
        self.assertEqual(health.headers["Cache-Control"], "no-store")
        for header, value in (
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "SAMEORIGIN"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ):
            self.assertEqual(health.headers.get(header), value, header)
        self.assertNotIn("Strict-Transport-Security", health.headers)
        tls = client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
        self.assertTrue(tls.headers.get("Strict-Transport-Security", "").startswith("max-age="))
        self.assertIn("default-src 'none'", client.get("/api/samples").headers["Content-Security-Policy"])


if __name__ == "__main__":
    unittest.main()
