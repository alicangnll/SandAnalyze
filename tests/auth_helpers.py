"""Shared helpers for HTTP-level tests that need an authenticated SandAnalyze session."""

from __future__ import annotations

import app as web_app

_ADMIN_PASSWORD: str | None = None


def admin_password() -> str:
    """Current bootstrap admin password, generating one if this process has none yet."""
    global _ADMIN_PASSWORD
    if _ADMIN_PASSWORD is None:
        _ADMIN_PASSWORD = web_app.auth.rotate_secrets()
    return _ADMIN_PASSWORD


def admin_client():
    """Return a test client signed in as the bootstrap admin account."""
    global _ADMIN_PASSWORD
    for _ in range(2):
        client = web_app.app.test_client()
        resp = client.post("/api/auth/login", json={"username": "admin", "password": admin_password()})
        if resp.status_code == 200:
            return client
        _ADMIN_PASSWORD = None  # bootstrap credentials were rotated; generate a fresh pair
    raise AssertionError("bootstrap admin sign-in failed")
