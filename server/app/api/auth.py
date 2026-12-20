"""
API key checks.

Two shared keys, read from environment variables when the API starts:

    DLP_AGENT_API_KEY      the ENROLLMENT key: lets a new agent sign up once
                           (POST /client-register) and receive its own key
    DLP_DASHBOARD_API_KEY  used by the dashboard (read alerts/clients, check logins)

Plus one key PER AGENT, issued at enrollment. The server stores only its SHA-256
hash. Every alert must be sent with the agent's own key, and the alert is
recorded under the client that owns that key, so one agent can't send alerts as
another, and a single agent can be revoked without touching the others.

Callers send a key as:  Authorization: Bearer <key>
If a shared key is not set, its endpoints refuse every request (fail closed).
"""
import hashlib
import hmac
import os
import secrets
from functools import wraps

from flask import g, request

import db

CLIENT_KEY_PREFIX = "dlpc_"

MIN_KEY_LENGTH = 32

_ENV_NAMES = {
    "agent": "DLP_AGENT_API_KEY",
    "dashboard": "DLP_DASHBOARD_API_KEY",
}

def _load_keys():
    keys = {}
    for role, env_name in _ENV_NAMES.items():
        value = os.environ.get(env_name, "").strip()
        if not value:
            print(f"[!] {env_name} is not set: {role} endpoints will refuse all requests.")
            continue
        if len(value) < MIN_KEY_LENGTH:
            raise RuntimeError(f"{env_name} is too short; use at least {MIN_KEY_LENGTH} random characters.")
        keys[role] = value
    if keys.get("agent") and keys.get("agent") == keys.get("dashboard"):
        raise RuntimeError("DLP_AGENT_API_KEY and DLP_DASHBOARD_API_KEY must be different.")
    return keys

API_KEYS = _load_keys()

def presented_key():
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return token.strip()

def require_api_key(role):
    """Decorator for a Resource method: only callers holding the `role` key get through."""
    if role not in _ENV_NAMES:
        raise ValueError(f"unknown API key role: {role}")

    def decorator(method):
        @wraps(method)
        def wrapped(*args, **kwargs):
            expected = API_KEYS.get(role)
            if not expected:
                return {"message": f"API not configured: {_ENV_NAMES[role]} is not set on the server"}, 503
            # 403 (not 401) so callers can tell "bad API key" apart from "bad user password".
            if not hmac.compare_digest(presented_key().encode(), expected.encode()):
                return {"message": "Missing or invalid API key"}, 403
            return method(*args, **kwargs)
        return wrapped
    return decorator

# ======================
# PER-AGENT KEYS
# ======================
def new_client_key():
    """A fresh random agent key (256 bits). Shown to the agent once; only its hash is kept."""
    return CLIENT_KEY_PREFIX + secrets.token_urlsafe(32)

def hash_client_key(key):
    # The key is long and random, so a fast hash is enough (no password-style stretching needed).
    return hashlib.sha256(key.encode()).hexdigest()

def is_enrollment_key(key):
    expected = API_KEYS.get("agent")
    return bool(expected) and hmac.compare_digest(key.encode(), expected.encode())

def require_client_key(method):
    """Resource-method decorator: caller must present a valid, non-revoked agent key.
    The owning client is put in flask.g.client."""
    @wraps(method)
    def wrapped(*args, **kwargs):
        key = presented_key()
        client = db.client_get_by_key_hash(hash_client_key(key)) if key.startswith(CLIENT_KEY_PREFIX) else None
        if client is None:
            return {"message": "Missing or invalid client key", "error": "invalid_client_key"}, 403
        if client["revoked"]:
            return {"message": "This client has been revoked", "error": "client_revoked"}, 403
        g.client = client
        return method(*args, **kwargs)
    return wrapped
