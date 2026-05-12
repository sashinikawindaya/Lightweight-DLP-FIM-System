"""
auth.py — Authentication and authorisation for the SMB DLP server.

Covers:
  - bcrypt password verification
  - JWT token issue and verify
  - TOTP (pyotp) MFA validation
  - login_required and role_required decorators for API routes
  - session_required decorator for dashboard HTML routes
"""

import json
import os
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import jwt
import pyotp
from flask import g, jsonify, redirect, request, session, url_for

# ── Config ────────────────────────────────────────────────────────────────────

_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config", "server.json")
with open(_CONFIG_PATH) as _f:
    _CFG = json.load(_f)

JWT_SECRET  = os.getenv("JWT_SECRET", _CFG.get("jwt_secret", "change-me"))
JWT_EXPIRY  = int(_CFG.get("jwt_expiry_hours", 8))
ALGORITHM   = "HS256"


# ══════════════════════════════════════════════════════════════════════════════
# PASSWORD
# ══════════════════════════════════════════════════════════════════════════════

def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode(), hashed.encode())
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
# JWT
# ══════════════════════════════════════════════════════════════════════════════

def issue_token(user_id: str, username: str, role: str) -> str:
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRY),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=ALGORITHM)


def verify_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def _extract_token_from_request() -> str | None:
    """Pull Bearer token from Authorization header or X-Auth-Token."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return request.headers.get("X-Auth-Token")


# ══════════════════════════════════════════════════════════════════════════════
# TOTP / MFA
# ══════════════════════════════════════════════════════════════════════════════

def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str, issuer: str = "SMB-DLP") -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name=issuer
    )


def verify_totp(secret: str, code: str) -> bool:
    try:
        return pyotp.TOTP(secret).verify(code, valid_window=1)
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
# API DECORATORS  (for REST endpoints — return JSON on failure)
# ══════════════════════════════════════════════════════════════════════════════

def login_required(f):
    """
    Decorator for REST API routes.
    Validates JWT in Authorization header.
    Sets g.user_id, g.username, g.role on success.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        token = _extract_token_from_request()
        if not token:
            return jsonify({"error": "Missing auth token"}), 401

        payload = verify_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401

        g.user_id  = payload["sub"]
        g.username = payload["username"]
        g.role     = payload["role"]
        return f(*args, **kwargs)
    return decorated


def role_required(*roles):
    """
    Decorator for REST API routes requiring specific roles.
    Must be applied AFTER @login_required.
    Usage: @role_required("admin") or @role_required("admin", "analyst")
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not hasattr(g, "role"):
                return jsonify({"error": "Not authenticated"}), 401
            if g.role not in roles:
                return jsonify({"error": "Insufficient permissions"}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD DECORATORS  (for HTML routes — redirect on failure)
# ══════════════════════════════════════════════════════════════════════════════

def session_required(f):
    """
    Decorator for dashboard HTML routes.
    Checks Flask session["user_id"]. Redirects to login on failure.
    Sets g.user_id, g.username, g.role from session.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("dashboard.login"))
        g.user_id  = session["user_id"]
        g.username = session["username"]
        g.role     = session["role"]
        return f(*args, **kwargs)
    return decorated


def dashboard_role_required(*roles):
    """
    Decorator for dashboard HTML routes requiring specific roles.
    Must be applied AFTER @session_required.
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not hasattr(g, "role"):
                return redirect(url_for("dashboard.login"))
            if g.role not in roles:
                return "Access denied — insufficient permissions.", 403
            return f(*args, **kwargs)
        return decorated
    return decorator