import os

import requests

API_BASE = os.environ.get("DLP_API_URL", "https://127.0.0.1:5001").rstrip("/")
API_URL = f"{API_BASE}/login"

if not API_BASE.lower().startswith("https://"):
    raise RuntimeError(f"DLP_API_URL must start with https:// (got {API_BASE}); "
                       "the dashboard sends its API key and users' passwords to it.")

# Which certificate authority to trust for the API: DLP_CA_CERT, else server/certs/ca.crt
# (made by make_certs.py), else the system's trusted CAs (for a publicly issued certificate).
_default_ca = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "certs", "ca.crt")
API_VERIFY = os.environ.get("DLP_CA_CERT") or (os.path.normpath(_default_ca) if os.path.isfile(_default_ca) else True)

def api_headers():
    """Headers for every dashboard -> API call, including the dashboard API key."""
    headers = {"Content-Type": "application/json"}
    key = os.environ.get("DLP_DASHBOARD_API_KEY", "").strip()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return headers

def loginUser(payload):
    """
    Ask the API to check a username/password.
    Returns {"status": "true", "user": {...}} on success, otherwise
    {"status": "false", "error": "invalid_credentials" | "api_key_rejected" |
                                 "api_not_configured" | "server_unreachable" | ...}.
    """
    try:
        resp = requests.post(API_URL, json=payload, headers=api_headers(), verify=API_VERIFY, timeout=10)
    except requests.exceptions.RequestException as e:
        return {"status": "false", "error": "server_unreachable", "detail": str(e)}

    if resp.status_code in (400, 401):
        return {"status": "false", "error": "invalid_credentials"}
    if resp.status_code == 403:
        return {"status": "false", "error": "api_key_rejected"}
    if resp.status_code == 503:
        return {"status": "false", "error": "api_not_configured"}
    if resp.status_code != 200:
        return {"status": "false", "error": f"server_error_{resp.status_code}"}

    try:
        data = resp.json()
    except ValueError:
        return {"status": "false", "error": "non_json_response"}

    if str(data.get("status", "")).strip().lower() != "true":
        return {"status": "false", "error": "invalid_credentials"}

    return {"status": "true", "user": data.get("user") or {"username": payload.get("username")}}
