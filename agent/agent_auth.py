"""
The agent's two keys:

  enrollment key  shared; only used to sign this machine up the first time.
                  From the DLP_AGENT_API_KEY environment variable, or "api_key"
                  in config/client.json.
  client key      this machine's own key, issued by the server at enrollment and
                  saved as "client_key" in config/client.json. Used for everything else.
"""
import json
import os

CONFIG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config")
CLIENT_FILE = os.path.join(CONFIG_DIR, "client.json")
DEFAULT_SERVER_URL = "https://127.0.0.1:5001"

def server_url():
    """
    The API address: DLP_SERVER_URL, else "server_url" in client.json, else the default.
    Only https:// is allowed: this machine's key and its alerts must never travel unencrypted.
    """
    url = (os.environ.get("DLP_SERVER_URL", "").strip() or (_config().get("server_url") or "").strip()
           or DEFAULT_SERVER_URL).rstrip("/")
    if not url.lower().startswith("https://"):
        raise RuntimeError(f"Server URL must start with https:// (got {url}).")
    return url

def tls_verify():
    """
    Which certificate authority to trust for the server: DLP_CA_CERT, else "ca_cert" in
    client.json, else config/ca.crt (copied from the server's certs/ca.crt), else the
    system's trusted CAs (for a publicly issued certificate). Never disables checking.
    """
    path = os.environ.get("DLP_CA_CERT", "").strip() or (_config().get("ca_cert") or "").strip()
    if path:
        if not os.path.isabs(path):
            path = os.path.join(CONFIG_DIR, path)
        if not os.path.isfile(path):
            raise RuntimeError(f"CA certificate not found: {path}")
        return path
    default = os.path.join(CONFIG_DIR, "ca.crt")
    return default if os.path.isfile(default) else True

def _config():
    try:
        with open(CLIENT_FILE, "r") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def get_enrollment_key():
    return os.environ.get("DLP_AGENT_API_KEY", "").strip() or (_config().get("api_key") or "").strip()

def get_client_key():
    return (_config().get("client_key") or "").strip()

def _headers(key):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return headers

def client_headers():
    """Headers carrying this machine's own key (empty if it isn't enrolled yet)."""
    return _headers(get_client_key())

def enrollment_headers():
    """Headers carrying the shared enrollment key. Warns once if none is configured."""
    key = get_enrollment_key()
    if not key and not getattr(enrollment_headers, "_warned", False):
        print("[!] No enrollment key: set DLP_AGENT_API_KEY or add \"api_key\" to config/client.json. "
              "This machine can't enroll with the server without it.")
        enrollment_headers._warned = True
    return _headers(key)
