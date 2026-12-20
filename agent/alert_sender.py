import requests
import uuid
from agent_auth import client_headers, get_client_key, server_url, tls_verify

def _post_alert(payload):
    try:
        return requests.post(f"{server_url()}/alert", json=payload, headers=client_headers(),
                             verify=tls_verify(), timeout=10)
    except Exception as e:
        print(f"[!] Error connecting to server: {e}")
        return None

def _error_code(resp):
    try:
        return (resp.json() or {}).get("error")
    except ValueError:
        return None

def send_alert(client_id, alert_type, file_path, severity, details):
    """Send one alert, signed with this machine's own key. Returns True if the server stored it."""
    from client_register import ensure_registered  # imported here to keep startup light

    # Not enrolled yet (no key of our own): enroll first.
    if not get_client_key():
        client_id, ok = ensure_registered()
        if not ok:
            print("[!] Not enrolled with the server; alert not delivered.")
            return False

    payload = {
        "alert_id" : str(uuid.uuid4()),
        "client_id" : client_id,
        "type" : alert_type,
        "file_path" : file_path,
        "severity" : severity,
        "details" : details
    }

    resp = _post_alert(payload)
    if resp is None:
        return False

    # Our key was rejected (e.g. the server lost its records, or an admin reset us):
    # enroll again, then send the same alert once more instead of losing it.
    if resp.status_code == 403 and _error_code(resp) == "invalid_client_key":
        print("[!] Server rejected this machine's key -> re-enrolling, then retrying the alert...")
        new_id, ok = ensure_registered(force=True)
        if not ok:
            print("[!] Re-enrollment failed; alert not delivered.")
            return False
        payload["client_id"] = new_id
        resp = _post_alert(payload)
        if resp is None:
            return False

    if resp.status_code == 403 and _error_code(resp) == "client_revoked":
        print("[!] This machine has been revoked by an administrator; alert not delivered.")
        return False

    if resp.status_code in (200, 201):
        print(f"[+] Alert sent successfully: {resp.json()}")
        return True
    print(f"[!] Alert sent failed ({resp.status_code}): {resp.text}")
    return False
