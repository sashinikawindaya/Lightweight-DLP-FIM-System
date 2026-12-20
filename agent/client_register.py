import os
import json
import uuid
import socket
import platform
import psutil
import requests
import agent_auth
from agent_auth import client_headers, enrollment_headers, get_client_key, server_url, tls_verify
from datetime import datetime, timezone, timedelta

# ======================
# CONFIG
# ======================
DEFAULT_DATA = {
    "client_id": "",
    "last_update": "",
    "version": "1.1",
    "registered": False
}

# ======================
# CLIENT ID MANAGEMENT
# ======================
def _read_config():
    if not os.path.exists(agent_auth.CLIENT_FILE):
        os.makedirs(os.path.dirname(agent_auth.CLIENT_FILE), exist_ok=True)
        _write_config(dict(DEFAULT_DATA))
    with open(agent_auth.CLIENT_FILE, "r") as f:
        return json.load(f)

def _write_config(data):
    # Write to a temp file and swap it in, so a crash mid-write can't corrupt client.json
    tmp = agent_auth.CLIENT_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=4)
    os.replace(tmp, agent_auth.CLIENT_FILE)

def load_or_create_client_id():
    """Return (client_id, is_new). A new ID is saved right away so it never changes."""
    data = _read_config()

    # If client_id already set, return it
    if data.get("client_id"):
        return data["client_id"], False

    # Otherwise generate new client_id
    new_id = str(uuid.uuid4())
    data["client_id"] = new_id
    data["registered"] = False
    IST = timezone(timedelta(hours=5, minutes=30))
    data["last_update"] = datetime.now(IST).isoformat(timespec="seconds")

    # Write back but preserve version and other fields
    _write_config(data)

    return new_id, True

def is_registered():
    # Registered = the server confirmed it AND we hold this machine's own key.
    data = _read_config()
    return bool(data.get("registered")) and bool(data.get("client_key"))

def mark_registered(client_key=None):
    data = _read_config()
    data["registered"] = True
    if client_key:
        data["client_key"] = client_key
    _write_config(data)

def forget_client_key():
    # The server no longer accepts our key (e.g. an admin reset this client): drop it so we re-enroll.
    data = _read_config()
    data.pop("client_key", None)
    data["registered"] = False
    _write_config(data)

# ======================
# CLIENT VERSION MANAGEMENT
# ======================
def get_client_version():
    return _read_config().get("version") or DEFAULT_DATA["version"]

# ======================
# SYSTEM INFO COLLECTORS
# ======================
def get_hostname():
    return platform.node() or socket.gethostname()

def get_os():
    return platform.system()

def get_os_version():
    # Windows: build more precise string
    if platform.system() == "Windows":
        try:
            import winreg
            key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                product, _ = winreg.QueryValueEx(k, "ProductName")
                display_ver, _ = winreg.QueryValueEx(k, "DisplayVersion")
                build, _ = winreg.QueryValueEx(k, "CurrentBuild")
                try:
                    ubr, _ = winreg.QueryValueEx(k, "UBR")
                except FileNotFoundError:
                    ubr = None
            if product and build:
                if display_ver:
                    return f"{product} {display_ver} ({build}.{ubr})" if ubr else f"{product} {display_ver} ({build})"
                return f"{product} ({build}.{ubr})" if ubr else f"{product} ({build})"
        except Exception:
            pass
    # Fallback (cross-platform)
    return f"{platform.system()} {platform.release()} ({platform.version()})"

def get_ip():
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for ifname, ifaddrs in addrs.items():
            if not stats.get(ifname) or not stats[ifname].isup:
                continue
            for addr in ifaddrs:
                if getattr(addr, "family", None) == socket.AF_INET:
                    ip = addr.address
                    if ip and not ip.startswith(("127.", "0.0.0.0")):
                        return ip
    except Exception:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return None

# ======================
# API CALLS
# ======================
def register_client(client_id, hostname, os_name, os_version, ip, version):
    payload = {
        "client_id": client_id,
        "hostname": hostname,
        "os": os_name,
        "osVersion": os_version,
        "ip": ip,
        "version": version
    }
    """
    Update our details with our own key if we have one, otherwise enroll with the
    enrollment key and save the key the server issues. Returns True on success.
    """
    url = f"{server_url()}/client-register"

    def post(headers):
        return requests.post(url, json=payload, headers=headers, verify=tls_verify(), timeout=10)

    def error_code(resp):
        try:
            return (resp.json() or {}).get("error")
        except ValueError:
            return None

    try:
        if get_client_key():
            resp = post(client_headers())
            if resp.status_code == 200:
                print("[+] Client details updated on the server.")
                return True
            if error_code(resp) == "client_revoked":
                print("[!] This machine has been revoked by an administrator; it can't report alerts.")
                return False
            if error_code(resp) != "invalid_client_key":
                print(f"[!] Registration failed ({resp.status_code}): {resp.text}")
                return False
            # The server doesn't accept our key any more (an admin reset us): enroll again.
            print("[!] Server rejected this machine's key -> enrolling again.")
            forget_client_key()

        resp = post(enrollment_headers())
        if resp.status_code == 201:
            body = resp.json() or {}
            client_key = body.get("client_key")
            if not client_key:
                print("[!] Server did not issue a client key; registration incomplete.")
                return False
            mark_registered(client_key)
            # Never print the key itself: this output may end up in log files.
            print(f"[+] Enrolled with the server as {body.get('client', {}).get('client_id')}; key saved.")
            return True
        if error_code(resp) == "already_enrolled":
            print("[!] The server already has a key for this client ID. Ask an administrator to run "
                  f"'manage_clients.py reset {client_id}', then try again.")
        elif error_code(resp) == "client_revoked":
            print("[!] This machine has been revoked by an administrator; it can't report alerts.")
        else:
            print(f"[!] Registration failed ({resp.status_code}): {resp.text}")
    except Exception as e:
        print(f"[!] Error connecting to server: {e}")
    return False

def ensure_registered(force=False, verbose=False):
    """
    Register this machine unless the server already confirmed it.
    `force=True` contacts the server even if client.json says it is registered
    (used when the server rejects this machine's key).
    Returns (client_id, registered_ok).
    """
    client_id, _ = load_or_create_client_id()
    if is_registered() and not force:
        if verbose:
            print("[=] Already registered with the server -> nothing to do.")
        return client_id, True

    hostname = get_hostname()
    os_name = get_os()
    os_version = get_os_version()
    ip = get_ip()
    version = get_client_version()

    if verbose:
        print(f"Client ID   : {client_id}")
        print(f"Hostname    : {hostname}")
        print(f"OS          : {os_name}")
        print(f"OS Version  : {os_version}")
        print(f"IP Address  : {ip}")
        print(f"Client Version  : {version}")
        print("[+] Registering with server...")

    # register_client records success (and the key) only once the server has confirmed it;
    # otherwise the next run retries.
    ok = register_client(client_id, hostname, os_name, os_version, ip, version)
    if not ok:
        print("[!] Not registered yet; will try again on the next run or alert.")
    return client_id, ok

# ======================
# MAIN LOGIC
# ======================
def main():
    ensure_registered(verbose=True)

if __name__ == "__main__":
    main()
