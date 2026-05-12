"""
client_register.py — Agent registration module for the SMB DLP agent.

Responsibilities:
  - Generate and persist a unique client UUID on first run
  - Collect device posture (hostname, OS, IP, version)
  - POST registration to /api/register on first boot
  - Re-register on every startup to update IP/OS info on the server
  - Load server URL from config/policy.json (or fallback default)

Usage:
    from client_register import ensure_registered, get_client_id
    ensure_registered()        # call once at agent startup
    cid = get_client_id()      # get the persistent UUID anywhere
"""

import json
import os
import platform
import socket
import uuid
from datetime import datetime, timezone

import psutil
import requests

from logger import get_logger

log = get_logger(__name__)

# ── Paths ─────────────────────────────────────────────────────────────────────

_BASE        = os.path.dirname(__file__)
_CLIENT_FILE = os.path.join(_BASE, "config", "client.json")
_POLICY_FILE = os.path.join(_BASE, "config", "policy.json")
_AGENT_CONFIG = os.path.join(_BASE, "config", "agent_config.json")

AGENT_VERSION = "1.1"


# ══════════════════════════════════════════════════════════════════════════════
# CLIENT ID — persistent UUID stored in config/client.json
# ══════════════════════════════════════════════════════════════════════════════

def get_client_id() -> str:
    """
    Return the persistent client UUID.
    Creates a new one if config/client.json doesn't exist yet.
    """
    os.makedirs(os.path.dirname(_CLIENT_FILE), exist_ok=True)

    if os.path.exists(_CLIENT_FILE):
        try:
            with open(_CLIENT_FILE) as f:
                data = json.load(f)
            cid = data.get("client_id", "")
            if cid:
                return cid
        except (json.JSONDecodeError, OSError):
            pass

    # Generate new UUID and persist
    cid = str(uuid.uuid4())
    _save_client_file(cid)
    log.info(f"New client UUID generated: {cid}")
    return cid


def _save_client_file(client_id: str):
    data = {
        "client_id":    client_id,
        "last_updated": datetime.now(timezone.utc).isoformat(),
        "version":      AGENT_VERSION,
    }
    os.makedirs(os.path.dirname(_CLIENT_FILE), exist_ok=True)
    with open(_CLIENT_FILE, "w") as f:
        json.dump(data, f, indent=2)


# ══════════════════════════════════════════════════════════════════════════════
# SYSTEM INFO
# ══════════════════════════════════════════════════════════════════════════════

def get_hostname() -> str:
    return platform.node() or socket.gethostname()


def get_os() -> str:
    return platform.system()  # "Windows" | "Linux" | "Darwin"


def get_os_version() -> str:
    if platform.system() == "Windows":
        try:
            import winreg
            key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                product, _      = winreg.QueryValueEx(k, "ProductName")
                display_ver, _  = winreg.QueryValueEx(k, "DisplayVersion")
                build, _        = winreg.QueryValueEx(k, "CurrentBuild")
                try:
                    ubr, _ = winreg.QueryValueEx(k, "UBR")
                except FileNotFoundError:
                    ubr = None
            if display_ver:
                return f"{product} {display_ver} ({build}.{ubr})" if ubr else f"{product} {display_ver} ({build})"
            return f"{product} ({build}.{ubr})" if ubr else f"{product} ({build})"
        except Exception:
            pass
    return f"{platform.system()} {platform.release()} ({platform.version()})"


def get_ip() -> str | None:
    """Return the first non-loopback IPv4 address on an active interface."""
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for ifname, ifaddrs in addrs.items():
            if not stats.get(ifname) or not stats[ifname].isup:
                continue
            for addr in ifaddrs:
                if getattr(addr, "family", None) == socket.AF_INET:
                    ip = addr.address
                    if ip and not ip.startswith(("127.", "169.254.", "0.0.0.0")):
                        return ip
    except Exception:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return None


# ══════════════════════════════════════════════════════════════════════════════
# SERVER URL
# ══════════════════════════════════════════════════════════════════════════════

def _get_server_url() -> str:
    try:
        with open(_AGENT_CONFIG) as f:
            return json.load(f).get("server_url", "http://127.0.0.1:5000")
    except Exception:
        return "http://127.0.0.1:5000"


# ══════════════════════════════════════════════════════════════════════════════
# REGISTRATION
# ══════════════════════════════════════════════════════════════════════════════

def _post_register(client_id: str, server_url: str) -> bool:
    """POST registration payload to /api/register."""
    payload = {
        "client_id": client_id,
        "hostname":  get_hostname(),
        "os":        get_os(),
        "osVersion": get_os_version(),
        "ip":        get_ip(),
        "version":   AGENT_VERSION,
    }
    try:
        resp = requests.post(
            f"{server_url}/api/register",
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=10,
        )
        if resp.status_code in (200, 201):
            data = resp.json()
            log.info(f"Registration successful: {data.get('status')} (id={client_id[:8]}…)")
            return True
        log.error(f"Registration failed: {resp.status_code} {resp.text[:120]}")
        return False
    except requests.exceptions.ConnectionError:
        log.warning("Cannot reach server for registration — will retry on next startup.")
        return False
    except Exception as e:
        log.error(f"Registration error: {e}")
        return False


def ensure_registered() -> str:
    """
    Called once at agent startup.
    Always re-registers to keep server-side IP/OS info current.
    Returns the client_id.
    """
    client_id  = get_client_id()
    server_url = _get_server_url()

    log.info(f"Registering with server {server_url} (id={client_id[:8]}…)")
    log.info(f"Hostname: {get_hostname()} | OS: {get_os_version()} | IP: {get_ip()}")

    _post_register(client_id, server_url)
    return client_id


if __name__ == "__main__":
    cid = ensure_registered()
    print(f"\nClient ID: {cid}")