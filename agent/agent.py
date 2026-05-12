"""
agent.py — Orchestrator for the SMB DLP+FIM agent.

Starts all modules as daemon threads in the correct order:
  1. logger          — logging infrastructure (implicit, imported by all)
  2. client_register — register/re-register with server
  3. policy_sync     — pull policy from server, write to cache
  4. alert_sender    — flush any queued alerts from previous run
  5. fim_monitor     — real-time + interval file integrity monitoring
  6. usb_monitor     — WMI USB device monitoring (Windows only)
  7. scanner         — scheduled PII content scanner
  8. heartbeat       — periodic health ping to server

Server URL is read from config/agent_config.json.
Edit that file once during deployment — no CLI args needed.

Usage:
    python agent.py
"""

import json
import os
import platform
import signal
import sys
import threading
import time

import psutil
import requests

from logger import get_logger
from alert_sender import flush_now, send_alert
from client_register import ensure_registered, get_client_id
from policy_sync import PolicySync, get_current_policy
from fim_monitor import FIMMonitor
from scanner import Scanner

log = get_logger(__name__)

_BASE              = os.path.dirname(__file__)
_POLICY_FILE       = os.path.join(_BASE, "config", "policy.json")
_AGENT_CONFIG_FILE = os.path.join(_BASE, "config", "agent_config.json")

AGENT_VERSION      = "1.1"
HEARTBEAT_INTERVAL = 60   # seconds


# ══════════════════════════════════════════════════════════════════════════════
# AGENT CONFIG
# ══════════════════════════════════════════════════════════════════════════════

def _load_agent_config() -> dict:
    """
    Load static agent configuration from config/agent_config.json.
    This file is edited once during deployment to point the agent at the server.
    It is NOT managed by policy_sync — it is the only place server_url lives.

    Fields:
        server_url    — base URL of the DLP server, e.g. http://192.168.1.100:5000
        agent_version — version string reported to server on registration
    """
    defaults = {
        "server_url":    "http://127.0.0.1:5000",
        "agent_version": AGENT_VERSION,
    }
    if not os.path.exists(_AGENT_CONFIG_FILE):
        log.warning(
            f"config/agent_config.json not found. "
            f"Creating with default server URL: {defaults['server_url']}. "
            f"Edit this file to point at your DLP server."
        )
        os.makedirs(os.path.dirname(_AGENT_CONFIG_FILE), exist_ok=True)
        with open(_AGENT_CONFIG_FILE, "w") as f:
            json.dump(defaults, f, indent=2)
        return defaults

    try:
        with open(_AGENT_CONFIG_FILE) as f:
            cfg = json.load(f)
        server_url = cfg.get("server_url", defaults["server_url"]).rstrip("/")
        cfg["server_url"] = server_url
        log.info(f"Agent config loaded. Server: {server_url}")
        return cfg
    except Exception as e:
        log.error(f"Failed to read agent_config.json: {e}. Using defaults.")
        return defaults


# ══════════════════════════════════════════════════════════════════════════════
# HEARTBEAT
# ══════════════════════════════════════════════════════════════════════════════

def _send_heartbeat(client_id: str, server_url: str):
    try:
        payload = {
            "client_id":     client_id,
            "cpu_percent":   psutil.cpu_percent(interval=1),
            "ram_percent":   psutil.virtual_memory().percent,
            "agent_version": AGENT_VERSION,
        }
        resp = requests.post(
            f"{server_url}/api/heartbeat",
            json=payload,
            timeout=8,
        )
        if resp.status_code == 200:
            log.debug(
                f"Heartbeat sent. CPU={payload['cpu_percent']}% "
                f"RAM={payload['ram_percent']}%"
            )
        else:
            log.warning(f"Heartbeat rejected: {resp.status_code}")
    except Exception as e:
        log.warning(f"Heartbeat failed: {e}")


def _heartbeat_loop(stop_event: threading.Event, client_id: str, server_url: str):
    while not stop_event.is_set():
        _send_heartbeat(client_id, server_url)
        stop_event.wait(timeout=HEARTBEAT_INTERVAL)


# ══════════════════════════════════════════════════════════════════════════════
# POLICY BOOTSTRAP
# ══════════════════════════════════════════════════════════════════════════════

def _bootstrap_policy(server_url: str, client_id: str):
    """
    On first run there is no cached policy.json yet.
    Fetch policy immediately so FIM/scanner have paths before starting.
    Also injects server_url into policy.json so all modules can read it.
    """
    existing = {}
    if os.path.exists(_POLICY_FILE):
        try:
            with open(_POLICY_FILE) as f:
                existing = json.load(f)
        except Exception:
            pass

    # Always keep server_url current in policy cache
    existing["server_url"] = server_url
    os.makedirs(os.path.dirname(_POLICY_FILE), exist_ok=True)
    with open(_POLICY_FILE, "w") as f:
        json.dump(existing, f, indent=2)

    # If we already have a full policy, no need to fetch
    if existing.get("fim_global_paths") is not None:
        log.info("Cached policy found and server_url updated.")
        return

    log.info("No cached policy — fetching from server before starting modules.")
    try:
        resp = requests.get(
            f"{server_url}/api/policy/{client_id}",
            timeout=10,
        )
        if resp.status_code == 200:
            pol = resp.json()
            pol.pop("_commands", None)
            pol["server_url"] = server_url
            with open(_POLICY_FILE, "w") as f:
                json.dump(pol, f, indent=2)
            log.info("Policy bootstrapped from server.")
        else:
            log.warning(
                f"Policy bootstrap failed ({resp.status_code}) — "
                f"modules will use empty defaults."
            )
    except Exception as e:
        log.warning(f"Policy bootstrap error: {e} — modules will use empty defaults.")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main():
    # ── Load agent config ─────────────────────────────────────────────────────
    agent_cfg  = _load_agent_config()
    server_url = agent_cfg["server_url"]

    log.info("=" * 60)
    log.info(f"  SMB DLP Agent v{AGENT_VERSION} starting")
    log.info(f"  Platform : {platform.system()} {platform.release()}")
    log.info(f"  Server   : {server_url}")
    log.info("=" * 60)

    # ── Register with server ──────────────────────────────────────────────────
    client_id = ensure_registered()

    # ── Bootstrap policy (inject server_url + fetch if first run) ────────────
    _bootstrap_policy(server_url, client_id)

    # ── Flush queued alerts from previous session ─────────────────────────────
    log.info("Flushing queued alerts from previous session...")
    flush_now()

    # ── Module instances ──────────────────────────────────────────────────────
    stop_event  = threading.Event()
    fim         = FIMMonitor()
    scanner     = Scanner()

    def on_policy_change(new_policy):
        log.info("Policy changed — modules will pick up new settings on next cycle.")

    def on_rescan():
        log.info("Remote rescan command received.")
        scanner.scan_now()

    def on_rehash():
        log.info("Remote rehash command received.")
        fim.rebuild_baseline()

    policy_sync = PolicySync(
        on_policy_change=on_policy_change,
        on_rescan=on_rescan,
        on_rehash=on_rehash,
    )

    usb_monitor = None
    if platform.system() == "Windows":
        from usb_monitor import USBMonitor
        usb_monitor = USBMonitor()

    # ── Start all modules ─────────────────────────────────────────────────────
    log.info("Starting all agent modules...")

    policy_sync.start()
    time.sleep(2)   # let first policy sync complete before FIM/scanner start

    fim.start()

    if usb_monitor:
        usb_monitor.start()

    scanner.start()

    hb_thread = threading.Thread(
        target=_heartbeat_loop,
        args=(stop_event, client_id, server_url),
        name="heartbeat",
        daemon=True,
    )
    hb_thread.start()

    log.info("All modules started. Agent is running. Press Ctrl+C to stop.")

    # ── Startup alert ─────────────────────────────────────────────────────────
    send_alert(
        alert_type="SYSTEM",
        severity="info",
        details={
            "event":   "agent_started",
            "version": AGENT_VERSION,
            "os":      f"{platform.system()} {platform.release()}",
        },
    )

    # ── Graceful shutdown ─────────────────────────────────────────────────────
    def _shutdown(signum=None, frame=None):
        log.info("Shutdown signal received. Stopping all modules...")
        stop_event.set()
        scanner.stop()
        fim.stop()
        if usb_monitor:
            usb_monitor.stop()
        policy_sync.stop()
        send_alert(
            alert_type="SYSTEM",
            severity="info",
            details={"event": "agent_stopped"},
        )
        log.info("Agent shutdown complete.")
        sys.exit(0)

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _shutdown()


if __name__ == "__main__":
    main()