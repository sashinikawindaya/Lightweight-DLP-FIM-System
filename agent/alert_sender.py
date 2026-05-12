"""
alert_sender.py — Alert delivery module for the SMB DLP agent.

Responsibilities:
  - Build and sign alert payloads (SHA256 signature)
  - POST alerts to server via /api/alert
  - Queue failed alerts locally in queue/unsent_alerts.json
  - Retry queued alerts on next successful connection
  - Thread-safe queue access

Usage (from any agent module):
    from alert_sender import send_alert
    send_alert(
        alert_type="USB",
        severity="high",
        file_path="",
        details={"serial": "SN-UNKNOWN", "action": "blocked"}
    )

The client_id and server URL are loaded from config/client.json
and config/policy.json automatically.
"""

import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone

import requests

from logger import get_logger

log = get_logger(__name__)

# ── Paths ─────────────────────────────────────────────────────────────────────

_BASE        = os.path.dirname(__file__)
_CLIENT_FILE = os.path.join(_BASE, "config", "client.json")
_POLICY_FILE = os.path.join(_BASE, "config", "policy.json")
_QUEUE_FILE  = os.path.join(_BASE, "queue", "unsent_alerts.json")
_AGENT_CONFIG = os.path.join(_BASE, "config", "agent_config.json")

_queue_lock  = threading.Lock()

# ── Config helpers ────────────────────────────────────────────────────────────

def _get_client_id() -> str:
    try:
        with open(_CLIENT_FILE) as f:
            return json.load(f).get("client_id", "unknown")
    except Exception:
        return "unknown"


def _get_server_url() -> str:
    try:
        with open(_AGENT_CONFIG) as f:
            config = json.load(f)
            return config.get("server_url", "http://127.0.0.1:5000")
    except Exception:
        return "http://127.0.0.1:5000"


# ── Signature ─────────────────────────────────────────────────────────────────

def _sign(alert_id: str, client_id: str, timestamp: str, alert_type: str) -> str:
    """
    SHA256(alert_id + client_id + timestamp + type)
    Server uses the same formula to verify integrity.
    """
    raw = (alert_id + client_id + timestamp + alert_type).encode()
    return hashlib.sha256(raw).hexdigest()


# ── Queue management ──────────────────────────────────────────────────────────

def _load_queue() -> list:
    os.makedirs(os.path.dirname(_QUEUE_FILE), exist_ok=True)
    if not os.path.exists(_QUEUE_FILE):
        return []
    try:
        with open(_QUEUE_FILE) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def _save_queue(queue: list):
    os.makedirs(os.path.dirname(_QUEUE_FILE), exist_ok=True)
    with open(_QUEUE_FILE, "w") as f:
        json.dump(queue, f, indent=2)


def _enqueue(payload: dict):
    with _queue_lock:
        queue = _load_queue()
        queue.append(payload)
        _save_queue(queue)
    log.warning(f"Alert queued offline (queue size: {len(queue)}): {payload['type']} / {payload['severity']}")


def _dequeue_all() -> list:
    with _queue_lock:
        queue = _load_queue()
        _save_queue([])
    return queue


# ── HTTP delivery ─────────────────────────────────────────────────────────────

def _post(server_url: str, payload: dict, timeout: int = 10) -> bool:
    """POST a single alert payload. Returns True on success."""
    try:
        resp = requests.post(
            f"{server_url}/api/alert",
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=timeout,
        )
        if resp.status_code in (200, 201):
            return True
        log.error(f"Server rejected alert: {resp.status_code} {resp.text[:120]}")
        return False
    except requests.exceptions.ConnectionError:
        log.warning("Server unreachable — alert will be queued.")
        return False
    except requests.exceptions.Timeout:
        log.warning("Server timed out — alert will be queued.")
        return False
    except Exception as e:
        log.error(f"Unexpected error sending alert: {e}")
        return False


# ── Public API ────────────────────────────────────────────────────────────────

def send_alert(
    alert_type: str,
    severity: str,
    file_path: str = "",
    details: dict = None,
) -> bool:
    """
    Build, sign and send an alert to the server.
    If the server is unreachable, the alert is queued locally.
    Queued alerts are flushed automatically on the next successful send.

    Args:
        alert_type: "USB" | "FIM" | "SCAN" | "SYSTEM"
        severity:   "info" | "medium" | "high" | "critical"
        file_path:  Path of the affected file (empty for USB/system events)
        details:    Dict with event-specific data (serial, hash, pii_type, etc.)

    Returns:
        True if delivered immediately, False if queued.
    """
    client_id  = _get_client_id()
    server_url = _get_server_url()
    alert_id   = str(uuid.uuid4())
    timestamp  = datetime.now(timezone.utc).isoformat()

    payload = {
        "alert_id":  alert_id,
        "client_id": client_id,
        "type":      alert_type,
        "severity":  severity,
        "file_path": file_path or "",
        "timestamp": timestamp,
        "signature": _sign(alert_id, client_id, timestamp, alert_type),
        "details":   details or {},
    }

    # Try to flush any queued alerts first (piggyback on live connection)
    _flush_queue(server_url)

    # Send current alert
    if _post(server_url, payload):
        log.info(f"Alert sent: [{severity.upper()}] {alert_type} {file_path or ''}")
        return True

    # Server unreachable — queue it
    _enqueue(payload)
    return False


def _flush_queue(server_url: str):
    """
    Try to deliver all queued alerts.
    Called automatically before each new alert attempt.
    If any fail, they stay in the queue.
    """
    pending = _dequeue_all()
    if not pending:
        return

    log.info(f"Flushing {len(pending)} queued alerts...")
    failed = []
    for payload in pending:
        if not _post(server_url, payload):
            failed.append(payload)

    if failed:
        with _queue_lock:
            _save_queue(failed)
        log.warning(f"{len(failed)} queued alerts could not be delivered, re-queued.")
    else:
        log.info(f"All queued alerts flushed successfully.")


def flush_now():
    """
    Force flush queued alerts immediately.
    Called by agent.py on startup and on reconnect detection.
    """
    server_url = _get_server_url()
    _flush_queue(server_url)