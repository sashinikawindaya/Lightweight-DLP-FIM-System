"""
policy_sync.py — Policy synchronisation module for the SMB DLP agent.

Responsibilities:
  - GET /api/policy/<client_id> every sync_interval_seconds (default 120s)
  - Write merged policy to config/policy.json
  - Detect and act on remote commands (_commands.rescan_pending / rehash_pending)
  - Signal other modules when policy changes (via callback)
  - Use cached policy when server is unreachable

Usage (run as a thread in agent.py):
    from policy_sync import PolicySync
    sync = PolicySync(on_policy_change=callback, on_rescan=rescan_cb, on_rehash=rehash_cb)
    sync.start()           # starts background thread
    sync.stop()            # graceful shutdown
    sync.force_sync()      # immediate sync (e.g. on startup)
"""

import json
import os
import threading
import time

import requests

from logger import get_logger

log = get_logger(__name__)

# ── Paths ─────────────────────────────────────────────────────────────────────

_BASE        = os.path.dirname(__file__)
_CLIENT_FILE = os.path.join(_BASE, "config", "client.json")
_POLICY_FILE = os.path.join(_BASE, "config", "policy.json")

DEFAULT_SYNC_INTERVAL = 120   # seconds
# DEFAULT_SERVER_URL    = "http://144.91.108.73:55555"
DEFAULT_SERVER_URL    = "http://127.0.0.1:5000"


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_client_id() -> str:
    try:
        with open(_CLIENT_FILE) as f:
            return json.load(f).get("client_id", "unknown")
    except Exception:
        return "unknown"


def _load_cached_policy() -> dict:
    if os.path.exists(_POLICY_FILE):
        try:
            with open(_POLICY_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _save_policy(policy: dict):
    os.makedirs(os.path.dirname(_POLICY_FILE), exist_ok=True)
    with open(_POLICY_FILE, "w") as f:
        json.dump(policy, f, indent=2)


def get_current_policy() -> dict:
    """
    Read the locally cached policy.
    Other modules call this to get the latest policy without making network calls.
    """
    return _load_cached_policy()


# ══════════════════════════════════════════════════════════════════════════════
# POLICY SYNC CLASS
# ══════════════════════════════════════════════════════════════════════════════

class PolicySync:
    """
    Background thread that periodically fetches the merged policy from the server
    and writes it to config/policy.json.

    Callbacks:
        on_policy_change(new_policy)  — called when policy content changes
        on_rescan()                   — called when server sets rescan_pending flag
        on_rehash()                   — called when server sets rehash_pending flag
    """

    def __init__(
        self,
        on_policy_change=None,
        on_rescan=None,
        on_rehash=None,
    ):
        self._on_policy_change = on_policy_change
        self._on_rescan        = on_rescan
        self._on_rehash        = on_rehash

        self._stop_event  = threading.Event()
        self._thread      = threading.Thread(
            target=self._run, name="policy-sync", daemon=True
        )
        self._last_policy_hash = ""
        self._force_event = threading.Event()

    # ── Public ─────────────────────────────────────────────────────────────

    def start(self):
        log.info("PolicySync started.")
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        self._thread.join(timeout=5)
        log.info("PolicySync stopped.")

    def force_sync(self):
        """Trigger an immediate sync without waiting for the interval."""
        self._force_event.set()

    # ── Internal ───────────────────────────────────────────────────────────

    def _run(self):
        # Sync immediately on startup
        self._sync_once()

        while not self._stop_event.is_set():
            interval = self._get_interval()

            # Wait for interval OR a force_sync signal
            triggered = self._force_event.wait(timeout=interval)
            if triggered:
                self._force_event.clear()

            if not self._stop_event.is_set():
                self._sync_once()

    def _get_interval(self) -> int:
        pol = _load_cached_policy()
        return int(pol.get("sync_interval_seconds", DEFAULT_SYNC_INTERVAL))

    def _sync_once(self):
        client_id  = _get_client_id()
        server_url = _load_cached_policy().get("server_url", DEFAULT_SERVER_URL)

        try:
            resp = requests.get(
                f"{server_url}/api/policy/{client_id}",
                timeout=10,
            )

            if resp.status_code == 200:
                new_policy = resp.json()
                self._process_commands(new_policy.pop("_commands", {}))
                self._apply_policy(new_policy)
            elif resp.status_code == 404:
                log.warning("Server does not recognise this client — re-registration may be needed.")
            else:
                log.error(f"Policy fetch failed: {resp.status_code}")

        except requests.exceptions.ConnectionError:
            log.warning("Policy sync: server unreachable, using cached policy.")
        except requests.exceptions.Timeout:
            log.warning("Policy sync: request timed out.")
        except Exception as e:
            log.error(f"Policy sync error: {e}")

    def _apply_policy(self, policy: dict):
        """
        Save policy to disk. Fire on_policy_change callback if content changed.
        """
        import hashlib
        new_hash = hashlib.md5(json.dumps(policy, sort_keys=True).encode()).hexdigest()

        if new_hash != self._last_policy_hash:
            _save_policy(policy)
            self._last_policy_hash = new_hash
            log.info(f"Policy updated (version={policy.get('policy_version','?')})")

            if self._on_policy_change:
                try:
                    self._on_policy_change(policy)
                except Exception as e:
                    log.error(f"on_policy_change callback error: {e}")
        else:
            log.debug("Policy unchanged since last sync.")

    def _process_commands(self, commands: dict):
        """Handle remote commands piggybacked on the policy response."""
        if commands.get("rescan_pending"):
            log.info("Remote command received: rescan")
            if self._on_rescan:
                try:
                    threading.Thread(
                        target=self._on_rescan,
                        name="remote-rescan",
                        daemon=True,
                    ).start()
                except Exception as e:
                    log.error(f"on_rescan callback error: {e}")

        if commands.get("rehash_pending"):
            log.info("Remote command received: rehash FIM baseline")
            if self._on_rehash:
                try:
                    threading.Thread(
                        target=self._on_rehash,
                        name="remote-rehash",
                        daemon=True,
                    ).start()
                except Exception as e:
                    log.error(f"on_rehash callback error: {e}")


if __name__ == "__main__":
    def _on_change(p):
        print(f"[callback] Policy changed: {list(p.keys())}")

    sync = PolicySync(on_policy_change=_on_change)
    sync.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sync.stop()