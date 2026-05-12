"""
fim_monitor.py — File Integrity Monitoring module for the SMB DLP agent.

Two-layer detection:
  1. Real-time: watchdog FileSystemEventHandler fires instantly on any
     create / modify / delete / rename event.
  2. Periodic: full rehash every fim_interval_seconds (default 300s)
     catches changes watchdog may have missed (e.g. network drives,
     permission-denied events, agent downtime).

Paths monitored:
  - fim_global_paths  from policy (all agents, set by admin globally)
  - fim_custom_paths  from policy (this agent only, set per-agent)

Baseline stored in: config/fim_baseline.json
  { "C:\\path\\to\\file": "sha256hex", ... }

Usage (run as a thread in agent.py):
    from fim_monitor import FIMMonitor
    fim = FIMMonitor()
    fim.start()
    fim.rebuild_baseline()   # called by agent.py on remote rehash command
    fim.stop()
"""

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from logger import get_logger
from alert_sender import send_alert
from policy_sync import get_current_policy

log = get_logger(__name__)

_BASE          = os.path.dirname(__file__)
_BASELINE_FILE = os.path.join(_BASE, "config", "fim_baseline.json")
_BASELINE_LOCK = threading.Lock()

DEFAULT_INTERVAL = 300   # seconds between full rehash cycles

# ── Watchdog import (optional — degrades gracefully if not installed) ──────────
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    log.warning("watchdog not installed — real-time FIM disabled. Run: pip install watchdog")


# ══════════════════════════════════════════════════════════════════════════════
# HASHING
# ══════════════════════════════════════════════════════════════════════════════

def _hash_file(path: str) -> str | None:
    """SHA256 of a file. Returns None on permission error or missing file."""
    sha = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                sha.update(chunk)
        return sha.hexdigest()
    except (FileNotFoundError, PermissionError, OSError):
        return None


def _hash_paths(paths: list[str]) -> dict[str, str]:
    """
    Hash all files under the given paths.
    Paths can be individual files or directories (walked recursively).
    """
    result = {}
    for p in paths:
        if not os.path.exists(p):
            log.debug(f"FIM path does not exist, skipping: {p}")
            continue
        if os.path.isfile(p):
            h = _hash_file(p)
            if h:
                result[p] = h
        elif os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    h = _hash_file(fpath)
                    if h:
                        result[fpath] = h
    return result


# ══════════════════════════════════════════════════════════════════════════════
# BASELINE
# ══════════════════════════════════════════════════════════════════════════════

def _load_baseline() -> dict[str, str]:
    if not os.path.exists(_BASELINE_FILE):
        return {}
    try:
        with open(_BASELINE_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_baseline(data: dict[str, str]):
    os.makedirs(os.path.dirname(_BASELINE_FILE), exist_ok=True)
    with _BASELINE_LOCK:
        with open(_BASELINE_FILE, "w") as f:
            json.dump(data, f, indent=2)


# ══════════════════════════════════════════════════════════════════════════════
# CHANGE DETECTION & ALERTING
# ══════════════════════════════════════════════════════════════════════════════

def _compare_and_alert(old: dict, new: dict):
    """
    Diff old vs new hash maps and send alerts for any changes.
    Updates baseline with new state.
    """
    changes = []

    for path, h in new.items():
        if path not in old:
            changes.append((path, "CREATED", h))
        elif old[path] != h:
            changes.append((path, "MODIFIED", h))

    for path in old:
        if path not in new:
            changes.append((path, "DELETED", None))

    for path, event, new_hash in changes:
        severity = "critical" if event == "MODIFIED" else "high"
        log.warning(f"FIM {event}: {path}")
        send_alert(
            alert_type="FIM",
            severity=severity,
            file_path=path,
            details={
                "event":    event,
                "old_hash": old.get(path, ""),
                "new_hash": new_hash or "",
            },
        )

    if changes:
        _save_baseline(new)

    return len(changes)


def _get_monitored_paths() -> list[str]:
    pol = get_current_policy()
    global_paths = pol.get("fim_global_paths", [])
    custom_paths = pol.get("fim_custom_paths", [])
    return list(dict.fromkeys(global_paths + custom_paths))   # dedup, preserve order


# ══════════════════════════════════════════════════════════════════════════════
# REAL-TIME WATCHDOG HANDLER
# ══════════════════════════════════════════════════════════════════════════════

if WATCHDOG_AVAILABLE:
    class _FIMEventHandler(FileSystemEventHandler):
        """
        Watchdog event handler. Fires on any filesystem event under
        a monitored path and immediately checks the affected file.
        """
        def __init__(self, get_baseline_fn, save_baseline_fn):
            super().__init__()
            self._get_baseline  = get_baseline_fn
            self._save_baseline = save_baseline_fn
            self._debounce: dict[str, float] = {}
            self._debounce_lock = threading.Lock()
            self._DEBOUNCE_S = 0.5   # ignore duplicate events within 500ms

        def _should_process(self, path: str) -> bool:
            now = time.time()
            with self._debounce_lock:
                last = self._debounce.get(path, 0)
                if now - last < self._DEBOUNCE_S:
                    return False
                self._debounce[path] = now
            return True

        def on_modified(self, event):
            if not event.is_directory and self._should_process(event.src_path):
                self._check_file(event.src_path, "MODIFIED")

        def on_created(self, event):
            if not event.is_directory and self._should_process(event.src_path):
                self._check_file(event.src_path, "CREATED")

        def on_deleted(self, event):
            if not event.is_directory and self._should_process(event.src_path):
                baseline = self._get_baseline()
                if event.src_path in baseline:
                    log.warning(f"FIM DELETED: {event.src_path}")
                    send_alert(
                        alert_type="FIM",
                        severity="high",
                        file_path=event.src_path,
                        details={
                            "event":    "DELETED",
                            "old_hash": baseline.get(event.src_path, ""),
                            "new_hash": "",
                        },
                    )
                    new_baseline = dict(baseline)
                    del new_baseline[event.src_path]
                    self._save_baseline(new_baseline)

        def on_moved(self, event):
            if not event.is_directory:
                baseline = self._get_baseline()
                if event.src_path in baseline:
                    log.warning(f"FIM RENAMED: {event.src_path} → {event.dest_path}")
                    send_alert(
                        alert_type="FIM",
                        severity="high",
                        file_path=event.src_path,
                        details={
                            "event":     "RENAMED",
                            "old_path":  event.src_path,
                            "new_path":  event.dest_path,
                            "old_hash":  baseline.get(event.src_path, ""),
                        },
                    )

        def _check_file(self, path: str, event_type: str):
            new_hash = _hash_file(path)
            if new_hash is None:
                return

            baseline = self._get_baseline()
            old_hash = baseline.get(path)

            if old_hash is None:
                # New file appeared in a monitored directory
                severity = "high"
            elif old_hash == new_hash:
                return   # timestamp touched but content unchanged
            else:
                severity = "critical"

            log.warning(f"FIM {event_type}: {path}")
            send_alert(
                alert_type="FIM",
                severity=severity,
                file_path=path,
                details={
                    "event":    event_type,
                    "old_hash": old_hash or "",
                    "new_hash": new_hash,
                },
            )

            new_baseline = dict(baseline)
            new_baseline[path] = new_hash
            self._save_baseline(new_baseline)


# ══════════════════════════════════════════════════════════════════════════════
# FIM MONITOR CLASS
# ══════════════════════════════════════════════════════════════════════════════

class FIMMonitor:
    """
    Combines real-time watchdog monitoring with periodic full rehash.
    Both layers run in background threads managed by this class.
    """

    def __init__(self):
        self._stop_event   = threading.Event()
        self._interval_thread = threading.Thread(
            target=self._interval_loop, name="fim-interval", daemon=True
        )
        self._observer = None
        self._baseline_cache: dict = {}

    # ── Public ──────────────────────────────────────────────────────────────

    def start(self):
        log.info("FIMMonitor starting.")

        # Load or build initial baseline
        self._baseline_cache = _load_baseline()
        if not self._baseline_cache:
            log.info("No baseline found — building initial baseline now.")
            self.rebuild_baseline()
        else:
            log.info(f"Baseline loaded: {len(self._baseline_cache)} files tracked.")

        # Start real-time watchdog
        self._start_watchdog()

        # Start periodic interval thread
        self._interval_thread.start()

        log.info("FIMMonitor started.")

    def stop(self):
        self._stop_event.set()
        if self._observer:
            self._observer.stop()
            self._observer.join()
        self._interval_thread.join(timeout=5)
        log.info("FIMMonitor stopped.")

    def rebuild_baseline(self):
        """
        Rebuild hash baseline from scratch.
        Called on first start and on remote rehash command from dashboard.
        """
        paths = _get_monitored_paths()
        if not paths:
            log.warning("FIM: No paths configured. Add paths in the policy.")
            return

        log.info(f"Building FIM baseline for {len(paths)} path(s)...")
        new_baseline = _hash_paths(paths)
        _save_baseline(new_baseline)
        with _BASELINE_LOCK:
            self._baseline_cache = new_baseline
        log.info(f"FIM baseline built: {len(new_baseline)} files hashed.")

    # ── Watchdog ────────────────────────────────────────────────────────────

    def _start_watchdog(self):
        if not WATCHDOG_AVAILABLE:
            log.warning("FIM real-time monitoring unavailable (watchdog not installed).")
            return

        paths = _get_monitored_paths()
        if not paths:
            return

        handler = _FIMEventHandler(
            get_baseline_fn=self._get_baseline,
            save_baseline_fn=self._set_baseline,
        )
        self._observer = Observer()

        watched = set()
        for p in paths:
            watch_dir = p if os.path.isdir(p) else os.path.dirname(p)
            if watch_dir and watch_dir not in watched and os.path.exists(watch_dir):
                self._observer.schedule(handler, watch_dir, recursive=True)
                watched.add(watch_dir)
                log.info(f"FIM watchdog watching: {watch_dir}")

        self._observer.start()
        log.info(f"FIM watchdog started on {len(watched)} director(y/ies).")

    def _get_baseline(self) -> dict:
        with _BASELINE_LOCK:
            return dict(self._baseline_cache)

    def _set_baseline(self, baseline: dict):
        with _BASELINE_LOCK:
            self._baseline_cache = baseline
        _save_baseline(baseline)

    # ── Periodic rehash loop ─────────────────────────────────────────────────

    def _interval_loop(self):
        """Full rehash every fim_interval_seconds to catch any missed changes."""
        while not self._stop_event.is_set():
            pol = get_current_policy()
            interval = int(pol.get("fim_interval_seconds", DEFAULT_INTERVAL))
            self._stop_event.wait(timeout=interval)

            if self._stop_event.is_set():
                break

            log.debug("FIM: running periodic full rehash.")
            paths = _get_monitored_paths()
            if not paths:
                continue

            current = _hash_paths(paths)
            baseline = self._get_baseline()
            n = _compare_and_alert(baseline, current)
            if n == 0:
                log.debug(f"FIM periodic check: no changes ({len(current)} files).")
            else:
                log.info(f"FIM periodic check: {n} change(s) detected.")
            self._set_baseline(current)


if __name__ == "__main__":
    fim = FIMMonitor()
    fim.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        fim.stop()