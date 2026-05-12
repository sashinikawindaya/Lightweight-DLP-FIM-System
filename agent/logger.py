"""
logger.py — Structured rotating logger for the SMB DLP agent.

All agent modules import get_logger() and use it instead of print().
Writes to: logs/agent.log  (rotating, max 5MB, keeps 5 backups)
Also streams to stdout so you can see live output when running manually.

Usage:
    from logger import get_logger
    log = get_logger(__name__)
    log.info("Policy synced")
    log.warning("USB device not in allowlist: SN-XYZ")
    log.error("Failed to connect to server", exc_info=True)
"""

import logging
import os
from logging.handlers import RotatingFileHandler

# ── Config ────────────────────────────────────────────────────────────────────

LOG_DIR  = os.path.join(os.path.dirname(__file__), "logs")
LOG_FILE = os.path.join(LOG_DIR, "agent.log")
MAX_BYTES   = 5 * 1024 * 1024   # 5 MB per file
BACKUP_COUNT = 5                 # keep 5 rotated files

FORMAT = "%(asctime)s [%(levelname)-8s] %(name)-20s %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_initialised = False


def _setup():
    global _initialised
    if _initialised:
        return

    os.makedirs(LOG_DIR, exist_ok=True)

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)

    # Rotating file handler
    fh = RotatingFileHandler(
        LOG_FILE,
        maxBytes=MAX_BYTES,
        backupCount=BACKUP_COUNT,
        encoding="utf-8",
    )
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(FORMAT, datefmt=DATE_FORMAT))

    # Console handler (INFO and above only — keeps terminal readable)
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    ch.setFormatter(logging.Formatter(FORMAT, datefmt=DATE_FORMAT))

    root.addHandler(fh)
    root.addHandler(ch)

    _initialised = True


def get_logger(name: str) -> logging.Logger:
    """
    Return a named logger. Call once per module at the top:
        log = get_logger(__name__)
    """
    _setup()
    return logging.getLogger(name)