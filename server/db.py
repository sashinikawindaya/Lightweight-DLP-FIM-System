"""
db.py — Database layer for SMB DLP+FIM Server
ORM: SQLAlchemy (core + session)
Dev:  SQLite   → set DATABASE_URL=sqlite:///dlp.db
Prod: PostgreSQL → set DATABASE_URL=postgresql://user:pass@host/dlp

All models defined here. Import `get_session` in api.py and auth.py.
"""

import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey,
    Integer, String, Text, create_engine, event, text
)
from sqlalchemy.orm import DeclarativeBase, relationship, sessionmaker

# ── Connection ────────────────────────────────────────────────────────────────

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///dlp.db")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
    echo=False,
)

# Enable WAL mode for SQLite so reads don't block writes
@event.listens_for(engine, "connect")
def set_sqlite_pragma(conn, _):
    if DATABASE_URL.startswith("sqlite"):
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_session():
    """Dependency: yields a DB session, rolls back on error, always closes."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# ── Base ──────────────────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # store as UTC naive


# ══════════════════════════════════════════════════════════════════════════════
# MODELS
# ══════════════════════════════════════════════════════════════════════════════

class Client(Base):
    """
    Registered endpoint agent.
    Created on first POST /register from the agent.
    """
    __tablename__ = "clients"

    id          = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    hostname    = Column(String(255), nullable=False)
    os_type     = Column(String(50))           # "Windows" | "Linux" | "macOS"
    os_version  = Column(String(100))
    ip_address  = Column(String(45))           # supports IPv6
    agent_version = Column(String(20), default="1.0")
    registered_at = Column(DateTime, default=utcnow)
    last_seen   = Column(DateTime, default=utcnow)
    is_online   = Column(Boolean, default=False)

    # Health metrics (updated via heartbeat)
    cpu_percent = Column(Float)
    ram_percent = Column(Float)

    # Pending remote commands (set by dashboard, cleared by agent)
    rescan_pending  = Column(Boolean, default=False)
    rehash_pending  = Column(Boolean, default=False)

    # Relationships
    alerts      = relationship("Alert",   back_populates="client", cascade="all, delete-orphan")
    policy      = relationship("Policy",  back_populates="client", uselist=False, cascade="all, delete-orphan")
    heartbeats  = relationship("Heartbeat", back_populates="client", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "hostname": self.hostname,
            "os_type": self.os_type,
            "os_version": self.os_version,
            "ip_address": self.ip_address,
            "agent_version": self.agent_version,
            "registered_at": self.registered_at.isoformat() if self.registered_at else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "is_online": self.is_online,
            "cpu_percent": self.cpu_percent,
            "ram_percent": self.ram_percent,
            "rescan_pending": self.rescan_pending,
            "rehash_pending": self.rehash_pending,
        }


class Policy(Base):
    """
    Policy assigned to a specific agent.
    The server merges global defaults + per-agent overrides before serving.
    Stored as JSON in the `content` column.
    """
    __tablename__ = "policies"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    client_id   = Column(String(36), ForeignKey("clients.id"), nullable=False, unique=True)
    version     = Column(String(20), default="1.0")
    content     = Column(Text, nullable=False)  # JSON string
    updated_at  = Column(DateTime, default=utcnow, onupdate=utcnow)
    updated_by  = Column(String(36), ForeignKey("users.id"), nullable=True)

    client  = relationship("Client", back_populates="policy")
    updater = relationship("User", foreign_keys=[updated_by])

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "client_id": self.client_id,
            "version": self.version,
            "content": json.loads(self.content),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class GlobalPolicy(Base):
    """
    Global policy defaults that apply to ALL agents.
    Admins edit this from the dashboard.
    Always exactly one row (id=1).
    """
    __tablename__ = "global_policy"

    id          = Column(Integer, primary_key=True, default=1)
    content     = Column(Text, nullable=False)  # JSON string
    updated_at  = Column(DateTime, default=utcnow, onupdate=utcnow)
    updated_by  = Column(String(36), ForeignKey("users.id"), nullable=True)

    updater = relationship("User", foreign_keys=[updated_by])


class Alert(Base):
    """
    Security event sent from an agent via POST /alert.
    Types: USB | FIM | SCAN | HEARTBEAT | SYSTEM
    """
    __tablename__ = "alerts"

    id          = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    client_id   = Column(String(36), ForeignKey("clients.id"), nullable=False)
    type        = Column(String(30), nullable=False)   # USB | FIM | SCAN | SYSTEM
    severity    = Column(String(20), nullable=False)   # info | medium | high | critical
    file_path   = Column(String(1024))
    details     = Column(Text)                         # JSON string with event-specific data
    signature   = Column(String(64))                   # SHA256(payload+timestamp)
    received_at = Column(DateTime, default=utcnow, index=True)
    reviewed    = Column(Boolean, default=False)
    reviewed_by = Column(String(36), ForeignKey("users.id"), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)

    client   = relationship("Client", back_populates="alerts")
    reviewer = relationship("User", foreign_keys=[reviewed_by])

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "client_id": self.client_id,
            "type": self.type,
            "severity": self.severity,
            "file_path": self.file_path,
            "details": json.loads(self.details) if self.details else {},
            "signature": self.signature,
            "received_at": self.received_at.isoformat() if self.received_at else None,
            "reviewed": self.reviewed,
        }


class USBDevice(Base):
    """
    USB device allowlist. Entries here are allowed on all agents (global=True)
    or a specific agent only (global=False, client_id set).
    """
    __tablename__ = "usb_devices"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    serial      = Column(String(255), nullable=False)
    label       = Column(String(255))              # friendly name e.g. "John's work USB"
    is_global   = Column(Boolean, default=True)    # applies to all agents
    client_id   = Column(String(36), ForeignKey("clients.id"), nullable=True)
    added_by    = Column(String(36), ForeignKey("users.id"), nullable=True)
    added_at    = Column(DateTime, default=utcnow)
    is_active   = Column(Boolean, default=True)

    client  = relationship("Client")
    adder   = relationship("User", foreign_keys=[added_by])

    def to_dict(self):
        return {
            "id": self.id,
            "serial": self.serial,
            "label": self.label,
            "is_global": self.is_global,
            "client_id": self.client_id,
            "added_at": self.added_at.isoformat() if self.added_at else None,
            "is_active": self.is_active,
        }


class Heartbeat(Base):
    """
    Periodic health report from agent.
    Keeps a rolling history (last N rows per client).
    """
    __tablename__ = "heartbeats"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    client_id   = Column(String(36), ForeignKey("clients.id"), nullable=False, index=True)
    cpu_percent = Column(Float)
    ram_percent = Column(Float)
    agent_version = Column(String(20))
    received_at = Column(DateTime, default=utcnow, index=True)

    client = relationship("Client", back_populates="heartbeats")


class User(Base):
    """
    Dashboard user account.
    Roles: admin | analyst | readonly
    """
    __tablename__ = "users"

    id            = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username      = Column(String(100), unique=True, nullable=False)
    email         = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)   # bcrypt
    role          = Column(String(20), default="analyst")  # admin | analyst | readonly
    totp_secret   = Column(String(64))                     # TOTP seed for MFA
    mfa_enabled   = Column(Boolean, default=False)
    is_active     = Column(Boolean, default=True)
    created_at    = Column(DateTime, default=utcnow)
    last_login    = Column(DateTime)

    audit_logs = relationship("AuditLog", back_populates="user", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "mfa_enabled": self.mfa_enabled,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
        }


class AuditLog(Base):
    """
    Immutable record of every admin/analyst action in the dashboard.
    Required for GDPR/PCI-DSS compliance evidence.
    """
    __tablename__ = "audit_logs"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    user_id     = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    action      = Column(String(100), nullable=False)  # e.g. "policy.update", "usb.allow"
    target_type = Column(String(50))                   # "client" | "policy" | "usb" | "user"
    target_id   = Column(String(100))                  # ID of affected record
    detail      = Column(Text)                         # JSON string with before/after or extra context
    ip_address  = Column(String(45))
    timestamp   = Column(DateTime, default=utcnow, index=True)

    user = relationship("User", back_populates="audit_logs")

    def to_dict(self):
        import json
        return {
            "id": self.id,
            "user_id": self.user_id,
            "action": self.action,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "detail": json.loads(self.detail) if self.detail else {},
            "ip_address": self.ip_address,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


# ══════════════════════════════════════════════════════════════════════════════
# INIT & SEED
# ══════════════════════════════════════════════════════════════════════════════

DEFAULT_GLOBAL_POLICY = {
    "fim_global_paths": [
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "C:\\Windows\\System32\\config\\SAM",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers"
    ],
    "fim_interval_seconds": 300,
    "scan_interval_seconds": 3600,
    "sync_interval_seconds": 120,
    "usb": {
        "block_unauthorized": True
    },
    "scan_rules": []
}


def init_db():
    """Create all tables and seed default data if missing."""
    import json
    import bcrypt

    Base.metadata.create_all(engine)

    session = SessionLocal()
    try:
        # Seed global policy (id=1) if not exists
        gp = session.get(GlobalPolicy, 1)
        if not gp:
            session.add(GlobalPolicy(
                id=1,
                content=json.dumps(DEFAULT_GLOBAL_POLICY, indent=2),
            ))
            print("[db] Global policy seeded.")

        # Seed default admin user if no users exist
        if session.query(User).count() == 0:
            pw = bcrypt.hashpw(b"admin123", bcrypt.gensalt()).decode()
            session.add(User(
                username="admin",
                email="admin@dlp.local",
                password_hash=pw,
                role="admin",
                is_active=True,
            ))
            print("[db] Default admin user created. username=admin password=admin123")
            print("[db] CHANGE THIS PASSWORD IMMEDIATELY.")

        session.commit()
        print("[db] Database initialised successfully.")
    except Exception as e:
        session.rollback()
        print(f"[db] Init error: {e}")
        raise
    finally:
        session.close()


def get_merged_policy(session, client_id: str) -> dict:
    """
    Build the effective policy for a client:
    global defaults → overridden by per-client policy.
    Merges USB allowlist (global + client-specific serials).
    """
    import json

    # Global base
    gp = session.get(GlobalPolicy, 1)
    merged = json.loads(gp.content) if gp else {}

    # Per-client overrides
    client_policy = session.query(Policy).filter_by(client_id=client_id).first()
    if client_policy:
        per = json.loads(client_policy.content)
        # Deep merge: lists append, scalars override
        for key, val in per.items():
            if key in ("fim_custom_paths", "scan_paths", "scan_rules"):
                merged[key] = merged.get(key, []) + (val if isinstance(val, list) else [])
            else:
                merged[key] = val

    # Inject live USB allowlist from DB
    global_serials = [
        d.serial for d in
        session.query(USBDevice).filter_by(is_active=True, is_global=True).all()
    ]
    client_serials = [
        d.serial for d in
        session.query(USBDevice).filter_by(is_active=True, client_id=client_id).all()
    ]
    merged.setdefault("usb", {})["allowed_serials"] = list(set(global_serials + client_serials))

    merged["client_id"] = client_id
    return merged


if __name__ == "__main__":
    init_db()