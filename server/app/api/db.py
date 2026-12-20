import os
import sqlite3
import json
import time
from contextlib import contextmanager
from werkzeug.security import generate_password_hash, check_password_hash

# Resolve relative to this file so the API works no matter which folder it is started from.
# DLP_DB_PATH overrides it (e.g. to keep the database outside the code folder, or for tests).
DB_PATH = os.environ.get("DLP_DB_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS "login" (
    "id"         INTEGER,
    "username"   TEXT NOT NULL,
    "password"   TEXT NOT NULL,
    "email"      TEXT,
    "last_login" INTEGER,
    PRIMARY KEY("id" AUTOINCREMENT)
);
CREATE TABLE IF NOT EXISTS "alerts" (
    "alert_id"   TEXT NOT NULL,
    "client_id"  TEXT NOT NULL,
    "alert_type" TEXT NOT NULL,
    "file_path"  TEXT,
    "severity"   TEXT NOT NULL,
    "details"    TEXT,
    PRIMARY KEY("alert_id")
);
CREATE TABLE IF NOT EXISTS "clients" (
    "client_id"      TEXT NOT NULL,
    "hostname"       TEXT NOT NULL,
    "os"             TEXT NOT NULL,
    "os_version"     TEXT,
    "ip"             TEXT,
    "client_version" TEXT,
    "api_key_hash"   TEXT,
    "revoked"        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY("client_id")
);
"""

# Columns added after the first version; init_db adds them to older databases.
_CLIENT_COLUMNS_ADDED = {
    "api_key_hash": 'ALTER TABLE clients ADD COLUMN "api_key_hash" TEXT',
    "revoked": 'ALTER TABLE clients ADD COLUMN "revoked" INTEGER NOT NULL DEFAULT 0',
}

def init_db():
    """Create the tables and add any missing columns (safe to call on every start)."""
    with _connect() as conn:
        conn.executescript(SCHEMA)
        have = {row[1] for row in conn.execute("PRAGMA table_info(clients)")}
        for column, ddl in _CLIENT_COLUMNS_ADDED.items():
            if column not in have:
                conn.execute(ddl)
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS "idx_clients_api_key_hash" ON clients("api_key_hash")')

@contextmanager
def _connect():
    """Open a connection, commit (or roll back on error), and always close it."""
    conn = sqlite3.connect(DB_PATH)
    try:
        with conn:  # commits on success, rolls back on exception
            yield conn
    finally:
        conn.close()

def alert_insert(alert_id: str, client_id: str, alert_type: str, file_path: str, severity: str, details: dict):
    """
    Insert one alert. Alerts are write-once: if alert_id already exists the stored
    alert is left untouched and this returns False (True when inserted).
    """
    details_json = json.dumps(details)

    sql = """
    INSERT INTO alerts (alert_id, client_id, alert_type, file_path, severity, details)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(alert_id) DO NOTHING;
    """

    with _connect() as conn:
        cur = conn.execute(sql, (alert_id, client_id, alert_type, file_path, severity, details_json))
        return cur.rowcount == 1

def client_exists(client_id: str) -> bool:
    with _connect() as conn:
        return conn.execute("SELECT 1 FROM clients WHERE client_id = ?", (client_id,)).fetchone() is not None

def client_get(client_id: str):
    """One client as a dict (including api_key_hash and revoked), or None."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()
        return dict(row) if row else None

def client_get_by_key_hash(key_hash: str):
    """The client that owns this key hash, or None."""
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM clients WHERE api_key_hash = ?", (key_hash,)).fetchone()
        return dict(row) if row else None

def client_enroll(client_id: str, hostname: str, os: str, os_version: str, ip: str, client_version: str, key_hash: str):
    """Create the client (or claim a legacy row that has no key yet) and store its key hash."""
    sql = """
    INSERT INTO clients (client_id, hostname, os, os_version, ip, client_version, api_key_hash, revoked)
    VALUES (?, ?, ?, ?, ?, ?, ?, 0)
    ON CONFLICT(client_id) DO UPDATE SET
        hostname       = excluded.hostname,
        os             = excluded.os,
        os_version     = excluded.os_version,
        ip             = excluded.ip,
        client_version = excluded.client_version,
        api_key_hash   = excluded.api_key_hash
    WHERE clients.api_key_hash IS NULL AND clients.revoked = 0;
    """
    with _connect() as conn:
        cur = conn.execute(sql, (client_id, hostname, os, os_version, ip, client_version, key_hash))
        return cur.rowcount == 1

def client_revoke(client_id: str) -> bool:
    """Block a client: its key stops working and it can't enroll again until reset."""
    with _connect() as conn:
        return conn.execute("UPDATE clients SET revoked = 1 WHERE client_id = ?", (client_id,)).rowcount > 0

def client_reset(client_id: str) -> bool:
    """Forget a client's key and lift any revocation, so it can enroll again (gets a new key)."""
    with _connect() as conn:
        return conn.execute(
            "UPDATE clients SET api_key_hash = NULL, revoked = 0 WHERE client_id = ?", (client_id,)
        ).rowcount > 0

def client_insert(client_id: str, hostname: str, os: str, os_version: str, ip: str, client_version: str):
    """Insert one client into the clients table (upsert on client_id)."""
    sql = """
    INSERT INTO clients (client_id, hostname, os, os_version, ip, client_version)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(client_id) DO UPDATE SET
        hostname       = excluded.hostname,
        os             = excluded.os,
        os_version     = excluded.os_version,
        ip             = excluded.ip,
        client_version = excluded.client_version;
    """
    with _connect() as conn:
        conn.execute(sql, (client_id, hostname, os, os_version, ip, client_version))
        conn.commit()

def alerts_get_all(limit: int | None = None, offset: int = 0):
    """
    Return a list of alerts as dicts.
    If limit is None, returns all rows. 'details' is parsed from JSON.
    """
    sql = """
    SELECT alert_id, client_id, alert_type, file_path, severity, details
    FROM alerts
    ORDER BY rowid DESC
    """
    params = ()
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params = (limit, offset)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, params) if params else conn.execute(sql)
        rows = cur.fetchall()

    results = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.get("details") or "{}")
        except json.JSONDecodeError:
            # leave raw string if it's not valid JSON
            pass
        results.append(item)
    return results

def clients_get_all(limit: int | None = None, offset: int = 0):
    """
    Return a list of clients as dicts.
    If limit is None, returns all rows.
    """
    sql = """
    SELECT client_id, hostname, os, os_version, ip, client_version,
           revoked, (api_key_hash IS NOT NULL) AS has_key
    FROM clients
    ORDER BY rowid DESC
    """
    params = ()
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params = (limit, offset)

    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql, params) if params else conn.execute(sql)
        rows = cur.fetchall()

    return [dict(row) for row in rows]


# ======================
# USERS / LOGIN
# ======================
# Compared against when the username does not exist, so a wrong username takes
# as long as a wrong password and response timing does not reveal which users exist.
_DUMMY_HASH = generate_password_hash("not-a-real-password")

def user_create(username: str, password: str, email: str | None = None):
    """Add a dashboard user. The password is stored only as a salted hash."""
    username = username.strip()
    if not username or not password:
        raise ValueError("username and password are required")
    with _connect() as conn:
        exists = conn.execute("SELECT 1 FROM login WHERE username = ?", (username,)).fetchone()
        if exists:
            raise ValueError(f"user '{username}' already exists")
        conn.execute(
            "INSERT INTO login (username, password, email) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), email),
        )

def user_set_password(username: str, password: str) -> bool:
    """Change a user's password. Returns False if the user does not exist."""
    if not password:
        raise ValueError("password is required")
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE login SET password = ? WHERE username = ?",
            (generate_password_hash(password), username.strip()),
        )
        return cur.rowcount > 0

def user_verify(username: str, password: str):
    """
    Check a username and password. Returns {"id", "username", "email"} on success,
    or None. Updates last_login (Unix time) on success.
    """
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT id, username, password, email FROM login WHERE username = ?",
            ((username or "").strip(),),
        ).fetchone()

        if row is None:
            check_password_hash(_DUMMY_HASH, password or "")
            return None
        if not check_password_hash(row["password"], password or ""):
            return None

        conn.execute("UPDATE login SET last_login = ? WHERE id = ?", (int(time.time()), row["id"]))
        return {"id": row["id"], "username": row["username"], "email": row["email"]}
