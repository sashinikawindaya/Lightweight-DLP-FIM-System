"""
api.py — REST API Blueprint for SMB DLP+FIM Server.

All endpoints consumed by agents and the dashboard JS.
Mounted at /api by run.py.

Endpoints:
  POST   /api/register               — agent first boot registration
  GET    /api/policy/<client_id>     — agent pulls merged policy
  POST   /api/alert                  — agent sends alert/event
  POST   /api/heartbeat              — agent health ping
  POST   /api/auth/login             — dashboard admin login
  GET    /api/alerts                 — dashboard: list alerts (filtered)
  PATCH  /api/alerts/<id>/review     — dashboard: mark alert reviewed
  GET    /api/clients                — dashboard: list agents
  POST   /api/policy/<client_id>     — dashboard: create/update per-agent policy
  GET    /api/policy/global          — dashboard: get global policy
  POST   /api/policy/global          — dashboard: update global policy
  POST   /api/rescan/<client_id>     — dashboard: trigger remote rescan
  POST   /api/rehash/<client_id>     — dashboard: trigger remote rehash
  GET    /api/usb                    — dashboard: list USB allowlist
  POST   /api/usb                    — dashboard: add USB device
  DELETE /api/usb/<id>               — dashboard: remove USB device
  GET    /api/audit                  — dashboard: audit log
  GET    /api/reports/alerts         — dashboard: CSV/JSON export
"""

import csv
import hashlib
import io
import json
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, make_response, request

from auth import issue_token, login_required, role_required, verify_password, verify_totp
from db import (
    Alert, AuditLog, Client, GlobalPolicy, Heartbeat,
    Policy, USBDevice, User, get_merged_policy, get_session, utcnow
)

api = Blueprint("api", __name__, url_prefix="/api")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _db():
    """Get a DB session for the current request."""
    return next(get_session())


def _audit(session, action: str, target_type: str = None,
           target_id: str = None, detail: dict = None):
    """Write an audit log entry if a dashboard user is authenticated."""
    user_id = getattr(g, "user_id", None)
    if not user_id:
        return
    session.add(AuditLog(
        user_id=user_id,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else None,
        detail=json.dumps(detail or {}),
        ip_address=request.remote_addr,
    ))


def _verify_alert_signature(payload: dict) -> bool:
    """
    Verify agent-signed alert.
    Agent signs: SHA256(alert_id + client_id + timestamp + type)
    """
    try:
        raw = (
            payload.get("alert_id", "") +
            payload.get("client_id", "") +
            payload.get("timestamp", "") +
            payload.get("type", "")
        ).encode()
        expected = hashlib.sha256(raw).hexdigest()
        return payload.get("signature") == expected
    except Exception:
        return False


def _mark_client_online(session, client_id: str):
    client = session.get(Client, client_id)
    if client:
        client.last_seen = utcnow()
        client.is_online = True


# ══════════════════════════════════════════════════════════════════════════════
# AGENT ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/register", methods=["POST"])
def register():
    """
    Agent first-boot registration.
    Creates client record if not exists, updates if re-registering.
    Returns: { client_id, status }
    """
    data = request.get_json(silent=True) or {}
    client_id  = data.get("client_id")
    hostname   = data.get("hostname", "unknown")
    os_type    = data.get("os", "unknown")
    os_version = data.get("osVersion", "")
    ip_address = request.remote_addr
    version    = data.get("version", "1.0")

    if not client_id:
        return jsonify({"error": "client_id is required"}), 400

    session = _db()
    try:
        client = session.get(Client, client_id)
        if client:
            # Re-registration — update posture data
            client.hostname    = hostname
            client.os_type     = os_type
            client.os_version  = os_version
            client.ip_address  = ip_address
            client.agent_version = version
            client.last_seen   = utcnow()
            client.is_online   = True
            status = "updated"
        else:
            client = Client(
                id=client_id,
                hostname=hostname,
                os_type=os_type,
                os_version=os_version,
                ip_address=ip_address,
                agent_version=version,
                is_online=True,
            )
            session.add(client)
            status = "registered"

        session.commit()
        return jsonify({"client_id": client_id, "status": status}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


@api.route("/policy/<client_id>", methods=["GET"])
def get_policy(client_id):
    """
    Agent polls this every 2 minutes.
    Returns merged global + per-agent policy JSON.
    Also returns pending remote commands (rescan, rehash).
    """
    session = _db()
    try:
        client = session.get(Client, client_id)
        if not client:
            return jsonify({"error": "Unknown client"}), 404

        _mark_client_online(session, client_id)
        policy = get_merged_policy(session, client_id)

        # Attach pending remote commands
        policy["_commands"] = {
            "rescan_pending": client.rescan_pending,
            "rehash_pending": client.rehash_pending,
        }

        # Clear flags after delivering
        client.rescan_pending = False
        client.rehash_pending = False
        session.commit()

        return jsonify(policy), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


@api.route("/alert", methods=["POST"])
def receive_alert():
    """
    Agent POSTs all events here: USB, FIM, SCAN, SYSTEM.
    Accepts single alert or list of alerts (for offline queue flush).
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Empty payload"}), 400

    # Support both single alert and batch list
    alerts_data = data if isinstance(data, list) else [data]

    session = _db()
    try:
        saved = 0
        for a in alerts_data:
            client_id = a.get("client_id")
            if not client_id:
                continue

            client = session.get(Client, client_id)
            if not client:
                continue

            _mark_client_online(session, client_id)

            alert = Alert(
                id=a.get("alert_id"),
                client_id=client_id,
                type=a.get("type", "SYSTEM"),
                severity=a.get("severity", "info"),
                file_path=a.get("file_path"),
                details=json.dumps(a.get("details", {})),
                signature=a.get("signature"),
            )

            # Override timestamp if agent provided one
            ts = a.get("timestamp")
            if ts:
                try:
                    alert.received_at = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
                except ValueError:
                    pass

            session.add(alert)
            saved += 1

        session.commit()
        return jsonify({"saved": saved}), 201

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


@api.route("/heartbeat", methods=["POST"])
def heartbeat():
    """
    Agent periodic health ping.
    Updates client.last_seen, cpu/ram, logs to heartbeat history.
    """
    data = request.get_json(silent=True) or {}
    client_id = data.get("client_id")

    if not client_id:
        return jsonify({"error": "client_id required"}), 400

    session = _db()
    try:
        client = session.get(Client, client_id)
        if not client:
            return jsonify({"error": "Unknown client"}), 404

        cpu = data.get("cpu_percent")
        ram = data.get("ram_percent")
        ver = data.get("agent_version", client.agent_version)

        client.last_seen     = utcnow()
        client.is_online     = True
        client.cpu_percent   = cpu
        client.ram_percent   = ram
        client.agent_version = ver

        # Store heartbeat history (keep last 100)
        session.add(Heartbeat(
            client_id=client_id,
            cpu_percent=cpu,
            ram_percent=ram,
            agent_version=ver,
        ))

        # Prune old heartbeats beyond limit
        old = (
            session.query(Heartbeat)
            .filter_by(client_id=client_id)
            .order_by(Heartbeat.received_at.desc())
            .offset(100)
            .all()
        )
        for h in old:
            session.delete(h)

        session.commit()
        return jsonify({"status": "ok"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/auth/login", methods=["POST"])
def login():
    """
    Dashboard login.
    Step 1: verify username + password.
    Step 2: if MFA enabled, verify TOTP code.
    Returns JWT on success.
    """
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    totp_code = data.get("totp_code", "")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    session = _db()
    try:
        user = session.query(User).filter_by(username=username, is_active=True).first()
        if not user or not verify_password(password, user.password_hash):
            return jsonify({"error": "Invalid credentials"}), 401

        if user.mfa_enabled:
            if not totp_code:
                return jsonify({"mfa_required": True}), 200
            if not verify_totp(user.totp_secret, totp_code):
                return jsonify({"error": "Invalid MFA code"}), 401

        user.last_login = utcnow()
        session.commit()

        token = issue_token(user.id, user.username, user.role)
        return jsonify({
            "token": token,
            "user": user.to_dict(),
        }), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# ALERTS
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/alerts", methods=["GET"])
@login_required
def list_alerts():
    """
    Paginated, filterable alert list.
    Query params: client_id, type, severity, reviewed, date_from, date_to, page, per_page
    """
    session = _db()
    try:
        q = session.query(Alert)

        if cid := request.args.get("client_id"):
            q = q.filter(Alert.client_id == cid)
        if atype := request.args.get("type"):
            q = q.filter(Alert.type == atype)
        if sev := request.args.get("severity"):
            q = q.filter(Alert.severity == sev)
        if request.args.get("reviewed") is not None:
            q = q.filter(Alert.reviewed == (request.args.get("reviewed") == "true"))
        if df := request.args.get("date_from"):
            q = q.filter(Alert.received_at >= datetime.fromisoformat(df))
        if dt := request.args.get("date_to"):
            q = q.filter(Alert.received_at <= datetime.fromisoformat(dt))

        total = q.count()
        page     = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 50))
        alerts = q.order_by(Alert.received_at.desc()).offset((page-1)*per_page).limit(per_page).all()

        return jsonify({
            "total": total,
            "page": page,
            "per_page": per_page,
            "alerts": [a.to_dict() for a in alerts],
        }), 200

    finally:
        session.close()


@api.route("/alerts/<alert_id>/review", methods=["PATCH"])
@login_required
@role_required("admin", "analyst")
def review_alert(alert_id):
    """Mark an alert as reviewed."""
    session = _db()
    try:
        alert = session.get(Alert, alert_id)
        if not alert:
            return jsonify({"error": "Alert not found"}), 404

        alert.reviewed    = True
        alert.reviewed_by = g.user_id
        alert.reviewed_at = utcnow()
        _audit(session, "alert.review", "alert", alert_id)
        session.commit()
        return jsonify({"status": "reviewed"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# CLIENTS
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/clients", methods=["GET"])
@login_required
def list_clients():
    """List all registered agents with online status."""
    session = _db()
    try:
        clients = session.query(Client).order_by(Client.last_seen.desc()).all()
        return jsonify([c.to_dict() for c in clients]), 200
    finally:
        session.close()


@api.route("/clients/<client_id>", methods=["GET"])
@login_required
def get_client(client_id):
    """Get single client details including recent heartbeats."""
    session = _db()
    try:
        client = session.get(Client, client_id)
        if not client:
            return jsonify({"error": "Client not found"}), 404

        heartbeats = (
            session.query(Heartbeat)
            .filter_by(client_id=client_id)
            .order_by(Heartbeat.received_at.desc())
            .limit(20)
            .all()
        )
        data = client.to_dict()
        data["heartbeat_history"] = [
            {
                "cpu": h.cpu_percent,
                "ram": h.ram_percent,
                "at": h.received_at.isoformat(),
            }
            for h in heartbeats
        ]
        return jsonify(data), 200
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# POLICY MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/policy/global", methods=["GET"])
@login_required
def get_global_policy():
    """Get the global policy defaults."""
    session = _db()
    try:
        gp = session.get(GlobalPolicy, 1)
        return jsonify(json.loads(gp.content) if gp else {}), 200
    finally:
        session.close()


@api.route("/policy/global", methods=["POST"])
@login_required
@role_required("admin")
def update_global_policy():
    """Update global policy. Applies to all agents on next sync."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Empty payload"}), 400

    session = _db()
    try:
        gp = session.get(GlobalPolicy, 1)
        if not gp:
            gp = GlobalPolicy(id=1)
            session.add(gp)

        gp.content    = json.dumps(data, indent=2)
        gp.updated_by = g.user_id
        _audit(session, "policy.global.update", "global_policy", "1", {"new": data})
        session.commit()
        return jsonify({"status": "updated"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


@api.route("/policy/<client_id>", methods=["POST"])
@login_required
@role_required("admin")
def set_client_policy(client_id):
    """Create or update per-agent policy overrides."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Empty payload"}), 400

    session = _db()
    try:
        client = session.get(Client, client_id)
        if not client:
            return jsonify({"error": "Client not found"}), 404

        policy = session.query(Policy).filter_by(client_id=client_id).first()
        if policy:
            policy.content    = json.dumps(data, indent=2)
            policy.updated_by = g.user_id
        else:
            policy = Policy(
                client_id=client_id,
                content=json.dumps(data, indent=2),
                updated_by=g.user_id,
            )
            session.add(policy)

        _audit(session, "policy.client.update", "policy", client_id, {"new": data})
        session.commit()
        return jsonify({"status": "saved"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# REMOTE COMMANDS
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/rescan/<client_id>", methods=["POST"])
@login_required
@role_required("admin", "analyst")
def trigger_rescan(client_id):
    """Set rescan_pending flag. Agent picks up on next policy poll."""
    session = _db()
    try:
        client = session.get(Client, client_id)
        if not client:
            return jsonify({"error": "Client not found"}), 404

        client.rescan_pending = True
        _audit(session, "agent.rescan", "client", client_id)
        session.commit()
        return jsonify({"status": "rescan queued"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


@api.route("/rehash/<client_id>", methods=["POST"])
@login_required
@role_required("admin", "analyst")
def trigger_rehash(client_id):
    """Set rehash_pending flag — agent rebuilds FIM baseline."""
    session = _db()
    try:
        client = session.get(Client, client_id)
        if not client:
            return jsonify({"error": "Client not found"}), 404

        client.rehash_pending = True
        _audit(session, "agent.rehash", "client", client_id)
        session.commit()
        return jsonify({"status": "rehash queued"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# USB ALLOWLIST
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/usb", methods=["GET"])
@login_required
def list_usb():
    """List all USB allowlist entries (global + per-client)."""
    session = _db()
    try:
        entries = session.query(USBDevice).filter_by(is_active=True).all()
        return jsonify([e.to_dict() for e in entries]), 200
    finally:
        session.close()


@api.route("/usb", methods=["POST"])
@login_required
@role_required("admin")
def add_usb():
    """
    Add USB serial to allowlist.
    Body: { serial, label, is_global, client_id (optional) }
    """
    data = request.get_json(silent=True) or {}
    serial = data.get("serial", "").strip()
    if not serial:
        return jsonify({"error": "serial is required"}), 400

    session = _db()
    try:
        existing = session.query(USBDevice).filter_by(
            serial=serial,
            is_active=True,
            client_id=data.get("client_id"),
        ).first()
        if existing:
            return jsonify({"error": "Serial already in allowlist"}), 409

        entry = USBDevice(
            serial=serial,
            label=data.get("label", ""),
            is_global=data.get("is_global", True),
            client_id=data.get("client_id"),
            added_by=g.user_id,
        )
        session.add(entry)
        _audit(session, "usb.allow", "usb_device", serial, {"label": data.get("label")})
        session.commit()
        return jsonify(entry.to_dict()), 201

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


@api.route("/usb/<int:device_id>", methods=["DELETE"])
@login_required
@role_required("admin")
def remove_usb(device_id):
    """Soft-delete a USB allowlist entry."""
    session = _db()
    try:
        entry = session.get(USBDevice, device_id)
        if not entry:
            return jsonify({"error": "Device not found"}), 404

        entry.is_active = False
        _audit(session, "usb.revoke", "usb_device", str(device_id), {"serial": entry.serial})
        session.commit()
        return jsonify({"status": "removed"}), 200

    except Exception as e:
        session.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# AUDIT LOG
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/audit", methods=["GET"])
@login_required
@role_required("admin")
def list_audit():
    """Paginated audit log for compliance review."""
    session = _db()
    try:
        q = session.query(AuditLog)
        if uid := request.args.get("user_id"):
            q = q.filter(AuditLog.user_id == uid)
        if action := request.args.get("action"):
            q = q.filter(AuditLog.action.contains(action))

        total    = q.count()
        page     = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 50))
        logs     = q.order_by(AuditLog.timestamp.desc()).offset((page-1)*per_page).limit(per_page).all()

        return jsonify({
            "total": total,
            "logs": [l.to_dict() for l in logs],
        }), 200
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════════════
# REPORTS / EXPORT
# ══════════════════════════════════════════════════════════════════════════════

@api.route("/reports/alerts", methods=["GET"])
@login_required
def export_alerts():
    """
    Export alerts as CSV or JSON.
    Query params: format=csv|json, plus same filters as /alerts
    """
    session = _db()
    try:
        q = session.query(Alert)
        if cid := request.args.get("client_id"):
            q = q.filter(Alert.client_id == cid)
        if sev := request.args.get("severity"):
            q = q.filter(Alert.severity == sev)

        alerts = q.order_by(Alert.received_at.desc()).limit(10000).all()
        fmt = request.args.get("format", "json")

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "client_id", "type", "severity", "file_path", "received_at", "reviewed"])
            for a in alerts:
                writer.writerow([a.id, a.client_id, a.type, a.severity, a.file_path,
                                  a.received_at.isoformat() if a.received_at else "", a.reviewed])
            response = make_response(buf.getvalue())
            response.headers["Content-Type"] = "text/csv"
            response.headers["Content-Disposition"] = "attachment; filename=dlp_alerts.csv"
            return response

        return jsonify([a.to_dict() for a in alerts]), 200

    finally:
        session.close()