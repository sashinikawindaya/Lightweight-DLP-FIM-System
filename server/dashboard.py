"""
dashboard.py — HTML Dashboard Blueprint for SMB DLP+FIM Server.
Mounted at / by run.py. All routes serve Jinja2 templates.
"""

import json
from datetime import datetime, timedelta

from flask import (
    Blueprint, flash, g, redirect, render_template,
    request, session, url_for
)

from auth import (
    dashboard_role_required, hash_password, session_required,
    verify_password, verify_totp
)
from db import (
    Alert, AuditLog, Client, GlobalPolicy,
    Heartbeat, Policy, USBDevice, User,
    get_session, utcnow
)

dashboard = Blueprint("dashboard", __name__)
AGENT_OFFLINE_THRESHOLD = 120


def _db():
    return next(get_session())


def _audit(db, action, target_type=None, target_id=None, detail=None):
    uid = session.get("user_id")
    if not uid:
        return
    db.add(AuditLog(
        user_id=uid,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else None,
        detail=json.dumps(detail or {}),
        ip_address=request.remote_addr,
    ))


def _humanize(seconds):
    if seconds < 60:   return f"{int(seconds)}s ago"
    if seconds < 3600: return f"{int(seconds//60)}m ago"
    if seconds < 86400:return f"{int(seconds//3600)}h ago"
    return f"{int(seconds//86400)}d ago"


def _annotate_clients(clients):
    now = datetime.utcnow()
    result = []
    for c in clients:
        d = c.to_dict()
        if c.last_seen:
            delta = (now - c.last_seen).total_seconds()
            d["is_online"]     = delta < AGENT_OFFLINE_THRESHOLD
            d["last_seen_ago"] = _humanize(delta)
        else:
            d["is_online"]     = False
            d["last_seen_ago"] = "never"
        result.append(d)
    return result


# ── Auth ──────────────────────────────────────────────────────────────────────

@dashboard.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard.index"))

    mfa_required = False

    if request.method == "POST":
        pending = session.get("mfa_pending")

        if pending and request.form.get("step") == "mfa":
            db = _db()
            try:
                user = db.get(User, pending)
                code = request.form.get("totp_code", "").strip()
                if user and verify_totp(user.totp_secret, code):
                    session.pop("mfa_pending", None)
                    session["user_id"]  = user.id
                    session["username"] = user.username
                    session["role"]     = user.role
                    user.last_login = utcnow()
                    db.commit()
                    return redirect(url_for("dashboard.index"))
                flash("Invalid MFA code.", "danger")
                mfa_required = True
            finally:
                db.close()
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            db = _db()
            try:
                user = db.query(User).filter_by(username=username, is_active=True).first()
                if not user or not verify_password(password, user.password_hash):
                    flash("Invalid credentials.", "danger")
                elif user.mfa_enabled:
                    session["mfa_pending"] = user.id
                    mfa_required = True
                else:
                    session["user_id"]  = user.id
                    session["username"] = user.username
                    session["role"]     = user.role
                    user.last_login = utcnow()
                    db.commit()
                    return redirect(url_for("dashboard.index"))
            finally:
                db.close()

    return render_template("login.html", mfa_required=mfa_required)


@dashboard.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("dashboard.login"))


# ── Dashboard home ────────────────────────────────────────────────────────────

@dashboard.route("/")
@session_required
def index():
    db = _db()
    try:
        total_alerts   = db.query(Alert).count()
        unreviewed     = db.query(Alert).filter_by(reviewed=False).count()
        critical_count = db.query(Alert).filter_by(severity="critical", reviewed=False).count()
        high_count     = db.query(Alert).filter_by(severity="high",     reviewed=False).count()
        total_clients  = db.query(Client).count()

        now       = datetime.utcnow()
        threshold = now - timedelta(seconds=AGENT_OFFLINE_THRESHOLD)
        online_count = db.query(Client).filter(Client.last_seen >= threshold).count()

        recent_alerts = (
            db.query(Alert).filter_by(reviewed=False)
            .order_by(Alert.received_at.desc()).limit(10).all()
        )

        week_ago = now - timedelta(days=7)
        by_type  = {}
        for a in db.query(Alert).filter(Alert.received_at >= week_ago).all():
            by_type[a.type] = by_type.get(a.type, 0) + 1

        return render_template("dashboard.html",
            username=session.get("username"),
            role=session.get("role"),
            total_alerts=total_alerts,
            unreviewed=unreviewed,
            critical_count=critical_count,
            high_count=high_count,
            total_clients=total_clients,
            online_count=online_count,
            recent_alerts=[a.to_dict() for a in recent_alerts],
            by_type=by_type,
        )
    finally:
        db.close()


# ── Alerts ────────────────────────────────────────────────────────────────────

@dashboard.route("/alerts")
@session_required
def alerts():
    db = _db()
    try:
        q = db.query(Alert)
        f_client   = request.args.get("client_id", "")
        f_type     = request.args.get("type", "")
        f_severity = request.args.get("severity", "")
        f_reviewed = request.args.get("reviewed", "")

        if f_client:               q = q.filter(Alert.client_id == f_client)
        if f_type:                 q = q.filter(Alert.type == f_type)
        if f_severity:             q = q.filter(Alert.severity == f_severity)
        if f_reviewed == "yes":    q = q.filter_by(reviewed=True)
        if f_reviewed == "no":     q = q.filter_by(reviewed=False)

        total    = q.count()
        page     = int(request.args.get("page", 1))
        per_page = 25
        items    = q.order_by(Alert.received_at.desc()).offset((page-1)*per_page).limit(per_page).all()
        clients  = db.query(Client).order_by(Client.hostname).all()

        return render_template("alerts.html",
            username=session.get("username"),
            role=session.get("role"),
            alerts=[a.to_dict() for a in items],
            total=total, page=page, per_page=per_page,
            pages=(total + per_page - 1) // per_page,
            clients=clients,
            f_client=f_client, f_type=f_type,
            f_severity=f_severity, f_reviewed=f_reviewed,
        )
    finally:
        db.close()


@dashboard.route("/alerts/<alert_id>/review", methods=["POST"])
@session_required
def review_alert(alert_id):
    db = _db()
    try:
        alert = db.get(Alert, alert_id)
        if alert:
            alert.reviewed    = True
            alert.reviewed_by = session.get("user_id")
            alert.reviewed_at = utcnow()
            _audit(db, "alert.review", "alert", alert_id)
            db.commit()
            flash("Alert marked as reviewed.", "success")
        return redirect(request.referrer or url_for("dashboard.alerts"))
    finally:
        db.close()


# ── Clients ───────────────────────────────────────────────────────────────────

@dashboard.route("/clients")
@session_required
def clients():
    db = _db()
    try:
        all_clients = db.query(Client).order_by(Client.last_seen.desc()).all()
        return render_template("clients.html",
            username=session.get("username"),
            role=session.get("role"),
            clients=_annotate_clients(all_clients),
        )
    finally:
        db.close()


@dashboard.route("/clients/<client_id>")
@session_required
def client_detail(client_id):
    db = _db()
    try:
        client = db.get(Client, client_id)
        if not client:
            flash("Client not found.", "danger")
            return redirect(url_for("dashboard.clients"))

        recent_alerts = (
            db.query(Alert).filter_by(client_id=client_id)
            .order_by(Alert.received_at.desc()).limit(20).all()
        )
        heartbeats = (
            db.query(Heartbeat).filter_by(client_id=client_id)
            .order_by(Heartbeat.received_at.desc()).limit(20).all()
        )
        client_data = _annotate_clients([client])[0]

        return render_template("client_detail.html",
            username=session.get("username"),
            role=session.get("role"),
            client=client_data,
            recent_alerts=[a.to_dict() for a in recent_alerts],
            heartbeats=[{"cpu": h.cpu_percent, "ram": h.ram_percent,
                         "at": h.received_at.isoformat()} for h in heartbeats],
        )
    finally:
        db.close()


@dashboard.route("/rescan/<client_id>", methods=["POST"])
@session_required
@dashboard_role_required("admin", "analyst")
def rescan(client_id):
    db = _db()
    try:
        client = db.get(Client, client_id)
        if client:
            client.rescan_pending = True
            _audit(db, "agent.rescan", "client", client_id)
            db.commit()
            flash(f"Rescan queued for {client.hostname}.", "success")
        return redirect(url_for("dashboard.client_detail", client_id=client_id))
    finally:
        db.close()


@dashboard.route("/rehash/<client_id>", methods=["POST"])
@session_required
@dashboard_role_required("admin", "analyst")
def rehash(client_id):
    db = _db()
    try:
        client = db.get(Client, client_id)
        if client:
            client.rehash_pending = True
            _audit(db, "agent.rehash", "client", client_id)
            db.commit()
            flash(f"FIM rehash queued for {client.hostname}.", "success")
        return redirect(url_for("dashboard.client_detail", client_id=client_id))
    finally:
        db.close()


# ── Policy ────────────────────────────────────────────────────────────────────

@dashboard.route("/policy", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def policy_global():
    db = _db()
    try:
        if request.method == "POST":
            raw = request.form.get("policy_json", "")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as e:
                flash(f"Invalid JSON: {e}", "danger")
                return render_template("policy_editor.html",
                    username=session.get("username"), role=session.get("role"),
                    policy_json=raw, client=None)

            gp = db.get(GlobalPolicy, 1)
            if not gp:
                gp = GlobalPolicy(id=1)
                db.add(gp)
            gp.content    = json.dumps(parsed, indent=2)
            gp.updated_by = session.get("user_id")
            _audit(db, "policy.global.update", "global_policy", "1")
            db.commit()
            flash("Global policy saved.", "success")
            return redirect(url_for("dashboard.policy_global"))

        gp = db.get(GlobalPolicy, 1)
        policy_json = json.dumps(json.loads(gp.content), indent=2) if gp else "{}"
        return render_template("policy_editor.html",
            username=session.get("username"), role=session.get("role"),
            policy_json=policy_json, client=None)
    finally:
        db.close()


@dashboard.route("/policy/<client_id>", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def policy_client(client_id):
    db = _db()
    try:
        client = db.get(Client, client_id)
        if not client:
            flash("Client not found.", "danger")
            return redirect(url_for("dashboard.clients"))

        if request.method == "POST":
            raw = request.form.get("policy_json", "")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as e:
                flash(f"Invalid JSON: {e}", "danger")
                return render_template("policy_editor.html",
                    username=session.get("username"), role=session.get("role"),
                    policy_json=raw, client=client.to_dict())

            pol = db.query(Policy).filter_by(client_id=client_id).first()
            if pol:
                pol.content    = json.dumps(parsed, indent=2)
                pol.updated_by = session.get("user_id")
            else:
                pol = Policy(client_id=client_id,
                             content=json.dumps(parsed, indent=2),
                             updated_by=session.get("user_id"))
                db.add(pol)

            _audit(db, "policy.client.update", "policy", client_id)
            db.commit()
            flash(f"Policy saved for {client.hostname}.", "success")
            return redirect(url_for("dashboard.policy_client", client_id=client_id))

        pol = db.query(Policy).filter_by(client_id=client_id).first()
        policy_json = json.dumps(json.loads(pol.content), indent=2) if pol else "{}"
        return render_template("policy_editor.html",
            username=session.get("username"), role=session.get("role"),
            policy_json=policy_json, client=client.to_dict())
    finally:
        db.close()


# ── USB manager ───────────────────────────────────────────────────────────────

@dashboard.route("/usb", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def usb_manager():
    db = _db()
    try:
        if request.method == "POST":
            serial    = request.form.get("serial", "").strip()
            label     = request.form.get("label", "").strip()
            is_global = request.form.get("scope") != "client"
            client_id = request.form.get("client_id") or None

            if not serial:
                flash("Serial number is required.", "danger")
            elif db.query(USBDevice).filter_by(serial=serial, is_active=True).first():
                flash("Serial already in allowlist.", "warning")
            else:
                db.add(USBDevice(
                    serial=serial, label=label, is_global=is_global,
                    client_id=None if is_global else client_id,
                    added_by=session.get("user_id"),
                ))
                _audit(db, "usb.allow", "usb_device", serial, {"label": label})
                db.commit()
                flash(f"Device '{serial}' added.", "success")
            return redirect(url_for("dashboard.usb_manager"))

        devices = db.query(USBDevice).filter_by(is_active=True).order_by(USBDevice.added_at.desc()).all()
        clients = db.query(Client).order_by(Client.hostname).all()
        return render_template("usb_manager.html",
            username=session.get("username"), role=session.get("role"),
            devices=[d.to_dict() for d in devices],
            clients=[c.to_dict() for c in clients],
        )
    finally:
        db.close()


@dashboard.route("/usb/<int:device_id>/remove", methods=["POST"])
@session_required
@dashboard_role_required("admin")
def usb_remove(device_id):
    db = _db()
    try:
        entry = db.get(USBDevice, device_id)
        if entry:
            entry.is_active = False
            _audit(db, "usb.revoke", "usb_device", str(device_id), {"serial": entry.serial})
            db.commit()
            flash(f"Device '{entry.serial}' removed.", "success")
        return redirect(url_for("dashboard.usb_manager"))
    finally:
        db.close()


# ── Audit log ─────────────────────────────────────────────────────────────────

@dashboard.route("/audit")
@session_required
@dashboard_role_required("admin")
def audit_log():
    db = _db()
    try:
        page     = int(request.args.get("page", 1))
        per_page = 50
        total    = db.query(AuditLog).count()
        logs     = (
            db.query(AuditLog)
            .order_by(AuditLog.timestamp.desc())
            .offset((page-1)*per_page).limit(per_page).all()
        )
        return render_template("audit_log.html",
            username=session.get("username"), role=session.get("role"),
            logs=[l.to_dict() for l in logs],
            total=total, page=page,
            pages=(total + per_page - 1) // per_page,
        )
    finally:
        db.close()


# ── Reports ───────────────────────────────────────────────────────────────────

@dashboard.route("/reports")
@session_required
def reports():
    db = _db()
    try:
        return render_template("reports.html",
            username=session.get("username"), role=session.get("role"),
            total_alerts=db.query(Alert).count(),
            total_clients=db.query(Client).count(),
            critical_count=db.query(Alert).filter_by(severity="critical").count(),
            usb_events=db.query(Alert).filter_by(type="USB").count(),
            fim_events=db.query(Alert).filter_by(type="FIM").count(),
            scan_events=db.query(Alert).filter_by(type="SCAN").count(),
        )
    finally:
        db.close()


# ── User management ───────────────────────────────────────────────────────────

@dashboard.route("/users")
@session_required
@dashboard_role_required("admin")
def users():
    db = _db()
    try:
        all_users = db.query(User).order_by(User.created_at.desc()).all()
        return render_template("users.html",
            username=session.get("username"),
            role=session.get("role"),
            users=[u.to_dict() for u in all_users],
            current_user_id=session.get("user_id"),
        )
    finally:
        db.close()


@dashboard.route("/users/new", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def user_create():
    db = _db()
    try:
        if request.method == "POST":
            username  = request.form.get("username", "").strip()
            email     = request.form.get("email", "").strip()
            password  = request.form.get("password", "")
            password2 = request.form.get("password2", "")
            role      = request.form.get("role", "analyst")

            # Validation
            error = None
            if not username or not email or not password:
                error = "Username, email and password are required."
            elif password != password2:
                error = "Passwords do not match."
            elif len(password) < 8:
                error = "Password must be at least 8 characters."
            elif db.query(User).filter_by(username=username).first():
                error = f"Username '{username}' is already taken."
            elif db.query(User).filter_by(email=email).first():
                error = f"Email '{email}' is already registered."
            elif role not in ("admin", "analyst", "readonly"):
                error = "Invalid role."

            if error:
                flash(error, "danger")
                return render_template("user_form.html",
                    username=session.get("username"),
                    role=session.get("role"),
                    form=request.form, editing=None)

            new_user = User(
                username=username,
                email=email,
                password_hash=hash_password(password),
                role=role,
                is_active=True,
            )
            db.add(new_user)
            _audit(db, "user.create", "user", username, {"role": role})
            db.commit()
            flash(f"User '{username}' created successfully.", "success")
            return redirect(url_for("dashboard.users"))

        return render_template("user_form.html",
            username=session.get("username"),
            role=session.get("role"),
            form={}, editing=None)
    finally:
        db.close()


@dashboard.route("/users/<user_id>/edit", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def user_edit(user_id):
    db = _db()
    try:
        user = db.get(User, user_id)
        if not user:
            flash("User not found.", "danger")
            return redirect(url_for("dashboard.users"))

        if request.method == "POST":
            email    = request.form.get("email", "").strip()
            role     = request.form.get("role", user.role)
            password = request.form.get("password", "")
            password2= request.form.get("password2", "")

            error = None
            if not email:
                error = "Email is required."
            elif role not in ("admin", "analyst", "readonly"):
                error = "Invalid role."
            elif password and password != password2:
                error = "Passwords do not match."
            elif password and len(password) < 8:
                error = "Password must be at least 8 characters."

            # Check email uniqueness (excluding self)
            existing = db.query(User).filter(
                User.email == email, User.id != user_id
            ).first()
            if existing:
                error = f"Email '{email}' is already in use."

            if error:
                flash(error, "danger")
                return render_template("user_form.html",
                    username=session.get("username"),
                    role=session.get("role"),
                    form=request.form, editing=user.to_dict())

            user.email = email
            user.role  = role
            if password:
                user.password_hash = hash_password(password)

            _audit(db, "user.edit", "user", user_id, {"role": role, "email": email})
            db.commit()
            flash(f"User '{user.username}' updated.", "success")
            return redirect(url_for("dashboard.users"))

        return render_template("user_form.html",
            username=session.get("username"),
            role=session.get("role"),
            form=user.to_dict(), editing=user.to_dict())
    finally:
        db.close()


@dashboard.route("/users/<user_id>/toggle", methods=["POST"])
@session_required
@dashboard_role_required("admin")
def user_toggle(user_id):
    """Activate or deactivate a user account."""
    db = _db()
    try:
        user = db.get(User, user_id)
        if not user:
            flash("User not found.", "danger")
            return redirect(url_for("dashboard.users"))

        # Prevent admin from deactivating themselves
        if user_id == session.get("user_id"):
            flash("You cannot deactivate your own account.", "warning")
            return redirect(url_for("dashboard.users"))

        user.is_active = not user.is_active
        action = "user.activate" if user.is_active else "user.deactivate"
        _audit(db, action, "user", user_id)
        db.commit()
        status = "activated" if user.is_active else "deactivated"
        flash(f"User '{user.username}' {status}.", "success")
        return redirect(url_for("dashboard.users"))
    finally:
        db.close()


@dashboard.route("/users/<user_id>/reset-mfa", methods=["POST"])
@session_required
@dashboard_role_required("admin")
def user_reset_mfa(user_id):
    """Disable MFA for a user (e.g. if they lost their authenticator)."""
    db = _db()
    try:
        user = db.get(User, user_id)
        if not user:
            flash("User not found.", "danger")
            return redirect(url_for("dashboard.users"))

        user.mfa_enabled  = False
        user.totp_secret  = None
        _audit(db, "user.mfa_reset", "user", user_id)
        db.commit()
        flash(f"MFA reset for '{user.username}'. They can set it up again on next login.", "success")
        return redirect(url_for("dashboard.users"))
    finally:
        db.close()


# ── Policy management overview ────────────────────────────────────────────────

@dashboard.route("/policies")
@session_required
@dashboard_role_required("admin")
def policies():
    """
    Policy management overview.
    Shows global policy + all agents with their per-agent policy status.
    Admin can click into any agent to edit its custom overrides.
    """
    db = _db()
    try:
        gp       = db.get(GlobalPolicy, 1)
        clients  = db.query(Client).order_by(Client.hostname).all()
        policies = {p.client_id: p for p in db.query(Policy).all()}

        agents = []
        for c in clients:
            pol = policies.get(c.id)
            agents.append({
                "client": c.to_dict(),
                "has_custom_policy": pol is not None,
                "policy_updated_at": pol.updated_at.isoformat()[:16] if pol and pol.updated_at else None,
                "policy_version": pol.version if pol else None,
            })

        global_updated = None
        if gp and gp.updated_at:
            global_updated = gp.updated_at.isoformat()[:16]

        return render_template("policies.html",
            username=session.get("username"),
            role=session.get("role"),
            agents=agents,
            global_updated=global_updated,
        )
    finally:
        db.close()


@dashboard.route("/policies/<client_id>/preview")
@session_required
@dashboard_role_required("admin")
def policy_preview(client_id):
    """
    Show the fully merged effective policy for a specific agent.
    Useful to verify what the agent will actually receive on next sync.
    """
    db = _db()
    try:
        client = db.get(Client, client_id)
        if not client:
            flash("Client not found.", "danger")
            return redirect(url_for("dashboard.policies"))

        from db import get_merged_policy
        merged = get_merged_policy(db, client_id)
        policy_json = json.dumps(merged, indent=2)

        return render_template("policy_preview.html",
            username=session.get("username"),
            role=session.get("role"),
            client=client.to_dict(),
            policy_json=policy_json,
        )
    finally:
        db.close()


# ── PII Scan Rules Manager ────────────────────────────────────────────────────

@dashboard.route("/scan-rules", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def scan_rules():
    """
    Manage PII scan rules in the global policy.
    Each rule has: name, pattern (regex), flags, category, severity, post_validate.
    Rules are stored in global_policy.content under the 'scan_rules' key.
    """
    db = _db()
    try:
        gp = db.get(GlobalPolicy, 1)
        policy = json.loads(gp.content) if gp else {}
        rules  = policy.get("scan_rules", [])

        # Ensure rules is always a list (handle legacy dict format)
        if isinstance(rules, dict):
            rules = [
                {"name": k, **v} for k, v in rules.items()
            ]
            policy["scan_rules"] = rules

        if request.method == "POST":
            action = request.form.get("action")

            if action == "add":
                name     = request.form.get("name", "").strip()
                pattern  = request.form.get("pattern", "").strip()
                category = request.form.get("category", "PII").strip()
                severity = request.form.get("severity", "medium")
                flags    = request.form.get("flags", "").strip()
                post_val = request.form.get("post_validate", "").strip()

                if not name or not pattern:
                    flash("Name and regex pattern are required.", "danger")
                else:
                    # Validate the regex before saving
                    import re as _re
                    try:
                        _re.compile(pattern)
                    except _re.error as e:
                        flash(f"Invalid regex pattern: {e}", "danger")
                        return render_template("scan_rules.html",
                            username=session.get("username"),
                            role=session.get("role"),
                            rules=rules)

                    new_rule = {
                        "name":     name,
                        "pattern":  pattern,
                        "flags":    flags,
                        "category": category,
                        "severity": severity,
                    }
                    if post_val in ("luhn", "iban"):
                        new_rule["post_validate"] = post_val

                    rules.append(new_rule)
                    policy["scan_rules"] = rules
                    gp.content    = json.dumps(policy, indent=2)
                    gp.updated_by = session.get("user_id")
                    _audit(db, "scan_rules.add", "global_policy", name)
                    db.commit()
                    flash(f"Rule '{name}' added.", "success")

            elif action == "delete":
                rule_name = request.form.get("rule_name", "")
                rules = [r for r in rules if r.get("name") != rule_name]
                policy["scan_rules"] = rules
                gp.content    = json.dumps(policy, indent=2)
                gp.updated_by = session.get("user_id")
                _audit(db, "scan_rules.delete", "global_policy", rule_name)
                db.commit()
                flash(f"Rule '{rule_name}' deleted.", "success")

            elif action == "toggle_default":
                # Load built-in default rules and merge into policy
                default_rules = _get_default_scan_rules()
                existing_names = {r["name"] for r in rules}
                added = 0
                for r in default_rules:
                    if r["name"] not in existing_names:
                        rules.append(r)
                        added += 1
                policy["scan_rules"] = rules
                gp.content    = json.dumps(policy, indent=2)
                gp.updated_by = session.get("user_id")
                _audit(db, "scan_rules.load_defaults", "global_policy")
                db.commit()
                flash(f"Loaded {added} default rule(s).", "success")

            return redirect(url_for("dashboard.scan_rules"))

        return render_template("scan_rules.html",
            username=session.get("username"),
            role=session.get("role"),
            rules=rules,
        )
    finally:
        db.close()


def _get_default_scan_rules() -> list:
    """Built-in PII/secrets rules — admin can load these as a starting point."""
    return [
        {
            "name": "Email address",
            "pattern": r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            "flags": "i",
            "category": "PII",
            "severity": "medium",
        },
        {
            "name": "Sri Lanka NIC",
            "pattern": r"\b(?:\d{9}[VXvx]|\d{12})\b",
            "flags": "",
            "category": "PII",
            "severity": "high",
        },
        {
            "name": "Sri Lanka phone",
            "pattern": r"\b(?:\+?94[-\s]?\d{2}[-\s]?\d{7}|0\d{2}[-\s]?\d{7})\b",
            "flags": "",
            "category": "PII",
            "severity": "medium",
        },
        {
            "name": "Credit card number",
            "pattern": r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)",
            "flags": "",
            "category": "Financial",
            "severity": "critical",
            "post_validate": "luhn",
        },
        {
            "name": "IBAN",
            "pattern": r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){10,30}\b",
            "flags": "i",
            "category": "Financial",
            "severity": "high",
            "post_validate": "iban",
        },
        {
            "name": "AWS Access Key",
            "pattern": r"\bAKIA[0-9A-Z]{16}\b",
            "flags": "",
            "category": "Secrets",
            "severity": "critical",
        },
        {
            "name": "Private key header",
            "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            "flags": "",
            "category": "Secrets",
            "severity": "critical",
        },
        {
            "name": "GitHub PAT",
            "pattern": r"\bghp_[0-9A-Za-z]{36}\b",
            "flags": "",
            "category": "Secrets",
            "severity": "critical",
        },
        {
            "name": "Passport number",
            "pattern": r"\b[A-Z]{2,3}\d{6,9}\b",
            "flags": "i",
            "category": "PII",
            "severity": "high",
        },
        {
            "name": "US Social Security Number",
            "pattern": r"\b(?!000|666|9)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b",
            "flags": "",
            "category": "PII",
            "severity": "critical",
        },
    ]


# ── DLP Scan Results ──────────────────────────────────────────────────────────

@dashboard.route("/scan-results")
@session_required
def scan_results():
    """
    Dedicated view for DLP scanner findings.
    Shows SCAN-type alerts grouped and filterable by agent, severity, rule matched.
    """
    db = _db()
    try:
        q = db.query(Alert).filter(Alert.type == "SCAN")

        f_client   = request.args.get("client_id", "")
        f_severity = request.args.get("severity", "")
        f_reviewed = request.args.get("reviewed", "")
        f_rule     = request.args.get("rule", "").strip()

        if f_client:            q = q.filter(Alert.client_id == f_client)
        if f_severity:          q = q.filter(Alert.severity == f_severity)
        if f_reviewed == "yes": q = q.filter_by(reviewed=True)
        if f_reviewed == "no":  q = q.filter_by(reviewed=False)

        total    = q.count()
        page     = int(request.args.get("page", 1))
        per_page = 20
        items    = (
            q.order_by(Alert.received_at.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )

        # Parse details JSON and filter by rule name if requested
        results = []
        for a in items:
            try:
                details = json.loads(a.details) if a.details else {}
            except Exception:
                details = {}

            findings = details.get("findings", [])

            # Filter by rule name if provided
            if f_rule:
                findings = [
                    f for f in findings
                    if f_rule.lower() in f.get("rule", "").lower()
                ]
                if not findings and f_rule:
                    continue

            results.append({
                "id":          a.id,
                "client_id":   a.client_id,
                "severity":    a.severity,
                "file_path":   a.file_path,
                "received_at": a.received_at.isoformat() if a.received_at else "",
                "reviewed":    a.reviewed,
                "findings_count": details.get("findings_count", len(findings)),
                "rules_matched":  details.get("rules_matched", []),
                "findings":       findings,
            })

        # Summary stats
        critical = db.query(Alert).filter_by(type="SCAN", severity="critical", reviewed=False).count()
        high     = db.query(Alert).filter_by(type="SCAN", severity="high",     reviewed=False).count()
        unreviewed = db.query(Alert).filter_by(type="SCAN", reviewed=False).count()

        # All unique rule names seen across SCAN alerts (for filter dropdown)
        all_rules = set()
        for a in db.query(Alert).filter_by(type="SCAN").all():
            try:
                d = json.loads(a.details) if a.details else {}
                for r in d.get("rules_matched", []):
                    all_rules.add(r)
            except Exception:
                pass

        clients = db.query(Client).order_by(Client.hostname).all()

        return render_template("scan_results.html",
            username=session.get("username"),
            role=session.get("role"),
            results=results,
            total=total,
            page=page,
            per_page=per_page,
            pages=(total + per_page - 1) // per_page,
            clients=clients,
            all_rules=sorted(all_rules),
            f_client=f_client,
            f_severity=f_severity,
            f_reviewed=f_reviewed,
            f_rule=f_rule,
            critical=critical,
            high=high,
            unreviewed=unreviewed,
        )
    finally:
        db.close()


@dashboard.route("/scan-results/<alert_id>/review", methods=["POST"])
@session_required
@dashboard_role_required("admin", "analyst")
def review_scan_result(alert_id):
    db = _db()
    try:
        alert = db.get(Alert, alert_id)
        if alert:
            alert.reviewed    = True
            alert.reviewed_by = session.get("user_id")
            alert.reviewed_at = utcnow()
            _audit(db, "scan_result.review", "alert", alert_id)
            db.commit()
            flash("Scan result marked as reviewed.", "success")
        return redirect(request.referrer or url_for("dashboard.scan_results"))
    finally:
        db.close()


# ── Scan Path Manager ─────────────────────────────────────────────────────────

@dashboard.route("/scan-paths", methods=["GET", "POST"])
@session_required
@dashboard_role_required("admin")
def scan_paths():
    """
    Manage DLP scan paths in global policy and per-agent policies.
    Global scan paths apply to all agents.
    Per-agent paths are merged on top for specific agents.
    """
    db = _db()
    try:
        gp     = db.get(GlobalPolicy, 1)
        policy = json.loads(gp.content) if gp else {}

        if request.method == "POST":
            action    = request.form.get("action")
            path      = request.form.get("path", "").strip()
            scope     = request.form.get("scope", "global")
            client_id = request.form.get("client_id", "").strip()

            if action == "add":
                if not path:
                    flash("Path is required.", "danger")
                    return redirect(url_for("dashboard.scan_paths"))

                if scope == "global":
                    # Add to global policy scan_paths
                    paths = policy.get("scan_paths", [])
                    if path in paths:
                        flash(f"Path already exists in global scan paths.", "warning")
                    else:
                        paths.append(path)
                        policy["scan_paths"] = paths
                        gp.content    = json.dumps(policy, indent=2)
                        gp.updated_by = session.get("user_id")
                        _audit(db, "scan_paths.add_global", "global_policy", path)
                        db.commit()
                        flash(f"Global scan path added: {path}", "success")

                elif scope == "agent" and client_id:
                    # Add to per-agent policy scan_paths
                    client = db.get(Client, client_id)
                    if not client:
                        flash("Agent not found.", "danger")
                        return redirect(url_for("dashboard.scan_paths"))

                    pol = db.query(Policy).filter_by(client_id=client_id).first()
                    if pol:
                        agent_policy = json.loads(pol.content)
                    else:
                        agent_policy = {}
                        pol = Policy(
                            client_id=client_id,
                            content="{}",
                            updated_by=session.get("user_id"),
                        )
                        db.add(pol)

                    agent_paths = agent_policy.get("scan_paths", [])
                    if path in agent_paths:
                        flash(f"Path already exists for {client.hostname}.", "warning")
                    else:
                        agent_paths.append(path)
                        agent_policy["scan_paths"] = agent_paths
                        pol.content    = json.dumps(agent_policy, indent=2)
                        pol.updated_by = session.get("user_id")
                        _audit(db, "scan_paths.add_agent", "policy", client_id,
                               {"path": path, "hostname": client.hostname})
                        db.commit()
                        flash(f"Scan path added for {client.hostname}: {path}", "success")

            elif action == "remove_global":
                paths = policy.get("scan_paths", [])
                if path in paths:
                    paths.remove(path)
                    policy["scan_paths"] = paths
                    gp.content    = json.dumps(policy, indent=2)
                    gp.updated_by = session.get("user_id")
                    _audit(db, "scan_paths.remove_global", "global_policy", path)
                    db.commit()
                    flash(f"Global scan path removed: {path}", "success")

            elif action == "remove_agent":
                if client_id:
                    pol = db.query(Policy).filter_by(client_id=client_id).first()
                    if pol:
                        agent_policy = json.loads(pol.content)
                        agent_paths  = agent_policy.get("scan_paths", [])
                        if path in agent_paths:
                            agent_paths.remove(path)
                            agent_policy["scan_paths"] = agent_paths
                            pol.content    = json.dumps(agent_policy, indent=2)
                            pol.updated_by = session.get("user_id")
                            _audit(db, "scan_paths.remove_agent", "policy", client_id,
                                   {"path": path})
                            db.commit()
                            flash(f"Agent scan path removed: {path}", "success")

            return redirect(url_for("dashboard.scan_paths"))

        # Build per-agent path list
        global_paths = policy.get("scan_paths", [])
        clients      = db.query(Client).order_by(Client.hostname).all()

        agent_paths = []
        for c in clients:
            pol = db.query(Policy).filter_by(client_id=c.id).first()
            if pol:
                try:
                    ap = json.loads(pol.content).get("scan_paths", [])
                except Exception:
                    ap = []
            else:
                ap = []
            if ap:
                agent_paths.append({
                    "client_id": c.id,
                    "hostname":  c.hostname,
                    "paths":     ap,
                })

        return render_template("scan_paths.html",
            username=session.get("username"),
            role=session.get("role"),
            global_paths=global_paths,
            agent_paths=agent_paths,
            clients=[c.to_dict() for c in clients],
        )
    finally:
        db.close()