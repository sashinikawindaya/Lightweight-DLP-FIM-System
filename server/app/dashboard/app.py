from flask import Flask, render_template, request, redirect, url_for, session, flash
from functools import wraps
import os
import secrets
import ssl
import sys
from user_auth import loginUser, api_headers, API_BASE, API_VERIFY
import requests


app = Flask(__name__)

# Signs the session cookie. Anyone who knows it can forge a signed-in session,
# so it comes from the environment, never from the source code.
_secret = os.environ.get("DASHBOARD_SECRET_KEY", "").strip()
if not _secret:
    # Fallback for local development: a random key that lasts until the dashboard
    # restarts (everyone is signed out on restart). Set the variable to keep sessions.
    _secret = secrets.token_hex(32)
    print("[!] DASHBOARD_SECRET_KEY is not set; using a temporary random key. "
          "Sessions will end when the dashboard restarts.")
elif len(_secret) < 32:
    raise RuntimeError("DASHBOARD_SECRET_KEY is too short; use at least 32 random characters.")
app.secret_key = _secret

# The dashboard is served over HTTPS only, so the session cookie must never travel over plain HTTP,
# can't be read by page scripts, and isn't sent on cross-site form posts.
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

@app.after_request
def security_headers(resp):
    # Tell browsers to use HTTPS for this site from now on (1 year), and not to frame the dashboard.
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    return resp


@app.route("/")
def baseRoute():
    return "<p>Hello World!</p>"

def login_required(view):
    """Send anyone who isn't signed in to the login page, then back here afterwards."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapped

def _safe_next(target):
    """Only follow redirects to paths on this site (blocks //evil.com and http://... targets)."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("dashboard")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        payload = {
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", "")
        }
        result = loginUser(payload)

        if result["status"] == "true":
            session.clear()  # drop anything from before sign-in
            session["user"] = result["user"]["username"]
            return redirect(_safe_next(request.args.get("next")))

        error = result.get("error")
        if error == "invalid_credentials":
            flash("Invalid username or password.", "danger")
        elif error in ("api_key_rejected", "api_not_configured"):
            # A setup problem, not the user's fault: details go to the server log only.
            print(f"[!] Login failed: {error}. Check DLP_DASHBOARD_API_KEY on the dashboard and the API.")
            flash("Sign-in is unavailable: the dashboard is not authorised with the API. Contact your administrator.", "warning")
        else:
            flash("Could not reach the authentication server. Try again shortly.", "warning")

    return render_template("login.html")

@app.route("/signin")
def signin():
    return "<p>Signin!</p>"

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

@app.route("/alerts")
@login_required
def alertsView():
    alerts = []
    try:
        r = requests.get(f"{API_BASE}/alerts", headers=api_headers(), verify=API_VERIFY, timeout=8)
        r.raise_for_status()
        payload = r.json() or {}
        # support either {"data":[...]} or just [...]
        alerts = payload.get("data", payload if isinstance(payload, list) else [])
    except requests.RequestException as e:
        flash(f"Could not load alerts: {e}", "danger")

    return render_template("alerts.html", alerts=alerts)

@app.route("/clients")
@login_required
def clients():
    api_url = f"{API_BASE}/clients"
    clients = []
    try:
        r = requests.get(api_url, headers=api_headers(), verify=API_VERIFY, timeout=5)
        r.raise_for_status()
        payload = r.json() or {}
        clients = payload.get("data", [])
    except requests.RequestException as e:
        flash(f"Could not load clients: {e}", "danger")

    return render_template("clients.html", clients=clients)

def tls_context():
    """HTTPS settings: DLP_TLS_CERT / DLP_TLS_KEY, or server/certs/server.crt and server.key."""
    certs = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "certs")
    cert = os.environ.get("DLP_TLS_CERT") or os.path.join(certs, "server.crt")
    key = os.environ.get("DLP_TLS_KEY") or os.path.join(certs, "server.key")
    if not (os.path.isfile(cert) and os.path.isfile(key)):
        sys.exit(f"[!] TLS certificate not found ({os.path.normpath(cert)}).\n"
                 "    Run: python server/make_certs.py   (or set DLP_TLS_CERT and DLP_TLS_KEY)")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx

def debug_mode(host):
    """
    Debug mode is OFF unless DLP_DEBUG=1. When on, Flask shows an interactive debugger
    on errors that lets anyone who can open the page run code on this machine, so it's
    only allowed while the server listens on this machine alone (127.0.0.1 / localhost).
    """
    if os.environ.get("DLP_DEBUG", "").strip().lower() not in ("1", "true", "yes"):
        return False
    if host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit(f"[!] DLP_DEBUG is on but the server would listen on {host}. Debug mode lets anyone "
                 "who can reach it run code here, so it's only allowed on 127.0.0.1. Unset DLP_DEBUG.")
    print("[!] Debug mode is ON (DLP_DEBUG=1). For local development only.")
    return True

if __name__ == "__main__":
    # 127.0.0.1 = this machine only. Set DLP_DASHBOARD_HOST=0.0.0.0 to open it to the network.
    host = os.environ.get("DLP_DASHBOARD_HOST", "127.0.0.1")
    port = int(os.environ.get("DLP_DASHBOARD_PORT", "5002"))
    app.run(host=host, port=port, debug=debug_mode(host), ssl_context=tls_context())