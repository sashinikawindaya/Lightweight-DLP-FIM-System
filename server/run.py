"""
run.py — Entry point for the SMB DLP+FIM Server.

Starts one Flask app with two blueprints:
  /api/*       → api.py     (REST API for agents + dashboard JS)
  /*           → dashboard.py (HTML dashboard routes)

Usage:
  python run.py
  DATABASE_URL=postgresql://user:pass@host/dlp python run.py
"""

import json
import os

from flask import Flask

from db import init_db


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")

    # Load config
    config_path = os.path.join(os.path.dirname(__file__), "config", "server.json")
    with open(config_path) as f:
        cfg = json.load(f)

    app.secret_key = os.getenv("JWT_SECRET", cfg.get("jwt_secret", "change-me-in-production"))
    app.config["JWT_SECRET"]    = app.secret_key
    app.config["SERVER_CONFIG"] = cfg

    # Register blueprints
    from api import api
    app.register_blueprint(api)

    from dashboard import dashboard
    app.register_blueprint(dashboard)

    return app


if __name__ == "__main__":
    # Initialise DB and seed default data on startup
    init_db()

    config_path = os.path.join(os.path.dirname(__file__), "config", "server.json")
    with open(config_path) as f:
        cfg = json.load(f)

    app = create_app()

    print(f"\n  SMB DLP Server starting on http://{cfg['host']}:{cfg['port']}")
    print(f"  Dashboard: http://localhost:{cfg['port']}/")
    print(f"  API:       http://localhost:{cfg['port']}/api/\n")

    app.run(
        host=cfg.get("host", "0.0.0.0"),
        port=cfg.get("port", 5000),
        debug=cfg.get("debug", False),
    )