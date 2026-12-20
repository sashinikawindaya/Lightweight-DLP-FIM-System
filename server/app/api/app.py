from flask import Flask, g
from flask_restful import Api, Resource, reqparse
import os
import ssl
import sys
import uuid
from db import (init_db, alert_insert, client_insert, client_get, client_get_by_key_hash, client_enroll,
                alerts_get_all, clients_get_all, user_verify)
from auth import (require_api_key, require_client_key, presented_key, is_enrollment_key,
                  new_client_key, hash_client_key, API_KEYS, CLIENT_KEY_PREFIX)

init_db()

app = Flask(__name__)
api = Api(app)

class Hello(Resource):
    def get(self):
        return {"message": "Hello, API is working!"}

class ClientRegisterResource(Resource):
    def __init__(self):
        # Parser for POST /register  (JSON body)
        self.post_parser = reqparse.RequestParser()
        self.post_parser.add_argument("client_id", type=str, required=False, location="json")
        self.post_parser.add_argument("hostname", type=str, required=True,  location="json", help="hostname is required")
        self.post_parser.add_argument("os", type=str, required=True,  choices=("Windows", "Linux", "macOS"), location="json")
        self.post_parser.add_argument("osVersion", type=str, required=True, location="json")
        self.post_parser.add_argument("ip", type=str, required=False, location="json")
        self.post_parser.add_argument("version", type=str, required=False, location="json", default="1.0")

        # Parser for GET /register?client_id=...  (query string)
        self.get_parser = reqparse.RequestParser()
        self.get_parser.add_argument("client_id", type=str, required=True, location="args", help="client_id is required to fetch client data")

    def post(self):
        """
        Two cases, decided by the key sent:
          - an agent's OWN key: update that agent's details (it can only touch itself).
          - the ENROLLMENT key: sign up a new agent and return its own key, once.
            An agent that already has a key can't be enrolled again (that would let
            anyone with the enrollment key take over its identity); an admin must
            reset it first with manage_clients.py.
        """
        args = self.post_parser.parse_args()
        key = presented_key()
        hostname = args.get("hostname")
        os = args.get("os")
        osVersion = args.get("osVersion")
        ip = args.get("ip")
        version = args.get("version")

        def client_info(client_id):
            return {"client_id": client_id, "hostname": hostname, "os": os,
                    "osVersion": osVersion, "ip": ip, "version": version}

        # --- Existing agent updating itself with its own key
        if key.startswith(CLIENT_KEY_PREFIX):
            client = client_get_by_key_hash(hash_client_key(key))
            if client is None:
                return {"message": "Missing or invalid client key", "error": "invalid_client_key"}, 403
            if client["revoked"]:
                return {"message": "This client has been revoked", "error": "client_revoked"}, 403
            if args.get("client_id") and args["client_id"] != client["client_id"]:
                return {"message": "client_id does not match this key", "error": "client_mismatch"}, 403
            client_insert(client["client_id"], hostname, os, osVersion, ip, version)
            return {"message": "client updated", "client": client_info(client["client_id"])}, 200

        # --- New agent enrolling with the shared enrollment key
        if not API_KEYS.get("agent"):
            return {"message": "API not configured: DLP_AGENT_API_KEY is not set on the server"}, 503
        if not is_enrollment_key(key):
            return {"message": "Missing or invalid API key"}, 403

        client_id = args.get("client_id") or str(uuid.uuid4())  # generate if not supplied
        existing = client_get(client_id)
        if existing and existing["revoked"]:
            return {"message": "This client has been revoked", "error": "client_revoked"}, 403
        if existing and existing["api_key_hash"]:
            return {"message": "This client is already enrolled; an admin must reset it before it can enroll again",
                    "error": "already_enrolled"}, 409

        client_key = new_client_key()
        if not client_enroll(client_id, hostname, os, osVersion, ip, version, hash_client_key(client_key)):
            # Another request enrolled or revoked it in the meantime.
            return {"message": "This client is already enrolled", "error": "already_enrolled"}, 409

        # The only time the key is ever sent: the server keeps just its hash.
        return {"message": "client registered", "client": client_info(client_id), "client_key": client_key}, 201

    @require_api_key("dashboard")
    def get(self):
        pass

class ClientsResource(Resource):
    @require_api_key("dashboard")
    def get(self):
        return {"data" : clients_get_all()}

class AlertResource(Resource):
    def __init__(self):
        self.parser = reqparse.RequestParser()
        self.parser.add_argument("alert_id", type=str, required=True, help="Alert ID is required")
        self.parser.add_argument("client_id", type=str, required=False)  # optional: the key decides the client
        self.parser.add_argument("type", type=str, required=True, help="Alert type is required")
        self.parser.add_argument("file_path", type=str)
        self.parser.add_argument("severity", type=str, choices=("low", "medium", "high", "critical"), default="low")
        self.parser.add_argument("details", type=dict, location="json")  # accept JSON object

    @require_client_key
    def post(self):
        args = self.parser.parse_args()
        alert_id = args.get("alert_id")
        alert_type  = args.get("type")
        file_path  = args.get("file_path")
        severity  = args.get("severity")
        details  = args.get("details")

        # The alert belongs to whoever owns the key, never to a client_id the sender claims.
        client_id = g.client["client_id"]
        if args.get("client_id") and args["client_id"] != client_id:
            return {"message": "client_id does not match this key", "error": "client_mismatch"}, 403
        args["client_id"] = client_id

        if not alert_insert(alert_id, client_id, alert_type, file_path, severity, details):
            # Alerts are write-once, so an existing alert can't be replaced or tampered with.
            return {"message": "An alert with this alert_id already exists", "error": "duplicate_alert"}, 409

        return {"message": "Alert received", "alert": args}, 201

class AlertsResource(Resource):
    def __init__(self):
        pass

    @require_api_key("dashboard")
    def get(self):
        return {"data" : alerts_get_all()}

class UserLogin(Resource):
    def __init__(self):
        self.parser = reqparse.RequestParser()
        self.parser.add_argument("username", type=str, required=True, help="Login username is required")
        self.parser.add_argument("password", type=str, required=True, help="Password is required")

    @require_api_key("dashboard")
    def post(self):
        args = self.parser.parse_args()
        user = user_verify(args.get("username"), args.get("password"))
        if user is None:
            # Same message for unknown user and wrong password, so it doesn't reveal which users exist.
            return {"status": "false", "message": "Invalid username or password"}, 401

        return {"status": "true", "user": {"username": user["username"], "email": user["email"]}}, 200

api.add_resource(Hello, "/status")
api.add_resource(ClientRegisterResource, "/client-register")
api.add_resource(AlertResource, "/alert")
api.add_resource(AlertsResource, "/alerts")
api.add_resource(UserLogin, "/login")
api.add_resource(ClientsResource, "/clients")

def tls_context():
    """
    HTTPS settings. Certificate and key come from DLP_TLS_CERT / DLP_TLS_KEY, or
    server/certs/server.crt and server.key (made by server/make_certs.py).
    The API refuses to start without them rather than fall back to plain HTTP,
    because keys and alerts would then cross the network unencrypted.
    """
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
    # 127.0.0.1 = this machine only. Set DLP_API_HOST=0.0.0.0 so agents on other machines can connect.
    host = os.environ.get("DLP_API_HOST", "127.0.0.1")
    port = int(os.environ.get("DLP_API_PORT", "5001"))
    app.run(host=host, port=port, debug=debug_mode(host), ssl_context=tls_context())
