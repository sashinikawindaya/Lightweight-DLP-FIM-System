"""Send one sample USB alert to the server, to check the agent -> API path works."""
from alert_sender import send_alert
from client_register import ensure_registered

if __name__ == "__main__":
    client_id, _ = ensure_registered(verbose=True)
    send_alert(
        client_id=client_id,
        alert_type="USB",
        file_path="",
        severity="low",
        details={"model": "Test USB drive", "serial": "TEST-0000", "size": 0, "action": "test"},
    )
