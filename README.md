# SMB DLP Solution

A lightweight Python-based Data Loss Prevention (DLP) system with integrated
File Integrity Monitoring (FIM), built for Small and Medium Businesses.

## Project Structure

```
smb_dlp_solution/
├── agent/                  # Endpoint agent (runs on client machines)
│   ├── agent.py            # Orchestrator (TODO)
│   ├── scanner.py          # DLP file content scanner (TODO)
│   ├── fim_monitor.py      # SHA256 file integrity monitor
│   ├── usb_monitor.py      # USB device monitor (Windows - WMI fast)
│   ├── policy_sync.py      # Policy sync from server (TODO)
│   ├── alert_sender.py     # Alert sender with offline queue
│   ├── client_register.py  # Client registration
│   ├── logger.py           # Structured logging (TODO)
│   ├── config/             # Runtime config (gitignore fim_baseline.json)
│   ├── queue/              # Offline alert queue
│   ├── tests/              # Agent unit tests
│   └── usb_monitor_variants/  # Alternative USB monitor implementations
│
├── server/                 # Central server (Flask REST API + Dashboard)
│   ├── app.py              # Main Flask app with blueprints (TODO - merge api+dashboard)
│   ├── api.py              # REST API (current working version)
│   ├── dashboard.py        # Dashboard routes (current working version)
│   ├── db.py               # SQLite database layer
│   ├── auth.py             # JWT auth (TODO)
│   ├── models.py           # DB models (TODO)
│   ├── templates/          # Jinja2 HTML templates
│   ├── static/             # CSS, JS, images
│   ├── policies/           # Policy JSON files
│   └── config/             # Server configuration
│
└── tests/                  # Project-level integration tests
    └── sample_data/        # Test files with synthetic PII

```

## Quick Start

### Server
```bash
cd server
pip install flask flask-restful requests
python api.py        # REST API on port 5001
python dashboard.py  # Dashboard on port 5002
```

### Agent (Windows)
```bash
cd agent
pip install requests psutil pywin32 wmi
python client_register.py
python fim_monitor.py
python usb_monitor.py
```

## Configuration
- `agent/config/policy.json` — DLP scan rules and paths
- `agent/config/fim_config.json` — FIM monitored folder path
- `agent/config/fim_baseline.json` — Auto-generated hash baseline (machine-specific, gitignore)
- `agent/queue/unsent_alerts.json` — Offline alert queue (auto-managed)
