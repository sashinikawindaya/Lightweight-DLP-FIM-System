# SMB DLP Solution

A lightweight Python-based Data Loss Prevention (DLP) system with integrated
File Integrity Monitoring (FIM), built for Small and Medium Businesses.

# USER GUIDE
 
## A.1 System Overview
 
This user guide describes the installation, configuration, and operation of the SMB DLP Solution — a lightweight endpoint security monitoring system comprising a central Flask-based server and a Python-based endpoint agent. The server must be installed and running before any agents are deployed.
 
---
 
## A.2 Minimum Platform Requirements
 
### Server
| Component | Minimum Requirement |
|---|---|
| Operating System | Ubuntu 22.04 LTS / CentOS Stream 9 or later |
| CPU | Dual-core, 1.5 GHz or higher |
| RAM | 4 GB |
| Disk | 20 GB free space |
| Python | 3.9 or later |
| Network | Static IP or DNS name accessible by all endpoints |
 
### Endpoint Agent (Windows)
| Component | Minimum Requirement |
|---|---|
| Operating System | Windows 10 (64-bit) or later |
| CPU | Any modern dual-core CPU |
| RAM | 2 GB |
| Disk | 200 MB free space |
| Python | 3.9 or later (installed by the installer script) |
| Network | Outbound HTTPS access to server IP/port |
 
---
 
## A.3 Server Installation
 
### Step 1 — Clone or copy the project files to the server
 
Place the `smb_dlp_solution/server/` directory in your chosen installation path, for example `/opt/smb_dlp/server/`.
 
### Step 2 — Install Python dependencies
 
```bash
cd /opt/smb_dlp/server
python3 -m venv venv
source venv/bin/activate
pip install flask sqlalchemy flask-sqlalchemy pyjwt bcrypt pyotp
```
 
### Step 3 — Configure the server
 
The server reads its database URI from the `DATABASE_URL` environment variable. Set it before starting:
 
```bash
export DATABASE_URL="sqlite:///dlp.db"          # development (default)
export JWT_SECRET_KEY="your-strong-secret-key"  # required for token signing
```
 
For production PostgreSQL:
```bash
export DATABASE_URL="postgresql://username:password@localhost:5432/dlp_db"
```
 
### Step 4 — Initialise the database and start the server
 
```bash
source venv/bin/activate
python run.py
```
 
The database schema is created automatically on first run via `Base.metadata.create_all()`. An initial admin account can be created via the dashboard on first login.
 
### Step 5 — Start the server
 
```bash
python run.py
```
 
For production, it is recommended to run the server behind a reverse proxy (Nginx or Apache) with a valid TLS certificate. A systemd unit file for the server is provided at `server/smb_dlp_server.service`.
 
To install as a systemd service:
```bash
sudo cp smb_dlp_server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable smb_dlp_server
sudo systemctl start smb_dlp_server
```
 
---
 
## A.4 Agent Installation — Windows (Automated)
 
The Windows installer script handles all steps automatically.
 
### Prerequisites
- Windows 10 or later
- Administrator privileges
- Network access to the server
### Step 1 — Copy the installer and agent files to the endpoint
 
Copy the entire `smb_dlp_solution/agent/` directory and `smb_dlp_solution/installer/install_windows.bat` to the target Windows machine.
 
### Step 2 — Run the installer
 
Open a Command Prompt as Administrator, navigate to the directory containing `install_windows.bat`, and run:
 
```bat
install_windows.bat http://<SERVER_IP>:5000
```
 
Replace `<SERVER_IP>` with the IP address or hostname of the server. If HTTPS is configured, use `https://`.
 
The installer will:
1. Check for Python 3.9+ and install it silently if not present
2. Install all required Python packages via pip
3. Write the server URL into `config/agent_config.json`
4. Install the agent as a Windows service named `SMBDLPAgent` using NSSM
5. Start the service immediately
### Step 3 — Verify installation
 
In the Services panel (`services.msc`), confirm that `SMBDLPAgent` is listed with status **Running**. The agent will automatically register with the server on first start. The registered endpoint will appear in the dashboard within 30 seconds.
 
---
 
## A.5 Agent Installation — Linux (Automated)
 
### Step 1 — Copy the agent files and installer to the endpoint
 
Copy the `agent/` directory and `installer/install_linux.sh` to the target Linux machine.
 
### Step 2 — Run the installer
 
```bash
chmod +x install_linux.sh
sudo ./install_linux.sh http://<SERVER_IP>:5000
```
 
The installer will:
1. Create a Python virtual environment in `/opt/smb_dlp_agent/`
2. Install all required packages
3. Write the server URL into `agent_config.json`
4. Write and enable a systemd unit file (`smb-dlp-agent.service`)
5. Start the agent service immediately
### Step 3 — Verify installation
 
```bash
sudo systemctl status smb-dlp-agent
```
 
The output should show `Active: active (running)`.
 
---
 
## A.6 Accessing the Administrative Dashboard
 
Open a web browser and navigate to:
 
```
http://<SERVER_IP>:5000
```
 
Or, if HTTPS is configured:
 
```
https://<SERVER_DOMAIN>
```
 
Log in using the administrator credentials configured during server initialisation. If MFA was enabled during setup, enter the TOTP code from your authenticator application after the password step.
 
---
 
## A.7 Using the Dashboard
 
### Viewing Alerts
 
Navigate to **Alerts** in the left sidebar. The alert list displays all security events received from registered endpoints. Use the filter controls at the top of the page to filter by:
- Severity (Low / Medium / High / Critical)
- Alert type (DLP / FIM / USB)
- Client (select from registered endpoints)
- Date range
Click any alert row to expand the full event details including the affected file path, triggering pattern, and raw event metadata.
 
### Managing Clients
 
Navigate to **Clients** to view all registered endpoint agents. Each row shows the client hostname, operating system, IP address, agent version, and last-seen timestamp. Clients that have not sent a heartbeat within the configured threshold are highlighted in amber.
 
### Managing Policies
 
Navigate to **Policies** to create, edit, or delete monitoring policies. Each policy contains:
 
- **Scan directories** — comma-separated list of paths to scan for sensitive content
- **Keywords** — plain-text keywords to detect during content scanning
- **Regex patterns** — regular expression patterns for structured data (e.g., credit card numbers, NIC numbers)
- **FIM paths** — files and directories to monitor for integrity changes
- **USB allowlist** — serial numbers of permitted USB storage devices
- **Scan interval** — time in seconds between content scan cycles
- **Client assignment** — assign a policy to specific clients or set as the global default
After saving a policy, it will be retrieved by assigned agents on their next synchronisation cycle (within the configured interval, default five minutes).
 
### System Settings
 
Navigate to **Settings** to change the administrator password, enable or disable MFA, and configure system-wide parameters such as the heartbeat timeout threshold.
 
---
 
## A.8 Uninstalling the Agent
 
### Windows
```bat
sc stop SMBDLPAgent
nssm remove SMBDLPAgent confirm
```
Then delete the agent directory.
 
### Linux
```bash
sudo systemctl stop smb-dlp-agent
sudo systemctl disable smb-dlp-agent
sudo rm /etc/systemd/system/smb-dlp-agent.service
sudo systemctl daemon-reload
sudo rm -rf /opt/smb_dlp_agent
```
 
---
 
## A.9 Troubleshooting
 
| Symptom | Likely Cause | Resolution |
|---|---|---|
| Agent does not appear in dashboard after install | Server URL incorrect in `config/agent_config.json` | Check `config/agent_config.json`; re-run installer with correct URL |
| Alerts not appearing on dashboard | Server unreachable or network error | Check `queue/unsent_alerts.json` on agent; verify server is accessible |
| USB not detected | pywin32 not installed correctly | Re-run `pip install pywin32` and run `python pywin32_postinstall.py -install` as admin |
| FIM not detecting changes | Monitored path not in policy | Check policy FIM paths; confirm policy has synced to agent |
| Dashboard login fails | Incorrect password or MFA code | Reset password via server CLI: `python run.py --reset-password` |
| High CPU during scan | Very large files in scan path | Increase `min_scan_interval` in policy or add large files to exclusion list |
 
---