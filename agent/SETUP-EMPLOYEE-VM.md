# Monitor only the employee VM

**Admin PC (this project):** run the dashboard server only — no agent.

**Employee VM:** run the agent only — it sends file and security data to the admin PC.

---

## 1. Admin PC — start server

Double-click **`start-server-only.bat`** (or run it from the project folder).

Note the port (usually **8000**). Find this PC’s LAN IP (example VirtualBox host-only):

```powershell
ipconfig
# e.g. 192.168.56.101 on VirtualBox Host-Only
```

Allow inbound TCP on that port in Windows Firewall on the **admin** PC.

Open the dashboard: `http://127.0.0.1:8000/`

Do **not** run `python agent.py` on the admin PC.

---

## 2. Employee VM — copy agent folder

Copy the whole `agent` folder to the VM (same files as in this repo):

- `agent.py`
- `windows_endpoint_agent.py`
- `windows_telemetry.py`
- `requirements.txt`
- (optional) `secure_docs` for testing

On the VM:

```powershell
cd C:\path\to\agent
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

---

## 3. Employee VM — config

Create `agent-config.json` (UTF-8, no BOM):

```json
{
  "server_url": "http://192.168.56.101:8000",
  "device_id": "win-employee1",
  "watched_folders": [
    "C:\\Users\\Public\\Documents"
  ],
  "polling_interval_sec": 10,
  "heartbeat_interval_sec": 30,
  "config_poll_interval_sec": 20,
  "verify_tls": false,
  "auth": {
    "api_key": "DEMO-KEY-CHANGE-ME",
    "device_token": ""
  },
  "queue_file": "queue/pending_events.jsonl",
  "hash_max_bytes": 2097152,
  "security_event_limit": 8,
  "defender_check_interval_sec": 15
}
```

Change `192.168.56.101` to your **admin PC LAN IP**.  
Keep `"device_id": "win-employee1"` (unique; do not leave empty).

---

## 4. Employee VM — run agent

```powershell
cd C:\path\to\agent
.\.venv\Scripts\activate
python agent.py
```

First run registers the device. Security posture updates about every 10 seconds.

---

## 5. Clean old devices on dashboard (optional)

If you previously ran an agent on the admin PC, remove extra rows on **Live dashboard** → **Remove device + logs** for `win-admin-pc` or duplicate GUID devices. Keep only **Employee1** / `win-employee1`.

---

## Quick test

1. On VM: create or change a file under `C:\Users\Public\Documents`.
2. On admin: **Activity log** / **FIM** should show the event.
3. On VM: disable Windows Firewall → within ~20s **Security Monitor** should show firewall **warn** for the employee device.
