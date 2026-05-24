# MOJ Monitor

## What is in this project
- `backend/`: FastAPI backend, auth pages, dashboard APIs, risk scoring, and DB models.
- `frontend/`: Jinja templates + static JS/CSS rendered by backend.
- `agent/`: Windows endpoint agent that monitors folders/security signals and sends telemetry.

## Run the backend/dashboard
1. Create venv in project root:
   - `python -m venv .venv`
   - `.venv\Scripts\activate`
2. Install backend deps:
   - `pip install -r backend\requirements.txt`
3. Copy env sample:
   - `copy backend\.env.sample backend\.env`
4. Start backend:
   - `cd backend`
   - `python -m uvicorn app:app --host 0.0.0.0 --port 8000`
5. Open dashboard:
   - `http://127.0.0.1:8000/dashboard`

## Run the Windows endpoint agent
1. In another terminal:
   - `.venv\Scripts\activate`
   - `pip install -r agent\requirements.txt`
2. Prepare agent config:
   - `copy agent\agent-config.sample.json agent\agent-config.json`
   - Update `server_url`, `watched_folders`, and auth API key.
3. Start the agent:
   - `cd agent`
   - `python agent.py`

### Agent behavior
- Registers once at `/api/v1/agent/register` and stores returned `device_token` in `agent-config.json`.
- Sends heartbeats to `/api/v1/agent/heartbeat`.
- Sends event payloads to `/api/v1/agent/events` (falls back to API key auth when token is absent).
- Stores unsent payloads in local queue file `agent/queue/pending_events.jsonl` and retries automatically.

## New backend endpoints for endpoint agents
- `POST /api/v1/agent/register`
- `POST /api/v1/agent/heartbeat`
- `POST /api/v1/agent/events`
- `GET /api/v1/devices/status`

## Windows service scaffolding
- `agent/windows_service_stub.py` is included as a scaffold.
- Next step is implementing a `pywin32` `ServiceFramework` wrapper that calls `windows_endpoint_agent.run()`.
