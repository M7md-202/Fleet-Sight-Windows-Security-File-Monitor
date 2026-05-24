from fastapi import FastAPI, Request, Header, HTTPException, Depends
from pathlib import Path

from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from sqlalchemy.orm import Session
from db import Base, engine, SessionLocal
from models import AgentReport, UserAccount, FolderWatch, ConnectedDevice, SecurityEvent, AuthChallenge
from datetime import datetime, timedelta
import json
import hashlib
import secrets
import os
import smtplib
from email.message import EmailMessage

try:
    from twilio.rest import Client as TwilioClient  # type: ignore[reportMissingImports]
except Exception:  # pragma: no cover - keeps app booting if dependency missing
    TwilioClient = None

API_KEYS = {"DEMO-KEY-CHANGE-ME"}  # change this later
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", SMTP_USERNAME or "no-reply@moj-monitor.local")
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
TWILIO_FROM_NUMBER = os.getenv("TWILIO_FROM_NUMBER", "")

Base.metadata.create_all(bind=engine)

_APP_DIR = Path(__file__).resolve().parent

app = FastAPI(title="MOJ Monitoring MVP")
app.add_middleware(SessionMiddleware, secret_key="CHANGE-THIS-SESSION-KEY", max_age=60 * 60 * 24)
templates = Jinja2Templates(directory=str(_APP_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(_APP_DIR / "static")), name="static")

def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def compute_risk(payload: dict) -> tuple[int, list]:
    score = 0
    alerts = []

    fw = payload.get("firewall", {})
    if fw.get("enabled_all_profiles") is False:
        score += 30
        alerts.append("Enable Firewall on all profiles.")

    defender = payload.get("defender", {})
    if defender.get("realtime_enabled") is False:
        score += 30
        alerts.append("Enable Windows Defender Real-time protection.")

    bitlocker = payload.get("bitlocker", {})
    if bitlocker.get("system_drive_protected") is False:
        score += 20
        alerts.append("Enable BitLocker on the system drive.")

    wu = payload.get("windows_update", {})
    if wu.get("last_update_days_ago") is not None and wu["last_update_days_ago"] > 30:
        score += 20
        alerts.append("Install pending Windows Updates.")

    # Document / File Integrity Monitoring
    doc_changes = payload.get("document_changes", [])
    if doc_changes:
        score += 40  # Spike the risk score if files are being tampered with
        alerts.append(f"Suspicious activity: {len(doc_changes)} file(s) modified. Verify authorization.")

    return min(score, 100), alerts


def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def _ensure_user(request: Request, db: Session) -> UserAccount:
    user_id = request.session.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Login required")
    user = db.get(UserAccount, user_id)
    if not user:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Invalid session")
    return user


def _classify_event(log_entry: str) -> tuple[str, str]:
    normalized = str(log_entry).lower()
    if "delete" in normalized or "removed" in normalized:
        return "availability", "high"
    if "access" in normalized or "open" in normalized or "read" in normalized:
        return "confidentiality", "medium"
    if "modify" in normalized or "changed" in normalized or "write" in normalized:
        return "integrity", "medium"
    return "integrity", "informational"


def _send_email(email: str, subject: str, body: str) -> None:
    if not SMTP_HOST or not SMTP_USERNAME or not SMTP_PASSWORD:
        print(f"[EMAIL-FALLBACK to {email}] {subject}: {body}")
        return
    message = EmailMessage()
    message["From"] = SMTP_FROM_EMAIL
    message["To"] = email
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as smtp:
        if SMTP_USE_TLS:
            smtp.starttls()
        smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
        smtp.send_message(message)


def _send_sms(phone: str, body: str) -> None:
    if not TWILIO_ACCOUNT_SID or not TWILIO_AUTH_TOKEN or not TWILIO_FROM_NUMBER or TwilioClient is None:
        print(f"[SMS-FALLBACK to {phone}] {body}")
        return
    client = TwilioClient(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
    client.messages.create(
        from_=TWILIO_FROM_NUMBER,
        to=phone,
        body=body,
    )


def _send_mfa_code(user: UserAccount, subject: str, message: str) -> str:
    channel = user.mfa_channel if user.mfa_channel in {"email", "sms"} else "email"
    if channel == "sms":
        if user.phone:
            _send_sms(user.phone, message)
            return "sms"
        channel = "email"
    _send_email(user.email, subject, message)
    return "email"


def _build_discovered_devices(db: Session) -> list[dict]:
    rows = db.query(AgentReport).order_by(AgentReport.received_at.desc()).limit(200).all()
    seen: set[str] = set()
    discovered = []
    for row in rows:
        if row.machine_id in seen:
            continue
        seen.add(row.machine_id)
        suffix = int(hashlib.md5(row.machine_id.encode("utf-8")).hexdigest(), 16) % 180 + 20
        discovered.append(
            {
                "machine_id": row.machine_id,
                "hostname": row.hostname,
                "ip_address": f"192.168.1.{suffix}",
            }
        )
    return discovered

@app.post("/ingest")
async def ingest(payload: dict, x_api_key: str = Header(default="")):
    if x_api_key not in API_KEYS:
        raise HTTPException(status_code=401, detail="Invalid API key")

    risk, alerts = compute_risk(payload)

    db: Session = SessionLocal()
    try:
        report = AgentReport(
            machine_id=payload.get("machine_id", "unknown"),
            hostname=payload.get("hostname", "unknown"),
            username=payload.get("username", "unknown"),
            received_at=datetime.utcnow(),
            firewall=json.dumps(payload.get("firewall", {})),
            defender=json.dumps(payload.get("defender", {})),
            bitlocker=json.dumps(payload.get("bitlocker", {})),
            windows_update=json.dumps(payload.get("windows_update", {})),
            risk_score=risk,
            document_logs=json.dumps(payload.get("document_changes", [])),
            recommendations=json.dumps(alerts)
        )
        db.add(report)
        db.flush()

        for entry in payload.get("document_changes", []) or []:
            category, severity = _classify_event(str(entry))
            event = SecurityEvent(
                machine_id=report.machine_id,
                hostname=report.hostname,
                category=category,
                action=str(entry).split(":")[0][:80],
                severity=severity,
                file_name=str(entry).split(":")[-1].strip()[:255],
                details=str(entry),
            )
            db.add(event)
        db.commit()

        if alerts or payload.get("document_changes"):
            summary_lines = [
                f"Device: {report.hostname} ({report.machine_id})",
                f"Risk score: {risk}/100",
                "",
                "Alerts:",
                *(alerts or ["None"]),
            ]
            if payload.get("document_changes"):
                summary_lines.extend(
                    [
                        "",
                        "File activity:",
                        *[str(change) for change in payload.get("document_changes", [])][:20],
                    ]
                )
            body = "\n".join(summary_lines)
            all_users = db.query(UserAccount).all()
            for account in all_users:
                _send_email(account.email, "MOJ Monitor security alert", body)
        return {"ok": True, "risk_score": risk, "alerts": alerts}
    finally:
        db.close()


def _load_dashboard_devices():
    db: Session = SessionLocal()
    try:
        rows = db.query(AgentReport).order_by(AgentReport.received_at.desc()).limit(200).all()
        latest = {}
        for r in rows:
            latest.setdefault(r.machine_id, r)

        devices = []
        for r in latest.values():
            if str(r.machine_id).startswith("browser-"):
                continue
            try:
                docs = json.loads(r.document_logs) if r.document_logs else []
            except Exception:
                docs = []

            try:
                recs = json.loads(r.recommendations) if r.recommendations else []
            except Exception:
                recs = []

            devices.append({
                "machine_id": r.machine_id,
                "hostname": r.hostname,
                "username": r.username,
                "received_at": r.received_at,
                "risk_score": r.risk_score,
                "document_logs": docs,
                "recommendations": recs,
            })

        devices.sort(key=lambda d: d["risk_score"], reverse=True)
        return devices
    finally:
        db.close()


def _device_stats(devices: list) -> dict:
    total = len(devices)
    high = sum(1 for d in devices if d["risk_score"] >= 60)
    med = sum(1 for d in devices if 30 <= d["risk_score"] < 60)
    low = sum(1 for d in devices if d["risk_score"] < 30)
    return {"total": total, "high": high, "med": med, "low": low}


@app.get("/auth", include_in_schema=False)
def auth_entry_redirect():
    """Auth UI is served from the dashboard in this MVP; keep /auth as a stable entry URL."""
    return RedirectResponse(url="/dashboard", status_code=302)


@app.get("/", response_class=HTMLResponse)
def landing(request: Request):
    return templates.TemplateResponse("landing.html", {"request": request})


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    db: Session = SessionLocal()
    user_id = request.session.get("user_id")
    user = db.get(UserAccount, user_id) if user_id else None
    has_accounts = db.query(UserAccount).count() > 0
    devices = _load_dashboard_devices() if user else []
    stats = _device_stats(devices) if user else {"total": 0, "high": 0, "med": 0, "low": 0}
    connected = []
    folders = []
    if user:
        connected_rows = db.query(ConnectedDevice).filter(ConnectedDevice.user_id == user.id, ConnectedDevice.is_active.is_(True)).all()
        folder_rows = db.query(FolderWatch).filter(FolderWatch.user_id == user.id).order_by(FolderWatch.created_at.desc()).all()
        connected = [{"machine_id": r.machine_id, "hostname": r.hostname, "ip_address": r.ip_address} for r in connected_rows]
        folders = [{"id": r.id, "display_name": r.display_name, "folder_path": r.folder_path} for r in folder_rows]
    db.close()
    auth_mode = None if user else ("login" if has_accounts else "register")
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "devices": devices,
            "stats": stats,
            "user": {"email": user.email, "mfa_channel": user.mfa_channel} if user else None,
            "auth_mode": auth_mode,
            "connected": connected,
            "folders": folders,
        },
    )


@app.post("/auth/register")
async def register(payload: dict, request: Request, db: Session = Depends(db_session)):
    if db.query(UserAccount).count() > 0:
        raise HTTPException(status_code=400, detail="Registration disabled after first account")
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", "")).strip()
    phone = str(payload.get("phone", "")).strip() or None
    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required")
    mfa_channel = str(payload.get("mfa_channel", "email")).strip().lower()
    if mfa_channel == "sms" and not phone:
        raise HTTPException(status_code=400, detail="Phone number is required when MFA channel is SMS")
    user = UserAccount(
        email=email,
        phone=phone,
        password_hash=_hash_password(password),
        mfa_channel=mfa_channel if mfa_channel in {"email", "sms"} else "email",
    )
    db.add(user)
    db.commit()
    request.session["user_id"] = user.id
    return {"ok": True}


@app.post("/auth/login")
async def login(payload: dict, db: Session = Depends(db_session)):
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", "")).strip()
    user = db.query(UserAccount).filter(UserAccount.email == email).first()
    if not user or user.password_hash != _hash_password(password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    code = f"{secrets.randbelow(900000) + 100000}"
    challenge = AuthChallenge(
        email=user.email,
        code=code,
        purpose="login",
        expires_at=datetime.utcnow() + timedelta(minutes=10),
    )
    db.add(challenge)
    db.commit()
    sent_via = _send_mfa_code(user, "MOJ login verification code", f"Code: {code}")
    return {"ok": True, "challenge_id": challenge.id, "channel": sent_via}


@app.post("/auth/verify")
async def verify_login(payload: dict, request: Request, db: Session = Depends(db_session)):
    challenge_id = int(payload.get("challenge_id", 0))
    code = str(payload.get("code", "")).strip()
    challenge = db.get(AuthChallenge, challenge_id)
    if not challenge or challenge.consumed or challenge.purpose != "login" or challenge.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Invalid or expired challenge")
    if challenge.code != code:
        raise HTTPException(status_code=401, detail="Invalid code")
    user = db.query(UserAccount).filter(UserAccount.email == challenge.email).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    challenge.consumed = True
    db.commit()
    request.session["user_id"] = user.id
    return {"ok": True}


@app.post("/auth/logout")
async def logout(request: Request):
    request.session.clear()
    return {"ok": True}


@app.post("/auth/forgot-password")
async def forgot_password(payload: dict, db: Session = Depends(db_session)):
    email = str(payload.get("email", "")).strip().lower()
    user = db.query(UserAccount).filter(UserAccount.email == email).first()
    if not user:
        return {"ok": True}
    code = f"{secrets.randbelow(900000) + 100000}"
    challenge = AuthChallenge(
        email=user.email,
        code=code,
        purpose="reset",
        expires_at=datetime.utcnow() + timedelta(minutes=15),
    )
    db.add(challenge)
    db.commit()
    _send_email(user.email, "MOJ password reset code", f"Reset code: {code}")
    return {"ok": True, "challenge_id": challenge.id}


@app.post("/auth/reset-password")
async def reset_password(payload: dict, db: Session = Depends(db_session)):
    challenge_id = int(payload.get("challenge_id", 0))
    code = str(payload.get("code", "")).strip()
    new_password = str(payload.get("new_password", "")).strip()
    challenge = db.get(AuthChallenge, challenge_id)
    if not challenge or challenge.consumed or challenge.purpose != "reset" or challenge.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Invalid or expired challenge")
    if challenge.code != code:
        raise HTTPException(status_code=401, detail="Invalid code")
    user = db.query(UserAccount).filter(UserAccount.email == challenge.email).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.password_hash = _hash_password(new_password)
    challenge.consumed = True
    db.commit()
    return {"ok": True}


@app.delete("/auth/account")
async def delete_account(payload: dict, request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    code = str(payload.get("code", "")).strip()
    challenge = (
        db.query(AuthChallenge)
        .filter(
            AuthChallenge.email == user.email,
            AuthChallenge.purpose == "delete",
            AuthChallenge.consumed.is_(False),
        )
        .order_by(AuthChallenge.created_at.desc())
        .first()
    )
    if not challenge or challenge.expires_at < datetime.utcnow() or challenge.code != code:
        raise HTTPException(status_code=401, detail="Invalid MFA code")
    challenge.consumed = True
    db.delete(user)
    db.commit()
    request.session.clear()
    return {"ok": True}


@app.post("/auth/account/mfa")
async def request_delete_account_mfa(request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    code = f"{secrets.randbelow(900000) + 100000}"
    challenge = AuthChallenge(
        email=user.email,
        code=code,
        purpose="delete",
        expires_at=datetime.utcnow() + timedelta(minutes=10),
    )
    db.add(challenge)
    db.commit()
    sent_via = _send_mfa_code(user, "MOJ delete account verification", f"Code: {code}")
    return {"ok": True, "channel": sent_via}


@app.get("/api/discover-devices")
async def discover_devices(request: Request, db: Session = Depends(db_session)):
    _ensure_user(request, db)
    return {"items": _build_discovered_devices(db)}


@app.post("/api/connect-device")
async def connect_device(payload: dict, request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    machine_id = str(payload.get("machine_id", "")).strip()
    hostname = str(payload.get("hostname", "")).strip()
    ip_address = str(payload.get("ip_address", "")).strip()
    if not machine_id or not ip_address:
        raise HTTPException(status_code=400, detail="machine_id and ip_address required")
    existing = db.query(ConnectedDevice).filter(ConnectedDevice.user_id == user.id, ConnectedDevice.machine_id == machine_id).first()
    if existing:
        existing.ip_address = ip_address
        existing.hostname = hostname or existing.hostname
        existing.is_active = True
    else:
        db.add(ConnectedDevice(user_id=user.id, machine_id=machine_id, hostname=hostname or machine_id, ip_address=ip_address))
    db.commit()
    return {"ok": True}


@app.get("/api/connected-devices")
async def connected_devices(request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    rows = db.query(ConnectedDevice).filter(ConnectedDevice.user_id == user.id, ConnectedDevice.is_active.is_(True)).all()
    return {"items": [{"machine_id": r.machine_id, "hostname": r.hostname, "ip_address": r.ip_address} for r in rows]}


@app.post("/api/folders/preview")
async def preview_folder(payload: dict, request: Request, db: Session = Depends(db_session)):
    _ensure_user(request, db)
    folder_path = str(payload.get("folder_path", "")).strip()
    if not folder_path or not os.path.isdir(folder_path):
        raise HTTPException(status_code=400, detail="Folder not found")
    try:
        names = sorted([name for name in os.listdir(folder_path) if os.path.isfile(os.path.join(folder_path, name))])[:300]
    except Exception:
        raise HTTPException(status_code=400, detail="Cannot read folder")
    return {"items": names}


@app.get("/api/folders")
async def list_folders(request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    rows = db.query(FolderWatch).filter(FolderWatch.user_id == user.id).order_by(FolderWatch.created_at.desc()).all()
    return {"items": [{"id": r.id, "display_name": r.display_name, "folder_path": r.folder_path} for r in rows]}


@app.post("/api/folders")
async def add_folder(payload: dict, request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    display_name = str(payload.get("display_name", "")).strip()
    folder_path = str(payload.get("folder_path", "")).strip()
    if not display_name or not folder_path:
        raise HTTPException(status_code=400, detail="display_name and folder_path required")
    row = FolderWatch(user_id=user.id, display_name=display_name, folder_path=folder_path)
    db.add(row)
    db.commit()
    return {"ok": True}


@app.patch("/api/folders/{folder_id}")
async def rename_folder(folder_id: int, payload: dict, request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    row = db.query(FolderWatch).filter(FolderWatch.id == folder_id, FolderWatch.user_id == user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Folder entry not found")
    new_name = str(payload.get("display_name", "")).strip()
    if not new_name:
        raise HTTPException(status_code=400, detail="display_name required")
    row.display_name = new_name
    db.commit()
    return {"ok": True}


@app.delete("/api/folders/{folder_id}")
async def remove_folder(folder_id: int, request: Request, db: Session = Depends(db_session)):
    user = _ensure_user(request, db)
    row = db.query(FolderWatch).filter(FolderWatch.id == folder_id, FolderWatch.user_id == user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Folder entry not found")
    db.delete(row)
    db.commit()
    return {"ok": True}


@app.get("/api/activity")
async def activity_feed(
    request: Request,
    device: str | None = None,
    category: str | None = None,
    sort_by: str = "timeline",
    db: Session = Depends(db_session),
):
    _ensure_user(request, db)
    query = db.query(SecurityEvent)
    if device:
        query = query.filter(SecurityEvent.machine_id == device)
    if category:
        query = query.filter(SecurityEvent.category == category)
    rows = query.order_by(SecurityEvent.created_at.desc()).limit(500).all()
    items = [
        {
            "id": r.id,
            "machine_id": r.machine_id,
            "hostname": r.hostname,
            "category": r.category,
            "action": r.action,
            "severity": r.severity,
            "file_name": r.file_name or "",
            "details": r.details,
            "created_at": r.created_at.isoformat() + "Z",
        }
        for r in rows
    ]
    if sort_by == "severity":
        order = {"high": 0, "medium": 1, "low": 2, "informational": 3}
        items.sort(key=lambda item: order.get(item["severity"], 9))
    elif sort_by == "action":
        items.sort(key=lambda item: item["action"].lower())
    return JSONResponse({"items": items})
