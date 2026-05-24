from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import re
import secrets

from fastapi import BackgroundTasks, FastAPI, Form, Header, HTTPException, Request
from starlette.middleware.sessions import SessionMiddleware
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, not_
from sqlalchemy.orm import Session

import alerting
from config import (
    MOJ_ALERT_EMAIL_TO,
    MOJ_ALERT_MIN_RISK,
    MOJ_ALERT_WEBHOOK,
    MOJ_ALERT_WEBHOOK_ON_CRITICAL_FIM,
    MOJ_API_KEYS,
    MOJ_BROWSER_SIMULATE,
    MOJ_CORS_ORIGINS,
    MOJ_FIM_POLICY_WRITE_KEY,
    MOJ_SMTP_FROM,
    MOJ_SMTP_HOST,
    MOJ_SMTP_PASSWORD,
    MOJ_SMTP_PORT,
    MOJ_SMTP_STARTTLS,
    MOJ_SMTP_USE_TLS,
    MOJ_SMTP_USER,
    smtp_configured,
    smtp_settings,
    MOJ_ALERT_SMS_TO,
    MOJ_TWILIO_ACCOUNT_SID,
    MOJ_TWILIO_AUTH_TOKEN,
    MOJ_TWILIO_FROM,
)
from db import Base, SessionLocal, engine, ensure_schema
from fim_policy import DEFAULT_IGNORE_EXTENSIONS, ensure_policy_row, load_policy_dict, save_policy_dict
from models import (
    AgentReport,
    AuthChallenge,
    FimEventLog,
    FimGlobalPolicy,
    FolderWatch,
    MonitoredDevice,
    PendingRegistration,
    UserAccount,
)
from risk_engine import (
    WEIGHT_BITLOCKER_OFF,
    WEIGHT_DEFENDER_REALTIME_OFF,
    WEIGHT_FIM_BASE,
    WEIGHT_FIM_EXTRA_CAP,
    WEIGHT_FIM_PER_EXTRA,
    WEIGHT_FIREWALL_DISABLED,
    WEIGHT_WINDOWS_UPDATE_STALE,
    compute_risk,
    fim_events_for_storage,
    list_critical_fim_for_alerts,
)

logger = logging.getLogger("moj")
SESSION_KEY = os.environ.get("MOJ_SESSION_SECRET", "CHANGE-THIS-SESSION-SECRET")

TIMELINE_PAGE_LIMIT = 250
TIMELINE_API_LIMIT_MAX = 500
SECURITY_PAGE_LIMIT = 120
SECURITY_API_LIMIT_MAX = 200
DEVICE_OFFLINE_MINUTES = 3


def _client_ip(request: Request) -> str | None:
    fwd = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")
    if fwd:
        return fwd.split(",")[0].strip() or None
    if request.client:
        return request.client.host
    return None


def _smtp_configured() -> bool:
    return smtp_configured()


def _loopback_client(request: Request) -> bool:
    """True when the UI is opened from this machine (safe to show dev auth codes if email is off)."""
    ip = (_client_ip(request) or "").strip().lower()
    if not ip:
        return False
    return ip in ("127.0.0.1", "::1") or ip.startswith("127.") or ip.startswith("::ffff:127.")


def _endpoint_ip(payload: dict, request: Request) -> str | None:
    raw = payload.get("endpoint_ip") or payload.get("source_ip")
    if raw is not None and str(raw).strip():
        return str(raw).strip()
    return _client_ip(request)


def _utc_dt(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if getattr(value, "tzinfo", None) is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _iso_z(value: datetime | None) -> str | None:
    dt = _utc_dt(value)
    if dt is None:
        return None
    return dt.isoformat() + "Z"


def _risk_label_for_event(severity: str, noise: bool, event: str | None = None) -> str:
    if noise:
        return "Filtered noise"
    if event and str(event).lower() == "indexed":
        return "Baseline snapshot"
    if severity == "high":
        return "High risk"
    if severity == "medium":
        return "Elevated"
    return "Informational"


def _normalize_watched_folders(value) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        path = str(item or "").strip()
        if path and path not in out:
            out.append(path)
    return out


def _folder_items_from_watched(value) -> list[dict]:
    raw = _parse_json_field(value, [])
    out: list[dict] = []
    seen_ids: set[str] = set()
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, dict):
            folder_path = str(item.get("folder_path") or "").strip()
            if not folder_path:
                continue
            item_id = str(item.get("id") or folder_path).strip()
            display_name = str(item.get("display_name") or Path(folder_path).name or folder_path).strip()
        else:
            folder_path = str(item or "").strip()
            if not folder_path:
                continue
            item_id = folder_path
            display_name = Path(folder_path).name or folder_path
        if item_id in seen_ids:
            continue
        seen_ids.add(item_id)
        out.append({"id": item_id, "display_name": display_name, "folder_path": folder_path})
    return out


def _watch_paths_for_machine(db: Session, machine_id: str | None) -> list[str]:
    mid = str(machine_id or "").strip()
    if not mid:
        return []
    row = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == mid).first()
    if not row:
        return []
    items = _folder_items_from_watched(row.watched_folders)
    return [str(it["folder_path"]).strip() for it in items if str(it.get("folder_path") or "").strip()]


def _resolve_device_row_by_any_id(db: Session, device_id: str) -> MonitoredDevice | None:
    did = str(device_id or "").strip()
    if not did:
        return None
    row = db.query(MonitoredDevice).filter(MonitoredDevice.device_id == did).first()
    if row:
        return row
    return db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == did).first()


def _resolve_machine_id_filter(db: Session, value: str | None) -> str | None:
    """Map UI device selector to the id used in AgentReport / FimEventLog rows."""
    raw = str(value or "").strip()
    if not raw:
        return None
    row = db.query(MonitoredDevice).filter(MonitoredDevice.device_id == raw).first()
    if not row:
        row = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == raw).first()
    if row:
        return str(row.device_id or row.machine_id or "").strip() or None
    return raw


def _agent_storage_id(payload: dict) -> str:
    """Prefer logical device_id so admin + employee VMs do not overwrite each other."""
    did = str(payload.get("device_id") or "").strip()
    if did:
        return did
    return str(payload.get("machine_id") or "unknown").strip() or "unknown"


def _fim_event_category(event: str | None) -> str:
    evt = str(event or "").strip().lower()
    if evt in ("deleted", "remove", "removed"):
        return "deleted"
    if evt in ("opened", "open", "accessed", "access", "read"):
        return "confidentiality"
    return "integrity"


def _fim_change_summary(event: str | None, sha256: str | None) -> str:
    evt = str(event or "").strip().lower()
    if evt == "modified":
        if sha256:
            return "Hash changed (new SHA-256 recorded)"
        return "Modified event captured (hash unavailable)"
    if evt in ("moved", "renamed"):
        return "File path changed (rename/move detected)"
    if evt == "created":
        return "New file detected under watched folder"
    if evt == "indexed":
        return "Baseline snapshot event"
    if evt in ("opened", "open", "accessed", "access", "read"):
        return "File opened or accessed"
    if evt in ("deleted", "remove", "removed"):
        return "File deleted from watched folder"
    return "File event recorded"


def _timeline_row(log: FimEventLog) -> dict:
    noise = bool(log.noise)
    category = _fim_event_category(log.event)
    return {
        "id": log.id,
        "report_id": log.report_id,
        "received_at": log.received_at,
        "received_at_iso": _iso_z(log.received_at),
        "hostname": log.hostname,
        "machine_id": log.machine_id,
        "username": log.username or "",
        "client_ip": log.client_ip or "—",
        "path": log.path,
        "event": log.event,
        "severity": log.severity or "info",
        "noise": noise,
        "sha256": log.sha256,
        "category": category,
        "change_summary": _fim_change_summary(log.event, log.sha256),
        "risk_label": _risk_label_for_event(log.severity or "info", noise, log.event),
    }


def _load_fim_timeline(limit: int, device_id: str | None = None, category: str | None = None) -> tuple[list[dict], int | None]:
    limit = max(1, min(limit, TIMELINE_API_LIMIT_MAX))
    db: Session = SessionLocal()
    try:
        q = db.query(FimEventLog).filter(not_(FimEventLog.machine_id.like("browser-%")))
        machine_filter = _resolve_machine_id_filter(db, device_id)
        if machine_filter:
            q = q.filter(FimEventLog.machine_id == machine_filter)
        rows = q.order_by(FimEventLog.received_at.desc(), FimEventLog.id.desc()).limit(limit).all()
        out = [_timeline_row(r) for r in rows]
        if category:
            out = [r for r in out if r["category"] == category]
        max_id = max((r.id for r in rows), default=None)
        return out, max_id
    finally:
        db.close()


def _security_snapshot_row(r: AgentReport) -> dict | None:
    """One dashboard row when this report shows posture or risk worth surfacing."""
    if str(r.machine_id).startswith("browser-"):
        return None
    fw = _parse_json_field(r.firewall, {})
    df = _parse_json_field(r.defender, {})
    bl = _parse_json_field(r.bitlocker, {})
    wu = _parse_json_field(r.windows_update, {})
    issues: list[dict[str, str]] = []
    if fw.get("enabled_all_profiles") is False:
        issues.append({"level": "high", "text": "Windows Firewall disabled on one or more profiles"})
    if df.get("realtime_enabled") is False:
        issues.append({"level": "high", "text": "Microsoft Defender real-time protection appears off"})
    if bl.get("system_drive_protected") is False:
        issues.append({"level": "medium", "text": "OS volume not protected by BitLocker"})
    ddays = wu.get("last_update_days_ago")
    if ddays is not None and ddays > 30:
        issues.append({"level": "medium", "text": f"Windows Update stale (~{int(ddays)} days since last recorded update)"})
    alerts = _parse_json_field(r.alerts_detail, [])
    for a in alerts:
        if not isinstance(a, dict):
            continue
        cat = str(a.get("category") or "")
        sev = str(a.get("severity") or "low")
        if cat == "file_integrity" and sev not in ("high", "medium"):
            continue
        msg = str(a.get("message") or "").strip()
        if not msg:
            continue
        if sev in ("high", "medium") or cat in ("firewall", "defender", "bitlocker", "windows_update"):
            issues.append({"level": sev, "text": msg, "category": cat})
    if not issues:
        if r.risk_score >= 35:
            issues.append({"level": "medium", "text": f"Elevated risk score ({r.risk_score}/100) on this check-in"})
        else:
            return None
    row_level = "info"
    for it in issues:
        lv = it.get("level", "info")
        if lv == "high":
            row_level = "high"
            break
        if lv == "medium" and row_level != "high":
            row_level = "medium"
    if r.risk_score >= 60:
        row_level = "high"
    elif r.risk_score >= 40 and row_level == "info":
        row_level = "medium"
    return {
        "id": r.id,
        "received_at": r.received_at,
        "received_at_iso": _iso_z(r.received_at),
        "hostname": r.hostname,
        "machine_id": r.machine_id,
        "username": r.username or "",
        "risk_score": r.risk_score,
        "severity": row_level,
        "issues": issues,
    }


def _load_security_timeline(limit: int, machine_id: str | None = None) -> tuple[list[dict], int]:
    limit = max(1, min(limit, SECURITY_API_LIMIT_MAX))
    db: Session = SessionLocal()
    try:
        global_max = int(db.query(func.max(AgentReport.id)).scalar() or 0)
        q = db.query(AgentReport).filter(not_(AgentReport.machine_id.like("browser-%")))
        machine_filter = _resolve_machine_id_filter(db, machine_id)
        if machine_filter:
            q = q.filter(AgentReport.machine_id == machine_filter)
        rows = q.order_by(AgentReport.id.desc()).limit(600).all()
        out: list[dict] = []
        for r in rows:
            row = _security_snapshot_row(r)
            if row:
                out.append(row)
            if len(out) >= limit:
                break
        return out, global_max
    finally:
        db.close()


def _security_timeline_after(after_id: int, limit: int, machine_id: str | None = None) -> tuple[list[dict], int]:
    limit = max(1, min(limit, SECURITY_API_LIMIT_MAX))
    db: Session = SessionLocal()
    try:
        global_max = int(db.query(func.max(AgentReport.id)).scalar() or 0)
        q = db.query(AgentReport).filter(
            AgentReport.id > after_id,
            not_(AgentReport.machine_id.like("browser-%")),
        )
        machine_filter = _resolve_machine_id_filter(db, machine_id)
        if machine_filter:
            q = q.filter(AgentReport.machine_id == machine_filter)
        rows = q.order_by(AgentReport.id.asc()).limit(400).all()
        out: list[dict] = []
        for r in rows:
            row = _security_snapshot_row(r)
            if row:
                out.append(row)
        return out, global_max
    finally:
        db.close()


def _security_event_json(e: dict) -> dict:
    o = {**e}
    ra = o.get("received_at")
    if ra is not None and hasattr(ra, "isoformat"):
        o["received_at"] = _iso_z(ra)
    if not o.get("received_at") and o.get("received_at_iso"):
        o["received_at"] = o.get("received_at_iso")
    return o


def _fim_event_json(e: dict) -> dict:
    o = {**e}
    ra = o.get("received_at")
    if ra is not None and hasattr(ra, "isoformat"):
        o["received_at"] = _iso_z(ra)
    if not o.get("received_at") and o.get("received_at_iso"):
        o["received_at"] = o.get("received_at_iso")
    return o


_BACKEND_DIR = Path(__file__).resolve().parent
_FRONTEND_DIR = _BACKEND_DIR.parent / "frontend"

Base.metadata.create_all(bind=engine)
ensure_schema()

# Hide OpenAPI/Swagger from browsers unless MOJ_EXPOSE_DEV_API=1 (agents still use /ingest).
_expose_dev_api = os.environ.get("MOJ_EXPOSE_DEV_API", "").lower() in ("1", "true", "yes")

app = FastAPI(
    title="MOJ Monitoring",
    description="Central telemetry ingest, risk scoring, and multi-endpoint dashboard.",
    version="1.0.0",
    docs_url="/docs" if _expose_dev_api else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _expose_dev_api else None,
)
app.add_middleware(SessionMiddleware, secret_key=SESSION_KEY, max_age=60 * 60 * 24)
_cors_raw = MOJ_CORS_ORIGINS
if _cors_raw == "*":
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
else:
    _cors_list = [o.strip() for o in _cors_raw.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_list or ["*"],
        allow_credentials=bool(_cors_list),
        allow_methods=["*"],
        allow_headers=["*"],
    )
templates = Jinja2Templates(directory=str(_FRONTEND_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(_FRONTEND_DIR / "static")), name="static")


def _smtp_config_for_fim() -> dict | None:
    base = smtp_settings()
    if not base or not MOJ_ALERT_EMAIL_TO:
        return None
    return {"to": MOJ_ALERT_EMAIL_TO, **base}


def _dispatch_risk_notifications(
    machine_id: str,
    hostname: str,
    risk_score: int,
    alerts_detail: list,
    critical_fim: list,
) -> None:
    if MOJ_ALERT_WEBHOOK:
        send_wh = risk_score >= MOJ_ALERT_MIN_RISK or (
            MOJ_ALERT_WEBHOOK_ON_CRITICAL_FIM and bool(critical_fim)
        )
        if send_wh:
            alerting.post_alert_webhook(
                MOJ_ALERT_WEBHOOK,
                machine_id=machine_id,
                hostname=hostname,
                risk_score=risk_score,
                alerts=alerts_detail,
                critical_fim=critical_fim or None,
            )
    cfg = _smtp_config_for_fim()
    if cfg and critical_fim:
        alerting.send_critical_fim_email(cfg, hostname=hostname, machine_id=machine_id, events=critical_fim)
    send_sms = bool(MOJ_ALERT_SMS_TO) and (
        risk_score >= MOJ_ALERT_MIN_RISK or (MOJ_ALERT_WEBHOOK_ON_CRITICAL_FIM and bool(critical_fim))
    )
    if send_sms:
        alerting.send_sms_twilio(
            account_sid=MOJ_TWILIO_ACCOUNT_SID or "",
            auth_token=MOJ_TWILIO_AUTH_TOKEN or "",
            from_number=MOJ_TWILIO_FROM or "",
            to_number=MOJ_ALERT_SMS_TO or "",
            body=f"MOJ Monitor alert: {hostname} ({machine_id}) risk={risk_score}, critical_fim={len(critical_fim)}",
        )


def _require_fim_policy_write(x_fim_policy_key: str | None) -> None:
    if not MOJ_FIM_POLICY_WRITE_KEY:
        return
    if (x_fim_policy_key or "").strip() != MOJ_FIM_POLICY_WRITE_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-FIM-Policy-Key")


def _resolve_device_by_token(db: Session, x_device_token: str | None) -> MonitoredDevice | None:
    token = (x_device_token or "").strip()
    if not token:
        return None
    return db.query(MonitoredDevice).filter(MonitoredDevice.auth_token_hash == _token_hash(token)).first()


def _parse_json_field(raw: str | None, default):
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _password_hash(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _normalize_username(username: str) -> str:
    u = username.strip().lower()
    if not re.match(r"^[a-z0-9_-]{3,64}$", u):
        raise HTTPException(
            status_code=400,
            detail="Username must be 3–64 characters and use only letters, digits, underscores, or hyphens.",
        )
    return u


def _current_user(request: Request) -> UserAccount | None:
    uid = request.session.get("user_id")
    if not uid:
        return None
    db: Session = SessionLocal()
    try:
        return db.get(UserAccount, int(uid))
    finally:
        db.close()


def _require_user(request: Request) -> UserAccount:
    user = _current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def _require_ui_user(request: Request) -> UserAccount | RedirectResponse:
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/auth", status_code=303)
    return user


def _send_email_to(to_addr: str, subject: str, body: str) -> None:
    if not _smtp_configured():
        logger.warning("SMTP not configured; email to %s not sent: %s", to_addr, body[:200])
        print(
            "\n"
            + "=" * 60
            + "\n[MOJ Monitor] EMAIL NOT SENT — set MOJ_SMTP_HOST and MOJ_SMTP_FROM to deliver mail.\n"
            + f"Intended to: {to_addr}\nSubject: {subject}\n---\n{body}\n"
            + "=" * 60
            + "\n",
            flush=True,
        )
        return
    cfg = smtp_settings()
    if not cfg:
        raise RuntimeError("SMTP is not fully configured")
    alerting.send_smtp_email(
        host=cfg["host"],
        port=cfg["port"],
        user=cfg.get("user"),
        password=cfg.get("password"),
        mail_from=cfg["from_addr"],
        mail_to=to_addr,
        subject=subject,
        body_text=body,
        use_tls=cfg["use_tls"],
        starttls=cfg["starttls"],
    )


def _send_mfa_code(user: UserAccount, purpose: str, code: str) -> str:
    msg = f"MOJ Monitor {purpose} verification code: {code}"
    if user.mfa_channel == "sms" and user.phone:
        alerting.send_sms_twilio(
            account_sid=MOJ_TWILIO_ACCOUNT_SID or "",
            auth_token=MOJ_TWILIO_AUTH_TOKEN or "",
            from_number=MOJ_TWILIO_FROM or "",
            to_number=user.phone,
            body=msg,
        )
        return "sms"
    cfg = smtp_settings()
    if cfg:
        alerting.send_smtp_email(
            host=cfg["host"],
            port=cfg["port"],
            user=cfg.get("user"),
            password=cfg.get("password"),
            mail_from=cfg["from_addr"],
            mail_to=user.email,
            subject=f"MOJ Monitor {purpose} verification",
            body_text=msg,
            use_tls=cfg["use_tls"],
            starttls=cfg["starttls"],
        )
    else:
        logger.warning("SMTP is not configured; MFA code for %s is %s", user.email, code)
        print(
            "\n"
            + "=" * 60
            + f"\n[MOJ Monitor] MFA EMAIL NOT SENT — SMTP not configured.\nAccount: {user.email}\nCode: {code}\n"
            + "=" * 60
            + "\n",
            flush=True,
        )
    return "email"


def _posture_from_report(r: AgentReport) -> dict[str, str]:
    fw = _parse_json_field(r.firewall, {})
    df = _parse_json_field(r.defender, {})
    bl = _parse_json_field(r.bitlocker, {})
    wu = _parse_json_field(r.windows_update, {})

    def pill(v) -> str:
        if v is True:
            return "ok"
        if v is False:
            return "warn"
        return "unknown"

    ddays = wu.get("last_update_days_ago")
    if ddays is None:
        wu_pill = "unknown"
    elif ddays > 30:
        wu_pill = "warn"
    else:
        wu_pill = "ok"

    return {
        "firewall": pill(fw.get("enabled_all_profiles")),
        "defender": pill(df.get("realtime_enabled")),
        "bitlocker": pill(bl.get("system_drive_protected")),
        "windows_update": wu_pill,
    }


def _normalize_doc_logs(docs: list) -> list[dict]:
    out: list[dict] = []
    for item in docs or []:
        if isinstance(item, dict):
            row = {
                "path": item.get("path", "?"),
                "event": item.get("event", "change"),
                "sha256": item.get("sha256"),
                "severity": item.get("severity", "info"),
                "noise": bool(item.get("noise", False)),
            }
            if item.get("dest_path") is not None:
                row["dest_path"] = item["dest_path"]
            out.append(row)
        else:
            out.append({"path": str(item), "event": "log", "sha256": None})
    return out


def _load_dashboard_devices() -> list[dict]:
    db: Session = SessionLocal()
    try:
        reg_rows = db.query(MonitoredDevice).order_by(MonitoredDevice.updated_at.desc()).limit(500).all()

        report_rows = db.query(AgentReport).order_by(AgentReport.received_at.desc()).limit(700).all()
        latest: dict[str, AgentReport] = {}
        for r in report_rows:
            key = str(r.machine_id or "").strip()
            if not key or key.startswith("browser-"):
                continue
            latest.setdefault(key, r)

        devices: list[dict] = []
        seen: set[str] = set()
        for reg in reg_rows:
            did = str(reg.device_id or "").strip()
            if not did or did.startswith("browser-") or did in seen:
                continue
            seen.add(did)
            rr = latest.get(did) or latest.get(str(reg.machine_id or "").strip())
            mid = did
            if rr:
                docs = _normalize_doc_logs(_parse_json_field(rr.document_logs, []))
                recs = _parse_json_field(rr.recommendations, [])
                if not isinstance(recs, list):
                    recs = []
                raw_alerts = _parse_json_field(getattr(rr, "alerts_detail", None), [])
                if not isinstance(raw_alerts, list):
                    raw_alerts = []
                if not raw_alerts and recs:
                    raw_alerts = [
                        {
                            "severity": "medium",
                            "category": "general",
                            "message": t,
                            "recommended_action": t,
                        }
                        for t in recs
                    ]
                devices.append(
                    {
                        "machine_id": mid,
                        "device_id": did,
                        "hostname": rr.hostname or (reg.hostname if reg else mid),
                        "display_name": (reg.display_name if reg and reg.display_name else (rr.hostname or (reg.hostname if reg else mid))),
                        "username": rr.username or (reg.username if reg else ""),
                        "received_at": rr.received_at,
                        "received_at_iso": _iso_z(rr.received_at),
                        "risk_score": int(rr.risk_score or 0),
                        "document_logs": docs,
                        "recommendations": recs,
                        "alerts_detail": raw_alerts,
                        "posture": _posture_from_report(rr),
                    }
                )
            else:
                devices.append(
                    {
                        "machine_id": mid,
                        "device_id": did,
                        "hostname": reg.hostname if reg else mid,
                        "display_name": (reg.display_name if reg and reg.display_name else (reg.hostname if reg else mid)),
                        "username": reg.username if reg else "",
                        "received_at": reg.last_seen_at if reg else None,
                        "received_at_iso": _iso_z(reg.last_seen_at if reg else None),
                        "risk_score": 0,
                        "document_logs": [],
                        "recommendations": ["No telemetry report received yet from this registered device."],
                        "alerts_detail": [],
                        "posture": {
                            "firewall": "unknown",
                            "defender": "unknown",
                            "bitlocker": "unknown",
                            "windows_update": "unknown",
                        },
                    }
                )
        devices.sort(key=lambda d: d["risk_score"], reverse=True)
        return devices
    finally:
        db.close()


def _load_registered_devices(include_offline: bool = True) -> list[dict]:
    db: Session = SessionLocal()
    try:
        now = datetime.utcnow()
        cutoff = now - timedelta(minutes=DEVICE_OFFLINE_MINUTES)
        rows = db.query(MonitoredDevice).order_by(MonitoredDevice.updated_at.desc()).limit(500).all()
        out: list[dict] = []
        for row in rows:
            is_online = bool(row.last_seen_at and row.last_seen_at >= cutoff)
            status = "online" if is_online else "offline"
            if row.status != status:
                row.status = status
            if not include_offline and not is_online:
                continue
            out.append(
                {
                    "device_id": row.device_id,
                    "machine_id": row.machine_id,
                    "hostname": row.hostname,
                    "display_name": row.display_name or row.hostname,
                    "username": row.username or "",
                    "platform": row.platform,
                    "status": status,
                    "last_seen_at": _iso_z(row.last_seen_at),
                    "last_ip": row.last_ip,
                    "watched_folders": _parse_json_field(row.watched_folders, []),
                    "updated_at": _iso_z(row.updated_at),
                }
            )
        db.commit()
        return out
    finally:
        db.close()


def _device_stats(devices: list) -> dict:
    total = len(devices)
    high = sum(1 for d in devices if d["risk_score"] >= 60)
    med = sum(1 for d in devices if 30 <= d["risk_score"] < 60)
    low = sum(1 for d in devices if d["risk_score"] < 30)
    return {"total": total, "high": high, "med": med, "low": low}


def _fleet_posture_summary(devices: list[dict]) -> dict:
    n = len(devices)

    def bucket(key: str) -> dict:
        ok = warn = unk = 0
        for d in devices:
            v = d["posture"].get(key, "unknown")
            if v == "ok":
                ok += 1
            elif v == "warn":
                warn += 1
            else:
                unk += 1
        return {"ok": ok, "warn": warn, "unknown": unk, "total": n}

    return {
        "device_count": n,
        "firewall": bucket("firewall"),
        "defender": bucket("defender"),
        "bitlocker": bucket("bitlocker"),
        "windows_update": bucket("windows_update"),
    }


def _recent_fim_rows(devices: list[dict], limit: int = 100) -> list[dict]:
    rows: list[dict] = []
    for d in devices:
        for ev in d.get("document_logs") or []:
            rows.append(
                {
                    "hostname": d["hostname"],
                    "machine_id": d["machine_id"],
                    "received_at": d["received_at"],
                    "received_at_iso": _iso_z(d.get("received_at")),
                    "event": ev.get("event", "change"),
                    "path": ev.get("path", "?"),
                    "sha256": ev.get("sha256"),
                    "severity": ev.get("severity", "info"),
                    "noise": bool(ev.get("noise", False)),
                }
            )
    rows.sort(key=lambda r: r["received_at"], reverse=True)
    return rows[:limit]


def _group_fim_events(events: list[dict]) -> dict[str, list[dict]]:
    grouped = {"integrity": [], "confidentiality": [], "deleted": []}
    for ev in events:
        cat = str(ev.get("category") or _fim_event_category(ev.get("event"))).lower()
        if cat not in grouped:
            cat = "integrity"
        grouped[cat].append(ev)
    return grouped


def _user_context(request: Request) -> dict:
    user = _current_user(request)
    if not user:
        return {"user_email": None, "user_label": None}
    label = (user.username or "").strip() or user.email
    return {"user_email": user.email, "user_label": label}


@app.get("/health")
def health():
    return {"status": "ok", "service": "moj-monitor", "endpoints_supported": True}


@app.get("/auth", include_in_schema=False)
def auth_root_redirect():
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() == 0:
            return RedirectResponse(url="/auth/register", status_code=302)
    finally:
        db.close()
    return RedirectResponse(url="/auth/login", status_code=302)


@app.get("/auth/register", response_class=HTMLResponse)
def page_register_step1(request: Request):
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() > 0:
            return RedirectResponse(url="/auth/login?msg=account_exists", status_code=303)
    finally:
        db.close()
    err = request.query_params.get("error")
    return templates.TemplateResponse("auth_register_step1.html", {"request": request, "error": err})


@app.post("/auth/register/step1")
def register_step1_post(request: Request, username: str = Form(), password: str = Form()):
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() > 0:
            return RedirectResponse(url="/auth/login", status_code=303)
        try:
            u = _normalize_username(username)
        except HTTPException as he:
            return templates.TemplateResponse(
                "auth_register_step1.html",
                {"request": request, "error": str(he.detail)},
                status_code=400,
            )
        pw = password.strip()
        if len(pw) < 8:
            return templates.TemplateResponse(
                "auth_register_step1.html",
                {"request": request, "error": "Password must be at least 8 characters."},
                status_code=400,
            )
        if db.query(UserAccount).filter(UserAccount.username == u).first():
            return templates.TemplateResponse(
                "auth_register_step1.html",
                {"request": request, "error": "That username is already taken."},
                status_code=400,
            )
        request.session["reg_username"] = u
        request.session["reg_password_hash"] = _password_hash(pw)
        return RedirectResponse(url="/auth/register/email", status_code=303)
    finally:
        db.close()


@app.get("/auth/register/email", response_class=HTMLResponse)
def page_register_email(request: Request):
    if not request.session.get("reg_username") or not request.session.get("reg_password_hash"):
        return RedirectResponse(url="/auth/register", status_code=303)
    err = request.query_params.get("error")
    smtp_detail = request.session.pop("smtp_last_error", None)
    return templates.TemplateResponse(
        "auth_register_email.html",
        {"request": request, "error": err, "smtp_detail": smtp_detail},
    )


@app.post("/auth/register/email")
def register_email_post(request: Request, email: str = Form()):
    email_l = (email or "").strip().lower()
    if not email_l or "@" not in email_l:
        return RedirectResponse(url="/auth/register/email?error=invalid_email", status_code=303)
    u = request.session.get("reg_username")
    ph = request.session.get("reg_password_hash")
    if not u or not ph:
        return RedirectResponse(url="/auth/register", status_code=303)
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() > 0:
            request.session.pop("reg_username", None)
            request.session.pop("reg_password_hash", None)
            return RedirectResponse(url="/auth/login", status_code=303)
        code = f"{secrets.randbelow(900000) + 100000}"
        exp = datetime.utcnow() + timedelta(minutes=20)
        db.query(PendingRegistration).filter(PendingRegistration.username == u).delete(synchronize_session=False)
        row = PendingRegistration(
            username=u,
            password_hash=ph,
            email=email_l,
            code=code,
            expires_at=exp,
            consumed=False,
        )
        db.add(row)
        db.flush()
        try:
            _send_email_to(
                email_l,
                "MOJ Monitor - verify your email",
                f"Your verification code is: {code}\n\nEnter this code on the next page to finish registration.",
            )
        except Exception as exc:
            db.rollback()
            logger.warning("Registration verification email failed for %s: %s", email_l, exc, exc_info=True)
            request.session["smtp_last_error"] = str(exc).strip()[:800]
            return RedirectResponse(url="/auth/register/email?error=smtp", status_code=303)
        try:
            db.commit()
        except Exception as exc:
            logger.warning("Registration DB commit failed after send for %s: %s", email_l, exc, exc_info=True)
            request.session["smtp_last_error"] = f"Database error after send: {str(exc).strip()}"[:800]
            return RedirectResponse(url="/auth/register/email?error=smtp", status_code=303)
        request.session.pop("reg_username", None)
        request.session.pop("reg_password_hash", None)
        return RedirectResponse(url=f"/auth/register/verify?pid={row.id}", status_code=303)
    finally:
        db.close()


@app.get("/auth/register/verify", response_class=HTMLResponse)
def page_register_verify(request: Request, pid: int):
    local_code: str | None = None
    if not _smtp_configured() and _loopback_client(request):
        db: Session = SessionLocal()
        try:
            pr = db.get(PendingRegistration, pid)
            if pr and not pr.consumed and pr.expires_at >= datetime.utcnow():
                local_code = pr.code
        finally:
            db.close()
    return templates.TemplateResponse(
        "auth_register_verify.html",
        {
            "request": request,
            "pending_id": pid,
            "error": request.query_params.get("error"),
            "local_code": local_code,
            "smtp_configured": _smtp_configured(),
        },
    )


@app.post("/auth/register/verify")
def register_verify_post(request: Request, pending_id: int = Form(), code: str = Form()):
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() > 0:
            return RedirectResponse(url="/auth/login", status_code=303)
        pr = db.get(PendingRegistration, pending_id)
        if not pr or pr.consumed or pr.expires_at < datetime.utcnow():
            return RedirectResponse(url=f"/auth/register/verify?pid={pending_id}&error=expired", status_code=303)
        if (code or "").strip() != (pr.code or "").strip():
            return RedirectResponse(url=f"/auth/register/verify?pid={pending_id}&error=invalid", status_code=303)
        pr.consumed = True
        user = UserAccount(
            username=pr.username,
            email=pr.email,
            password_hash=pr.password_hash,
            phone=None,
            mfa_channel="email",
        )
        db.add(user)
        db.commit()
        return RedirectResponse(url="/auth/login?registered=1", status_code=303)
    finally:
        db.close()


@app.get("/auth/login", response_class=HTMLResponse)
def page_login(request: Request):
    qp = request.query_params
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() == 0:
            return RedirectResponse(url="/auth/register", status_code=303)
    finally:
        db.close()
    return templates.TemplateResponse(
        "auth_login.html",
        {
            "request": request,
            "msg": qp.get("msg"),
            "registered": qp.get("registered"),
            "error": qp.get("error"),
        },
    )


@app.post("/auth/login/start")
def login_start_post(request: Request, username: str = Form(), password: str = Form()):
    db: Session = SessionLocal()
    try:
        if db.query(UserAccount).count() == 0:
            return RedirectResponse(url="/auth/register", status_code=303)
        try:
            u = _normalize_username(username)
        except HTTPException:
            return RedirectResponse(url="/auth/login?error=credentials", status_code=303)
        pw = password.strip()
        user = db.query(UserAccount).filter(UserAccount.username == u).first()
        if not user or user.password_hash != _password_hash(pw):
            return RedirectResponse(url="/auth/login?error=credentials", status_code=303)
        code = f"{secrets.randbelow(900000) + 100000}"
        ch = AuthChallenge(
            user_id=user.id,
            code=code,
            purpose="login",
            expires_at=datetime.utcnow() + timedelta(minutes=10),
        )
        db.add(ch)
        db.flush()
        try:
            _send_mfa_code(user, "login", code)
        except Exception as exc:
            db.rollback()
            logger.warning("Login MFA email failed for %s: %s", user.email, exc, exc_info=True)
            return RedirectResponse(url="/auth/login?error=smtp", status_code=303)
        db.commit()
        db.refresh(ch)
        return RedirectResponse(url=f"/auth/login/verify?cid={ch.id}", status_code=303)
    finally:
        db.close()


@app.get("/auth/login/verify", response_class=HTMLResponse)
def page_login_verify(request: Request, cid: int):
    local_code: str | None = None
    if not _smtp_configured() and _loopback_client(request):
        db: Session = SessionLocal()
        try:
            ch = db.get(AuthChallenge, cid)
            if ch and not ch.consumed and ch.purpose == "login" and ch.expires_at >= datetime.utcnow():
                local_code = ch.code
        finally:
            db.close()
    return templates.TemplateResponse(
        "auth_login_verify.html",
        {
            "request": request,
            "challenge_id": cid,
            "error": request.query_params.get("error"),
            "local_code": local_code,
            "smtp_configured": _smtp_configured(),
        },
    )


@app.post("/auth/login/verify")
def login_verify_post(request: Request, challenge_id: int = Form(), code: str = Form()):
    db: Session = SessionLocal()
    try:
        ch = db.get(AuthChallenge, challenge_id)
        if not ch or ch.consumed or ch.purpose != "login" or ch.expires_at < datetime.utcnow():
            return RedirectResponse(url="/auth/login?error=session", status_code=303)
        if (code or "").strip() != (ch.code or "").strip():
            return RedirectResponse(url=f"/auth/login/verify?cid={challenge_id}&error=invalid", status_code=303)
        ch.consumed = True
        db.commit()
        request.session["user_id"] = ch.user_id
        return RedirectResponse(url="/", status_code=303)
    finally:
        db.close()


@app.get("/auth/forgot", response_class=HTMLResponse)
def page_forgot_email(request: Request):
    return templates.TemplateResponse(
        "auth_forgot_email.html",
        {"request": request, "error": request.query_params.get("error")},
    )


@app.post("/auth/forgot/send")
def forgot_send_post(request: Request, email: str = Form()):
    email_l = (email or "").strip().lower()
    db: Session = SessionLocal()
    try:
        user = db.query(UserAccount).filter(UserAccount.email == email_l).first()
        if not user:
            return RedirectResponse(url="/auth/forgot?error=unknown_email", status_code=303)
        code = f"{secrets.randbelow(900000) + 100000}"
        ch = AuthChallenge(
            user_id=user.id,
            code=code,
            purpose="reset",
            expires_at=datetime.utcnow() + timedelta(minutes=15),
        )
        db.add(ch)
        db.flush()
        try:
            _send_mfa_code(user, "password reset", code)
        except Exception as exc:
            db.rollback()
            logger.warning("Password reset email failed for %s: %s", email_l, exc, exc_info=True)
            return RedirectResponse(url="/auth/forgot?error=smtp", status_code=303)
        db.commit()
        db.refresh(ch)
        return RedirectResponse(url=f"/auth/forgot/verify?cid={ch.id}", status_code=303)
    finally:
        db.close()


@app.get("/auth/forgot/verify", response_class=HTMLResponse)
def page_forgot_verify(request: Request, cid: int):
    local_code: str | None = None
    if not _smtp_configured() and _loopback_client(request):
        db: Session = SessionLocal()
        try:
            ch = db.get(AuthChallenge, cid)
            if ch and not ch.consumed and ch.purpose == "reset" and ch.expires_at >= datetime.utcnow():
                local_code = ch.code
        finally:
            db.close()
    return templates.TemplateResponse(
        "auth_forgot_verify.html",
        {
            "request": request,
            "challenge_id": cid,
            "error": request.query_params.get("error"),
            "local_code": local_code,
            "smtp_configured": _smtp_configured(),
        },
    )


@app.post("/auth/forgot/verify")
def forgot_verify_code_post(request: Request, challenge_id: int = Form(), code: str = Form()):
    db: Session = SessionLocal()
    try:
        ch = db.get(AuthChallenge, challenge_id)
        if not ch or ch.consumed or ch.purpose != "reset" or ch.expires_at < datetime.utcnow():
            return RedirectResponse(url="/auth/forgot?error=expired", status_code=303)
        if (code or "").strip() != (ch.code or "").strip():
            return RedirectResponse(url=f"/auth/forgot/verify?cid={challenge_id}&error=invalid", status_code=303)
        request.session["pwd_reset_user_id"] = ch.user_id
        request.session["pwd_reset_challenge_id"] = ch.id
        return RedirectResponse(url="/auth/forgot/reset", status_code=303)
    finally:
        db.close()


@app.get("/auth/forgot/reset", response_class=HTMLResponse)
def page_forgot_reset(request: Request):
    if not request.session.get("pwd_reset_user_id"):
        return RedirectResponse(url="/auth/forgot", status_code=303)
    return templates.TemplateResponse(
        "auth_forgot_reset.html",
        {"request": request, "error": request.query_params.get("error")},
    )


@app.post("/auth/forgot/reset")
def forgot_reset_post(request: Request, new_password: str = Form(), confirm_password: str = Form()):
    uid = request.session.get("pwd_reset_user_id")
    cid = request.session.get("pwd_reset_challenge_id")
    if not uid or not cid:
        return RedirectResponse(url="/auth/forgot", status_code=303)
    np = (new_password or "").strip()
    cp = (confirm_password or "").strip()
    if len(np) < 8:
        return RedirectResponse(url="/auth/forgot/reset?error=short", status_code=303)
    if np != cp:
        return RedirectResponse(url="/auth/forgot/reset?error=mismatch", status_code=303)
    db: Session = SessionLocal()
    try:
        ch = db.get(AuthChallenge, int(cid))
        if not ch or ch.consumed or ch.user_id != int(uid) or ch.purpose != "reset":
            request.session.pop("pwd_reset_user_id", None)
            request.session.pop("pwd_reset_challenge_id", None)
            return RedirectResponse(url="/auth/forgot", status_code=303)
        user = db.get(UserAccount, int(uid))
        if not user:
            request.session.pop("pwd_reset_user_id", None)
            request.session.pop("pwd_reset_challenge_id", None)
            return RedirectResponse(url="/auth/forgot", status_code=303)
        user.password_hash = _password_hash(np)
        ch.consumed = True
        db.commit()
        request.session.pop("pwd_reset_user_id", None)
        request.session.pop("pwd_reset_challenge_id", None)
        return RedirectResponse(url="/auth/login?msg=password_reset", status_code=303)
    finally:
        db.close()


@app.post("/auth/delete/request")
def auth_delete_request(request: Request):
    user = _require_user(request)
    db: Session = SessionLocal()
    try:
        code = f"{secrets.randbelow(900000) + 100000}"
        ch = AuthChallenge(
            user_id=user.id,
            code=code,
            purpose="delete",
            expires_at=datetime.utcnow() + timedelta(minutes=10),
        )
        db.add(ch)
        db.commit()
        channel = _send_mfa_code(user, "account deletion", code)
        return {"ok": True, "channel": channel}
    finally:
        db.close()


@app.post("/auth/delete/confirm")
def auth_delete_confirm(payload: dict, request: Request):
    user = _require_user(request)
    code = str(payload.get("code", "")).strip()
    db: Session = SessionLocal()
    try:
        ch = (
            db.query(AuthChallenge)
            .filter(AuthChallenge.user_id == user.id, AuthChallenge.purpose == "delete", AuthChallenge.consumed.is_(False))
            .order_by(AuthChallenge.created_at.desc())
            .first()
        )
        if not ch or ch.expires_at < datetime.utcnow() or ch.code != code:
            raise HTTPException(status_code=401, detail="Invalid MFA code.")
        ch.consumed = True
        db.query(FolderWatch).filter(FolderWatch.user_id == user.id).delete()
        db.delete(db.get(UserAccount, user.id))
        db.commit()
        request.session.clear()
        return {"ok": True}
    finally:
        db.close()


@app.post("/auth/logout")
def auth_logout(request: Request):
    request.session.clear()
    return {"ok": True}


@app.get("/api/v1/fim/settings")
@app.get("/api/v1/fim/policy")
def api_fim_policy_get():
    db: Session = SessionLocal()
    try:
        ensure_policy_row(db)
        p = load_policy_dict(db)
        row = db.get(FimGlobalPolicy, 1)
        updated = None
        if row and row.updated_at:
            updated = row.updated_at.isoformat() + "Z"
        return JSONResponse(
            {
                "watch_paths": p["watch_paths"],
                "ignore_extensions": p["ignore_extensions"],
                "updated_at": updated,
                "write_key_required": bool(MOJ_FIM_POLICY_WRITE_KEY),
            }
        )
    finally:
        db.close()


@app.post("/api/v1/folders/preview")
def api_folder_preview(payload: dict, request: Request):
    _require_user(request)
    device_id = str(payload.get("device_id") or "").strip()
    folder_path = str(payload.get("folder_path", "")).strip()
    if device_id:
        # Remote endpoint paths are not readable from the backend host filesystem.
        return {"items": [], "note": "Preview unavailable for remote PC paths; path will still be saved for that device."}
    if not folder_path or not os.path.isdir(folder_path):
        raise HTTPException(status_code=400, detail="Folder path does not exist.")
    try:
        files = [n for n in os.listdir(folder_path) if os.path.isfile(os.path.join(folder_path, n))]
    except Exception:
        raise HTTPException(status_code=400, detail="Could not read folder.")
    files.sort(key=lambda s: s.lower())
    return {"items": files[:300]}


@app.get("/api/v1/folders")
def api_folders_list(request: Request):
    user = _require_user(request)
    device_id_q = str(request.query_params.get("device_id") or "").strip()
    db: Session = SessionLocal()
    try:
        if not device_id_q:
            return {"items": []}
        device = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == device_id_q).first()
        if not device:
            raise HTTPException(status_code=404, detail="Device not found.")
        return {"items": _folder_items_from_watched(device.watched_folders)}
    finally:
        db.close()


@app.post("/api/v1/folders")
def api_folders_add(payload: dict, request: Request):
    user = _require_user(request)
    device_id = str(payload.get("device_id") or "").strip()
    display_name = str(payload.get("display_name", "")).strip()
    folder_path = str(payload.get("folder_path", "")).strip()
    if not display_name or not folder_path:
        raise HTTPException(status_code=400, detail="display_name and folder_path are required.")
    db: Session = SessionLocal()
    try:
        if device_id:
            device = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == device_id).first()
            if not device:
                raise HTTPException(status_code=404, detail="Device not found.")
            items = _folder_items_from_watched(device.watched_folders)
            item_id = secrets.token_urlsafe(8)
            items.append({"id": item_id, "display_name": display_name, "folder_path": folder_path})
            device.watched_folders = json.dumps(items)
            db.commit()
            return {"ok": True, "id": item_id}
        if not os.path.isdir(folder_path):
            raise HTTPException(status_code=400, detail="Folder path does not exist.")
        raise HTTPException(status_code=400, detail="Select a PC before adding folders.")
    finally:
        db.close()


@app.patch("/api/v1/folders/{folder_id}")
def api_folders_rename(folder_id: str, payload: dict, request: Request):
    user = _require_user(request)
    device_id = str(payload.get("device_id") or "").strip()
    new_name = str(payload.get("display_name", "")).strip()
    if not new_name:
        raise HTTPException(status_code=400, detail="display_name is required.")
    db: Session = SessionLocal()
    try:
        if device_id:
            device = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == device_id).first()
            if not device:
                raise HTTPException(status_code=404, detail="Device not found.")
            items = _folder_items_from_watched(device.watched_folders)
            needle = str(folder_id)
            hit = next((it for it in items if str(it.get("id")) == needle), None)
            if not hit:
                raise HTTPException(status_code=404, detail="Folder item not found.")
            hit["display_name"] = new_name
            device.watched_folders = json.dumps(items)
            db.commit()
            return {"ok": True}
        raise HTTPException(status_code=400, detail="Select a PC before renaming folders.")
    finally:
        db.close()


@app.delete("/api/v1/folders/{folder_id}")
def api_folders_delete(folder_id: str, request: Request):
    user = _require_user(request)
    device_id = str(request.query_params.get("device_id") or "").strip()
    db: Session = SessionLocal()
    try:
        if device_id:
            device = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == device_id).first()
            if not device:
                raise HTTPException(status_code=404, detail="Device not found.")
            items = _folder_items_from_watched(device.watched_folders)
            needle = str(folder_id)
            next_items = [it for it in items if str(it.get("id")) != needle]
            if len(next_items) == len(items):
                raise HTTPException(status_code=404, detail="Folder item not found.")
            device.watched_folders = json.dumps(next_items)
            db.commit()
            return {"ok": True}
        raise HTTPException(status_code=400, detail="Select a PC before deleting folders.")
    finally:
        db.close()


@app.put("/api/v1/fim/settings")
@app.put("/api/v1/fim/policy")
def api_fim_policy_put(
    body: dict,
    x_fim_policy_key: str | None = Header(default=None, alias="X-FIM-Policy-Key"),
):
    _require_fim_policy_write(x_fim_policy_key)
    paths = body.get("watch_paths")
    ign = body.get("ignore_extensions")
    if paths is None or not isinstance(paths, list):
        raise HTTPException(status_code=400, detail="watch_paths must be a JSON array of strings")
    if ign is None:
        ign = list(DEFAULT_IGNORE_EXTENSIONS)
    if not isinstance(ign, list):
        raise HTTPException(status_code=400, detail="ignore_extensions must be a JSON array of strings")
    clean_paths = [str(x).strip() for x in paths if str(x).strip()]
    clean_ign = [str(x).strip() for x in ign if str(x).strip()]
    db: Session = SessionLocal()
    try:
        save_policy_dict(db, clean_paths, clean_ign)
        p = load_policy_dict(db)
        row = db.get(FimGlobalPolicy, 1)
        updated = row.updated_at.isoformat() + "Z" if row and row.updated_at else None
        return JSONResponse(
            {
                "ok": True,
                "watch_paths": p["watch_paths"],
                "ignore_extensions": p["ignore_extensions"],
                "updated_at": updated,
            }
        )
    finally:
        db.close()


@app.get("/api/v1/agent/fim-config")
def api_agent_fim_config(x_api_key: str = Header(default="")):
    if x_api_key not in MOJ_API_KEYS:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    db: Session = SessionLocal()
    try:
        ensure_policy_row(db)
        p = load_policy_dict(db)
        row = db.get(FimGlobalPolicy, 1)
        ts = 0.0
        if row and row.updated_at:
            ts = row.updated_at.timestamp()
        return {
            "watch_paths": p["watch_paths"],
            "ignore_extensions": p["ignore_extensions"],
            "updated_at": ts,
        }
    finally:
        db.close()


@app.get("/api/v1/agent/config")
def api_agent_config(
    machine_id: str | None = None,
    x_machine_id: str | None = Header(default=None, alias="X-Machine-Id"),
    x_device_token: str | None = Header(default=None),
    x_api_key: str = Header(default=""),
):
    db: Session = SessionLocal()
    try:
        row = _resolve_device_by_token(db, x_device_token)
        if row:
            paths = _watch_paths_for_machine(db, row.machine_id)
            return {
                "ok": True,
                "machine_id": row.machine_id,
                "device_id": row.device_id,
                "watched_folders": paths,
            }
        if x_api_key not in MOJ_API_KEYS:
            raise HTTPException(status_code=401, detail="Invalid or missing credentials")
        mid = str(machine_id or x_machine_id or "").strip()
        if not mid:
            raise HTTPException(status_code=400, detail="machine_id is required")
        row = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == mid).first()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        return {
            "ok": True,
            "machine_id": row.machine_id,
            "device_id": row.device_id,
            "watched_folders": _watch_paths_for_machine(db, row.machine_id),
        }
    finally:
        db.close()


@app.post("/api/v1/agent/register")
def api_agent_register(payload: dict, request: Request, x_api_key: str = Header(default="")):
    if x_api_key not in MOJ_API_KEYS:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    machine_id = str(payload.get("machine_id") or "").strip()
    hostname = str(payload.get("hostname") or "").strip()
    if not machine_id or not hostname:
        raise HTTPException(status_code=400, detail="machine_id and hostname are required")
    username = str(payload.get("username") or "").strip() or None
    platform = str(payload.get("platform") or "windows").strip() or "windows"
    device_id = str(payload.get("device_id") or machine_id).strip()
    watched_raw = payload.get("watched_folders") if "watched_folders" in payload else None
    watched_folders = _normalize_watched_folders(watched_raw) if watched_raw is not None else None
    token_plain = secrets.token_urlsafe(32)
    now = datetime.utcnow()

    db: Session = SessionLocal()
    try:
        row = db.query(MonitoredDevice).filter(MonitoredDevice.device_id == device_id).first()
        if not row:
            row = MonitoredDevice(
                device_id=device_id,
                machine_id=machine_id,
                hostname=hostname,
                display_name=hostname,
                username=username,
                platform=platform,
                auth_token_hash=_token_hash(token_plain),
                watched_folders=json.dumps(watched_folders or []),
                status="online",
                last_seen_at=now,
                last_ip=_client_ip(request),
            )
            db.add(row)
        else:
            row.machine_id = machine_id
            row.hostname = hostname
            if not str(row.display_name or "").strip():
                row.display_name = hostname
            row.username = username
            row.platform = platform
            row.auth_token_hash = _token_hash(token_plain)
            if watched_folders is not None:
                row.watched_folders = json.dumps(watched_folders)
            row.status = "online"
            row.last_seen_at = now
            row.last_ip = _client_ip(request)
        db.commit()
        return {
            "ok": True,
            "device_id": device_id,
            "device_token": token_plain,
            "server_time": now.isoformat() + "Z",
        }
    finally:
        db.close()


@app.post("/api/v1/agent/heartbeat")
def api_agent_heartbeat(
    request: Request,
    payload: dict,
    x_api_key: str = Header(default=""),
    x_device_token: str | None = Header(default=None),
):
    db: Session = SessionLocal()
    try:
        row = _resolve_device_by_token(db, x_device_token)
        if not row and x_api_key not in MOJ_API_KEYS:
            raise HTTPException(status_code=401, detail="Invalid or missing credentials")
        if not row:
            device_id = str(payload.get("device_id") or payload.get("machine_id") or "").strip()
            if not device_id:
                raise HTTPException(status_code=400, detail="device_id or machine_id is required")
            row = db.query(MonitoredDevice).filter(MonitoredDevice.device_id == device_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Device is not registered")
        row.last_seen_at = datetime.utcnow()
        row.status = "online"
        row.last_ip = _client_ip(request)
        db.commit()
        return {"ok": True}
    finally:
        db.close()


@app.post("/api/v1/agent/events")
async def api_agent_events(
    request: Request,
    payload: dict,
    background_tasks: BackgroundTasks,
    x_api_key: str = Header(default=""),
    x_device_token: str | None = Header(default=None),
):
    db: Session = SessionLocal()
    try:
        row = _resolve_device_by_token(db, x_device_token)
        if not row and x_api_key not in MOJ_API_KEYS:
            raise HTTPException(status_code=401, detail="Invalid or missing credentials")
        if row:
            payload.setdefault("machine_id", row.machine_id)
            payload.setdefault("hostname", row.hostname)
            if row.username and not payload.get("username"):
                payload["username"] = row.username
            row.last_seen_at = datetime.utcnow()
            row.status = "online"
            row.last_ip = _client_ip(request)
            db.commit()
    finally:
        db.close()
    return await ingest(request, payload, background_tasks, x_api_key, x_device_token)


@app.get("/api/v1/devices/status")
def api_devices_status(include_offline: int = 1):
    return {"items": _load_registered_devices(include_offline=bool(include_offline))}


@app.get("/api/v1/devices/{device_id}/folders")
def api_device_folders_get(device_id: str, request: Request):
    _require_user(request)
    db: Session = SessionLocal()
    try:
        row = _resolve_device_row_by_any_id(db, device_id)
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        return {"ok": True, "device_id": row.device_id, "machine_id": row.machine_id, "watched_folders": _watch_paths_for_machine(db, row.machine_id)}
    finally:
        db.close()


@app.post("/api/v1/devices/{device_id}/folders")
def api_device_folders_add(device_id: str, payload: dict, request: Request):
    _require_user(request)
    folder_path = str(payload.get("folder_path") or "").strip()
    if not folder_path:
        raise HTTPException(status_code=400, detail="folder_path is required")
    db: Session = SessionLocal()
    try:
        row = _resolve_device_row_by_any_id(db, device_id)
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        items = _folder_items_from_watched(row.watched_folders)
        if folder_path.lower() not in {str(it.get("folder_path") or "").strip().lower() for it in items}:
            items.append(
                {
                    "id": secrets.token_urlsafe(8),
                    "display_name": Path(folder_path).name or folder_path,
                    "folder_path": folder_path,
                }
            )
            row.watched_folders = json.dumps(items)
            db.commit()
        return {"ok": True, "watched_folders": [str(it.get("folder_path") or "").strip() for it in items]}
    finally:
        db.close()


@app.delete("/api/v1/devices/{device_id}/folders")
def api_device_folders_delete(device_id: str, payload: dict, request: Request):
    _require_user(request)
    folder_path = str(payload.get("folder_path") or "").strip()
    if not folder_path:
        raise HTTPException(status_code=400, detail="folder_path is required")
    db: Session = SessionLocal()
    try:
        row = _resolve_device_row_by_any_id(db, device_id)
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        items = _folder_items_from_watched(row.watched_folders)
        next_items = [it for it in items if str(it.get("folder_path") or "").strip().lower() != folder_path.lower()]
        row.watched_folders = json.dumps(next_items)
        db.commit()
        return {"ok": True, "watched_folders": [str(it.get("folder_path") or "").strip() for it in next_items]}
    finally:
        db.close()


@app.delete("/api/v1/devices/{device_id}")
def api_devices_delete(device_id: str, request: Request):
    _require_user(request)
    did = str(device_id or "").strip()
    if not did:
        raise HTTPException(status_code=400, detail="device_id is required")
    db: Session = SessionLocal()
    try:
        row = db.query(MonitoredDevice).filter(MonitoredDevice.device_id == did).first()
        deleted_any = False
        machine_id = ""
        if row:
            machine_id = str(row.machine_id or "").strip()
            db.delete(row)
            deleted_any = True
        else:
            machine_id = did
            row2 = db.query(MonitoredDevice).filter(MonitoredDevice.machine_id == did).first()
            if row2:
                machine_id = str(row2.machine_id or "").strip()
                db.delete(row2)
                deleted_any = True
        if machine_id:
            ev_deleted = db.query(FimEventLog).filter(FimEventLog.machine_id == machine_id).delete(synchronize_session=False)
            rep_deleted = db.query(AgentReport).filter(AgentReport.machine_id == machine_id).delete(synchronize_session=False)
            if ev_deleted or rep_deleted:
                deleted_any = True
        if not deleted_any:
            raise HTTPException(status_code=404, detail="Device not found")
        db.commit()
        return {"ok": True, "device_id": did, "machine_id": machine_id or did}
    finally:
        db.close()


@app.patch("/api/v1/devices/{device_id}")
def api_devices_rename(device_id: str, payload: dict, request: Request):
    _require_user(request)
    name = str(payload.get("display_name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="display_name is required")
    if len(name) > 120:
        raise HTTPException(status_code=400, detail="display_name is too long")
    db: Session = SessionLocal()
    try:
        row = _resolve_device_row_by_any_id(db, device_id)
        if not row:
            raise HTTPException(status_code=404, detail="Device not found")
        row.display_name = name
        db.commit()
        return {
            "ok": True,
            "device_id": row.device_id,
            "machine_id": row.machine_id,
            "display_name": row.display_name,
        }
    finally:
        db.close()


@app.get("/api/v1/alerts/recent")
def api_alerts_recent(since: float | None = None):
    """High-severity FIM events from recent agent reports (for live dashboard toasts)."""
    db: Session = SessionLocal()
    try:
        rows = db.query(AgentReport).order_by(AgentReport.id.desc()).limit(100).all()
        items: list[dict] = []
        for r in rows:
            if str(r.machine_id).startswith("browser-"):
                continue
            if not r.received_at:
                continue
            rts = r.received_at.timestamp()
            if since is not None and since > 0 and rts <= since:
                continue
            docs = _parse_json_field(r.document_logs, [])
            for ev in docs:
                if not isinstance(ev, dict):
                    continue
                if ev.get("noise"):
                    continue
                sev = ev.get("severity")
                evt = str(ev.get("event", "")).lower()
                if sev != "high" and not (evt == "deleted" and sev == "medium"):
                    continue
                path = str(ev.get("path", ""))
                items.append(
                    {
                        "id": f"{r.id}:{path}:{ev.get('event')}",
                        "hostname": r.hostname,
                        "machine_id": r.machine_id,
                        "received_at": r.received_at.isoformat() + "Z",
                        "path": ev.get("path"),
                        "event": ev.get("event"),
                        "severity": sev,
                    }
                )
        items.sort(key=lambda x: x.get("received_at") or "", reverse=True)
        return JSONResponse({"items": items[:50]})
    finally:
        db.close()


def _fim_timeline_after(
    after_id: int,
    limit: int,
    device_id: str | None = None,
    category: str | None = None,
) -> tuple[list[dict], int]:
    limit = max(1, min(limit, TIMELINE_API_LIMIT_MAX))
    db: Session = SessionLocal()
    try:
        q = db.query(FimEventLog).filter(
            FimEventLog.id > after_id,
            not_(FimEventLog.machine_id.like("browser-%")),
        )
        machine_filter = _resolve_machine_id_filter(db, device_id)
        if machine_filter:
            q = q.filter(FimEventLog.machine_id == machine_filter)
        rows = q.order_by(FimEventLog.id.asc()).limit(limit).all()
        events = [_timeline_row(r) for r in rows]
        if category:
            events = [e for e in events if e["category"] == category]
        max_id = max((r.id for r in rows), default=after_id)
        return events, max_id
    finally:
        db.close()


@app.get("/api/v1/fim/timeline")
@app.get("/api/v1/fim/events")
def api_fim_timeline(limit: int = 100, after_id: int = 0, device_id: str | None = None, category: str | None = None):
    """Recent file-change events (newest first for initial load; use after_id to poll newer rows)."""
    cat = (category or "").strip().lower() or None
    if cat and cat not in ("integrity", "confidentiality", "deleted"):
        raise HTTPException(status_code=400, detail="category must be one of: integrity, confidentiality, deleted")
    did = (device_id or "").strip() or None
    if after_id > 0:
        events, max_id = _fim_timeline_after(after_id, limit, did, cat)
        return JSONResponse({"events": [_fim_event_json(e) for e in events], "max_id": max_id})
    events, max_id = _load_fim_timeline(limit, did, cat)
    mx = max_id if max_id is not None else 0
    return JSONResponse({"events": [_fim_event_json(e) for e in events], "max_id": mx})


@app.get("/api/v1/security/timeline")
def api_security_timeline(limit: int = 80, after_id: int = 0, device_id: str | None = None):
    """Past check-ins where a device showed posture issues or elevated risk."""
    did = (device_id or "").strip() or None
    if after_id > 0:
        events, mx = _security_timeline_after(after_id, limit, did)
        return JSONResponse({"events": [_security_event_json(e) for e in events], "max_id": mx})
    events, mx = _load_security_timeline(min(limit, SECURITY_PAGE_LIMIT), did)
    return JSONResponse({"events": [_security_event_json(e) for e in events], "max_id": mx})


@app.post("/ingest")
async def ingest(
    request: Request,
    payload: dict,
    background_tasks: BackgroundTasks,
    x_api_key: str = Header(default=""),
    x_device_token: str | None = Header(default=None),
):
    db_auth: Session = SessionLocal()
    try:
        device_row = _resolve_device_by_token(db_auth, x_device_token)
        if not device_row and x_api_key not in MOJ_API_KEYS:
            raise HTTPException(status_code=401, detail="Invalid or missing credentials")
        if device_row:
            payload.setdefault("device_id", device_row.device_id)
            payload.setdefault("machine_id", device_row.machine_id)
            payload.setdefault("hostname", device_row.hostname)
            if device_row.username and not payload.get("username"):
                payload["username"] = device_row.username
            device_row.last_seen_at = datetime.utcnow()
            device_row.status = "online"
            device_row.last_ip = _client_ip(request)
            db_auth.commit()
    finally:
        db_auth.close()

    mid = _agent_storage_id(payload)
    hn = payload.get("hostname", "unknown")
    source_ip = _endpoint_ip(payload, request)

    db: Session = SessionLocal()
    try:
        ensure_policy_row(db)
        policy = load_policy_dict(db)
        risk, alerts_detail, recommendations = compute_risk(payload, policy)
        if payload.get("security_alert"):
            msg = str(payload.get("alert_message") or "Endpoint security alert").strip()
            alert_type = str(payload.get("alert_type") or "security").strip()
            if not any(
                isinstance(a, dict) and a.get("category") == alert_type and a.get("severity") == "high"
                for a in alerts_detail
            ):
                alerts_detail.append(
                    {
                        "severity": str(payload.get("alert_severity") or "high"),
                        "category": alert_type,
                        "message": msg,
                        "recommended_action": "Re-enable Windows Defender real-time protection and verify WinDefend service is running.",
                    }
                )
                risk = max(risk, MOJ_ALERT_MIN_RISK)
        critical_fim = list_critical_fim_for_alerts(payload, policy)
        docs_json = fim_events_for_storage(payload, policy)
        report = AgentReport(
            machine_id=mid,
            hostname=hn,
            username=payload.get("username", "unknown"),
            received_at=datetime.utcnow(),
            firewall=json.dumps(payload.get("firewall", {})),
            defender=json.dumps(payload.get("defender", {})),
            bitlocker=json.dumps(payload.get("bitlocker", {})),
            windows_update=json.dumps(payload.get("windows_update", {})),
            risk_score=risk,
            document_logs=docs_json,
            recommendations=json.dumps(recommendations),
            alerts_detail=json.dumps(alerts_detail),
        )
        db.add(report)
        db.flush()
        for ev in json.loads(docs_json):
            if not isinstance(ev, dict):
                continue
            path_s = str(ev.get("path", "?"))
            sh = ev.get("sha256")
            db.add(
                FimEventLog(
                    report_id=report.id,
                    machine_id=mid,
                    hostname=hn,
                    username=payload.get("username", "unknown"),
                    client_ip=source_ip,
                    received_at=report.received_at,
                    path=path_s,
                    event=str(ev.get("event", "?"))[:64],
                    severity=str(ev.get("severity", "info"))[:16],
                    noise=1 if ev.get("noise") else 0,
                    sha256=str(sh)[:128] if sh else None,
                )
            )
        db.commit()
    finally:
        db.close()

    background_tasks.add_task(_dispatch_risk_notifications, mid, hn, risk, alerts_detail, critical_fim)

    return {"ok": True, "risk_score": risk, "alerts": alerts_detail, "recommended_actions": recommendations}


@app.get("/api/v1/devices")
def api_devices():
    """JSON feed for integrations (SIEM, automation). Stateless-friendly for horizontal scale behind a load balancer."""
    devices = _load_dashboard_devices()
    out = []
    for d in devices:
        out.append(
            {
                "machine_id": d["machine_id"],
                "display_name": d.get("display_name") or d["hostname"],
                "hostname": d["hostname"],
                "username": d["username"],
                "received_at": _iso_z(d["received_at"]),
                "risk_score": d["risk_score"],
                "posture": d["posture"],
                "file_events": d["document_logs"],
                "alerts": d["alerts_detail"],
            }
        )
    return JSONResponse({"devices": out})


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    devices = _load_dashboard_devices()
    fleet_summary = _fleet_posture_summary(devices)
    return templates.TemplateResponse(
        "home.html",
        {"request": request, "nav_active": "home", "fleet_summary": fleet_summary, **_user_context(request)},
    )


def _feature_page(template: str, nav: str, posture_key: str, request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    devices = _load_dashboard_devices()
    return templates.TemplateResponse(
        template,
        {
            "request": request,
            "nav_active": nav,
            "posture_key": posture_key,
            "fleet_summary": _fleet_posture_summary(devices),
            "devices": devices,
            **_user_context(request),
        },
    )


@app.get("/features/firewall", response_class=HTMLResponse)
def page_firewall(request: Request):
    return _feature_page("feature_security_monitor.html", "security-monitor", "firewall", request)


@app.get("/features/defender", response_class=HTMLResponse)
def page_defender(request: Request):
    return _feature_page("feature_security_monitor.html", "security-monitor", "defender", request)


@app.get("/features/bitlocker", response_class=HTMLResponse)
def page_bitlocker(request: Request):
    return _feature_page("feature_security_monitor.html", "security-monitor", "bitlocker", request)


@app.get("/features/updates", response_class=HTMLResponse)
def page_updates(request: Request):
    return _feature_page("feature_security_monitor.html", "security-monitor", "windows_update", request)


@app.get("/features/security-monitor", response_class=HTMLResponse)
def page_security_monitor(request: Request):
    return _feature_page("feature_security_monitor.html", "security-monitor", "firewall", request)


@app.get("/features/file-integrity", response_class=HTMLResponse)
def page_file_integrity(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    devices = _load_dashboard_devices()
    registered_devices = _load_registered_devices()
    fleet_summary = _fleet_posture_summary(devices)
    db: Session = SessionLocal()
    try:
        ensure_policy_row(db)
        fim_policy = load_policy_dict(db)
        row = db.get(FimGlobalPolicy, 1)
        fim_policy_updated_at = None
        if row and row.updated_at:
            fim_policy_updated_at = row.updated_at.isoformat() + "Z"
    finally:
        db.close()
    fim_embed = {
        "watch_paths": fim_policy["watch_paths"],
        "ignore_extensions": fim_policy["ignore_extensions"],
        "write_key_required": bool(MOJ_FIM_POLICY_WRITE_KEY),
        "updated_at": fim_policy_updated_at,
    }
    return templates.TemplateResponse(
        "feature_fim.html",
        {
            "request": request,
            "nav_active": "fim",
            "fleet_summary": fleet_summary,
            "recent_fim": _recent_fim_rows(devices),
            "registered_devices": registered_devices,
            "fim_policy": fim_policy,
            "fim_policy_write_key_required": bool(MOJ_FIM_POLICY_WRITE_KEY),
            "fim_policy_updated_at": fim_policy_updated_at,
            "fim_policy_embed_json": json.dumps(fim_embed),
            **_user_context(request),
        },
    )


@app.get("/features/change-log", response_class=HTMLResponse)
def page_change_log(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    events, max_id = _load_fim_timeline(TIMELINE_PAGE_LIMIT)
    grouped = _group_fim_events(events)
    registered_devices = _load_registered_devices()
    sec_events, sec_max = _load_security_timeline(SECURITY_PAGE_LIMIT)
    return templates.TemplateResponse(
        "feature_change_log.html",
        {
            "request": request,
            "nav_active": "changelog",
            "timeline_events": events,
            "timeline_integrity": grouped["integrity"],
            "timeline_confidentiality": grouped["confidentiality"],
            "timeline_deleted": grouped["deleted"],
            "timeline_max_id": max_id or 0,
            "registered_devices": registered_devices,
            "security_events": sec_events,
            "security_max_id": sec_max,
            **_user_context(request),
        },
    )


@app.get("/features/settings", response_class=HTMLResponse)
def page_settings(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    return templates.TemplateResponse(
        "feature_settings_index.html",
        {
            "request": request,
            "nav_active": "settings",
            **_user_context(request),
        },
    )


@app.get("/features/settings/account", response_class=HTMLResponse)
def page_settings_account(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    u = guard
    uname = (u.username or "").strip()
    return templates.TemplateResponse(
        "feature_settings_account.html",
        {
            "request": request,
            "nav_active": "settings",
            "account_username": uname or None,
            "account_email": u.email,
            **_user_context(request),
        },
    )


@app.get("/features/settings/privacy", response_class=HTMLResponse)
def page_settings_privacy(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    return templates.TemplateResponse(
        "feature_settings_privacy.html",
        {
            "request": request,
            "nav_active": "settings",
            **_user_context(request),
        },
    )


@app.get("/features/settings/notifications", response_class=HTMLResponse)
def page_settings_notifications(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    return templates.TemplateResponse(
        "feature_settings_notifications.html",
        {
            "request": request,
            "nav_active": "settings",
            **_user_context(request),
        },
    )


@app.get("/features/risk-scoring", response_class=HTMLResponse)
def page_risk_scoring(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    devices = _load_dashboard_devices()
    fleet_summary = _fleet_posture_summary(devices)
    stats = _device_stats(devices)
    return templates.TemplateResponse(
        "feature_risk.html",
        {
            "request": request,
            "nav_active": "risk",
            "fleet_summary": fleet_summary,
            "stats": stats,
            "w_firewall": WEIGHT_FIREWALL_DISABLED,
            "w_defender": WEIGHT_DEFENDER_REALTIME_OFF,
            "w_bitlocker": WEIGHT_BITLOCKER_OFF,
            "w_windows_update": WEIGHT_WINDOWS_UPDATE_STALE,
            "w_fim_base": WEIGHT_FIM_BASE,
            "w_fim_extra": WEIGHT_FIM_PER_EXTRA,
            "w_fim_cap": WEIGHT_FIM_EXTRA_CAP,
            **_user_context(request),
        },
    )


@app.get("/features/connect", response_class=HTMLResponse)
def page_connect(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    base = str(request.base_url).rstrip("/")
    return templates.TemplateResponse(
        "feature_connect.html",
        {
            "request": request,
            "nav_active": "connect",
            "public_ingest_url": f"{base}/ingest",
            "public_origin": base,
            "allow_browser_simulate": MOJ_BROWSER_SIMULATE,
            **_user_context(request),
        },
    )


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    guard = _require_ui_user(request)
    if isinstance(guard, RedirectResponse):
        return guard
    devices = _load_dashboard_devices()
    registered_devices = _load_registered_devices()
    stats = _device_stats(devices)
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "nav_active": "dashboard",
            "devices": devices,
            "registered_devices": registered_devices,
            "stats": stats,
            **_user_context(request),
        },
    )
