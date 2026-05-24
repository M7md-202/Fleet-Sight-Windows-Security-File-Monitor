import os
import re
from pathlib import Path

_backend_dir = Path(__file__).resolve().parent
_env_file = _backend_dir / ".env"


def _load_env_file(path: Path) -> None:
    """Load KEY=VALUE lines into os.environ (does not override existing vars)."""
    if not path.is_file():
        return
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


try:
    from dotenv import load_dotenv

    load_dotenv(_env_file, override=False)
except Exception:
    pass
_load_env_file(_env_file)


def _split_keys(raw: str | None) -> set[str]:
    if not raw or not raw.strip():
        return set()
    return {k.strip() for k in raw.split(",") if k.strip()}


def _int_env(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


# Comma-separated API keys (production). Falls back to single demo key if unset.
MOJ_API_KEYS: set[str] = _split_keys(os.environ.get("MOJ_API_KEYS"))
if not MOJ_API_KEYS:
    MOJ_API_KEYS = {"DEMO-KEY-CHANGE-ME"}

# Optional: POST JSON to this URL when risk is high (e.g. Slack / Teams incoming webhook).
MOJ_ALERT_WEBHOOK = os.environ.get("MOJ_ALERT_WEBHOOK", "").strip() or None
MOJ_ALERT_MIN_RISK = _int_env("MOJ_ALERT_MIN_RISK", 60)
# Also POST webhook on critical FIM (high-severity file events) even if total risk is below MOJ_ALERT_MIN_RISK.
MOJ_ALERT_WEBHOOK_ON_CRITICAL_FIM = os.environ.get("MOJ_ALERT_WEBHOOK_ON_CRITICAL_FIM", "1").lower() in (
    "1",
    "true",
    "yes",
)

# Optional: require this header value for PUT /api/v1/fim/settings (same as legacy /api/v1/fim/policy).
MOJ_FIM_POLICY_WRITE_KEY = os.environ.get("MOJ_FIM_POLICY_WRITE_KEY", "").strip() or None

# SMTP for critical FIM email (optional). MOJ_ALERT_EMAIL_TO must be set to enable.
MOJ_ALERT_EMAIL_TO = os.environ.get("MOJ_ALERT_EMAIL_TO", "").strip() or None
MOJ_SMTP_HOST = os.environ.get("MOJ_SMTP_HOST", "").strip() or None
MOJ_SMTP_PORT = _int_env("MOJ_SMTP_PORT", 587)
# MOJ_SMTP_* are canonical; SMTP_USER / SMTP_PASSWORD are accepted aliases.
MOJ_SMTP_USER = (os.environ.get("MOJ_SMTP_USER") or os.environ.get("SMTP_USER") or "").strip() or None
MOJ_SMTP_PASSWORD = (os.environ.get("MOJ_SMTP_PASSWORD") or os.environ.get("SMTP_PASSWORD") or "").strip() or None
# Optional: one-line app password in backend/smtp-app-password.txt (spaces OK; never commit). Loaded if MOJ_SMTP_PASSWORD is unset.
_smtp_pw_file = _backend_dir / "smtp-app-password.txt"
if not MOJ_SMTP_PASSWORD and _smtp_pw_file.is_file():
    try:
        _raw_pw = _smtp_pw_file.read_text(encoding="utf-8").strip()
        if _raw_pw:
            # Accept plain password or accidental "MOJ_SMTP_PASSWORD=xxxx" paste
            if "=" in _raw_pw and _raw_pw.split("=", 1)[0].strip().upper().replace(" ", "") in (
                "MOJ_SMTP_PASSWORD",
                "SMTP_PASSWORD",
            ):
                _raw_pw = _raw_pw.split("=", 1)[1].strip()
            MOJ_SMTP_PASSWORD = re.sub(r"\s+", "", _raw_pw)
    except OSError:
        pass
# Gmail app passwords are 16 chars; users often paste with spaces — collapse before SMTP login.
if MOJ_SMTP_PASSWORD:
    MOJ_SMTP_PASSWORD = re.sub(r"\s+", "", MOJ_SMTP_PASSWORD)
MOJ_SMTP_FROM = os.environ.get("MOJ_SMTP_FROM", "").strip() or None
MOJ_SMTP_USE_TLS = os.environ.get("MOJ_SMTP_USE_TLS", "").lower() in ("1", "true", "yes")
MOJ_SMTP_STARTTLS = os.environ.get("MOJ_SMTP_STARTTLS", "1").lower() in ("1", "true", "yes", "")
# Set to 1 only if TLS verify fails locally (e.g. antivirus HTTPS scanning, strict OpenSSL CA quirks on Windows).
MOJ_SMTP_INSECURE_TLS = os.environ.get("MOJ_SMTP_INSECURE_TLS", "").lower() in ("1", "true", "yes")


def _is_local_smtp_host(host: str | None) -> bool:
    h = (host or "").strip().lower()
    return h in ("127.0.0.1", "localhost", "::1")


def smtp_configured() -> bool:
    """True when external or local SMTP is ready to send."""
    if not MOJ_SMTP_HOST or not MOJ_SMTP_FROM:
        return False
    if _is_local_smtp_host(MOJ_SMTP_HOST):
        return True
    return bool(MOJ_SMTP_USER and MOJ_SMTP_PASSWORD)


def smtp_settings() -> dict | None:
    """Settings dict for alerting.send_smtp_email (Gmail / M365 / other providers)."""
    if not smtp_configured():
        return None
    return {
        "host": MOJ_SMTP_HOST,
        "port": MOJ_SMTP_PORT,
        "user": MOJ_SMTP_USER,
        "password": MOJ_SMTP_PASSWORD,
        "from_addr": MOJ_SMTP_FROM,
        "use_tls": MOJ_SMTP_USE_TLS,
        "starttls": MOJ_SMTP_STARTTLS,
    }

# Optional: SMS alerting through Twilio.
MOJ_ALERT_SMS_TO = os.environ.get("MOJ_ALERT_SMS_TO", "").strip() or None
MOJ_TWILIO_ACCOUNT_SID = os.environ.get("MOJ_TWILIO_ACCOUNT_SID", "").strip() or None
MOJ_TWILIO_AUTH_TOKEN = os.environ.get("MOJ_TWILIO_AUTH_TOKEN", "").strip() or None
MOJ_TWILIO_FROM = os.environ.get("MOJ_TWILIO_FROM", "").strip() or None

# Comma-separated allowed browser origins for CORS, or * for any (default). Use when the UI is not same-origin (IDE preview, etc.).
MOJ_CORS_ORIGINS = os.environ.get("MOJ_CORS_ORIGINS", "*").strip()

# Set MOJ_EXPOSE_DEV_API=1 to enable /docs and /openapi.json (hidden by default for end users).

# Allow the Connect & test page to POST sample reports from the browser (same origin). Set to 0 to disable.
MOJ_BROWSER_SIMULATE = os.environ.get("MOJ_BROWSER_SIMULATE", "1").lower() in ("1", "true", "yes")
