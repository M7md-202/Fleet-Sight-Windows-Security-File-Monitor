"""Send a test email using backend/.env and smtp-app-password.txt. Run from backend/ folder."""
from __future__ import annotations

import sys
from pathlib import Path

_backend = Path(__file__).resolve().parent.parent
if str(_backend) not in sys.path:
    sys.path.insert(0, str(_backend))

import alerting  # noqa: E402
from config import MOJ_ALERT_EMAIL_TO, smtp_configured, smtp_settings  # noqa: E402


def main() -> int:
    if not smtp_configured():
        print("SMTP not configured. Set MOJ_SMTP_HOST, MOJ_SMTP_FROM, MOJ_SMTP_USER, and password.")
        print("Password: MOJ_SMTP_PASSWORD in .env or backend/smtp-app-password.txt")
        return 1
    cfg = smtp_settings()
    assert cfg is not None
    to_addr = (MOJ_ALERT_EMAIL_TO or cfg.get("user") or "").strip()
    if not to_addr:
        print("Set MOJ_ALERT_EMAIL_TO or MOJ_SMTP_USER as the recipient.")
        return 1
    alerting.send_smtp_email(
        host=cfg["host"],
        port=cfg["port"],
        user=cfg.get("user"),
        password=cfg.get("password"),
        mail_from=cfg["from_addr"],
        mail_to=to_addr,
        subject="MOJ Monitor SMTP test",
        body_text="If you received this, external SMTP (STARTTLS + login) is working.",
        use_tls=cfg["use_tls"],
        starttls=cfg["starttls"],
    )
    print(f"OK: test email sent to {to_addr} via {cfg['host']}:{cfg['port']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
