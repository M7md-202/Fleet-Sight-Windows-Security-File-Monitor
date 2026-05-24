"""Email and webhook helpers for critical FIM and risk alerts."""

from __future__ import annotations



import json
import logging
import os
import smtplib
import ssl

import urllib.error

import urllib.request

from email.mime.text import MIMEText

from datetime import datetime

from typing import Any



logger = logging.getLogger("moj")


def _smtp_ssl_context() -> ssl.SSLContext:
    """TLS context for SMTP. Prefer certifi on Windows; optional insecure mode for broken MITM (AV HTTPS scan)."""
    if (os.environ.get("MOJ_SMTP_INSECURE_TLS") or "").lower() in ("1", "true", "yes"):
        logger.warning(
            "MOJ_SMTP_INSECURE_TLS is set: SMTP certificate verification is disabled (local/dev only)."
        )
        return ssl._create_unverified_context()
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


try:
    from twilio.rest import Client as TwilioClient  # type: ignore[reportMissingImports]
except Exception:
    TwilioClient = None





def post_alert_webhook(

    url: str,

    *,

    machine_id: str,

    hostname: str,

    risk_score: int,

    alerts: list,

    critical_fim: list[dict[str, Any]] | None = None,

) -> None:

    body: dict[str, Any] = {

        "source": "moj-monitor",

        "machine_id": machine_id,

        "hostname": hostname,

        "risk_score": risk_score,

        "alerts": alerts,

        "timestamp_utc": datetime.utcnow().isoformat() + "Z",

    }

    if critical_fim:

        body["critical_fim_events"] = critical_fim

    try:

        data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(

            url,

            data=data,

            headers={"Content-Type": "application/json"},

            method="POST",

        )

        with urllib.request.urlopen(req, timeout=10) as resp:

            resp.read(256)

    except (urllib.error.URLError, TimeoutError, OSError) as e:

        logger.warning("Alert webhook failed: %s", e)





def _is_local_relay(host: str) -> bool:
    return (host or "").strip().lower() in ("127.0.0.1", "localhost", "::1")


def send_smtp_email(

    *,

    host: str,

    port: int,

    user: str | None,

    password: str | None,

    mail_from: str,

    mail_to: str,

    subject: str,

    body_text: str,

    use_tls: bool,

    starttls: bool,

) -> None:
    """
    Send via smtplib. External providers (Gmail, M365): USE_TLS=0, STARTTLS=1, port 587.
    Flow: SMTP connect -> EHLO -> starttls() -> EHLO -> login() -> sendmail().
    """
    host = (host or "").strip()
    if not host:
        raise ValueError("SMTP host is required (e.g. smtp.gmail.com).")
    if not (mail_from or "").strip():
        raise ValueError("SMTP From address is required.")
    if not _is_local_relay(host) and (not user or not password):
        raise ValueError(
            "SMTP login required. Set MOJ_SMTP_USER and MOJ_SMTP_PASSWORD "
            "(or backend/smtp-app-password.txt)."
        )

    msg = MIMEText(body_text, "plain", "utf-8")

    msg["Subject"] = subject

    msg["From"] = mail_from

    msg["To"] = mail_to



    context = _smtp_ssl_context()

    try:
        if use_tls:

            logger.info("SMTP: %s:%s implicit TLS", host, port)

            with smtplib.SMTP_SSL(host, port, context=context, timeout=30) as server:

                if user and password:

                    server.login(user, password)

                server.sendmail(mail_from, [mail_to], msg.as_string())

        else:

            logger.info("SMTP: %s:%s STARTTLS=%s", host, port, starttls)

            with smtplib.SMTP(host, port, timeout=30) as server:
                server.ehlo()
                if starttls:
                    server.starttls(context=context)
                    server.ehlo()
                if user and password:
                    server.login(user, password)
                server.sendmail(mail_from, [mail_to], msg.as_string())
    except smtplib.SMTPAuthenticationError as e:
        logger.error("SMTP auth failed for %s@%s: %s", user, host, e)
        raise ValueError(
            "SMTP login rejected. Use a Google/Microsoft App Password with 2FA enabled."
        ) from e
    except smtplib.SMTPException as e:
        logger.error("SMTP failed to %s via %s:%s: %s", mail_to, host, port, e)
        raise





def send_critical_fim_email(

    cfg: dict[str, Any],

    *,

    hostname: str,

    machine_id: str,

    events: list[dict[str, Any]],

) -> None:

    to_addr = (cfg.get("to") or "").strip()

    if not to_addr or not events:

        return

    lines = [

        f"MOJ Monitor — critical file integrity events",

        f"Host: {hostname}",

        f"Device ID: {machine_id}",

        f"Time (UTC): {datetime.utcnow().isoformat()}Z",

        "",

    ]

    for ev in events:

        lines.append(f"- [{ev.get('severity', '?')}] {ev.get('event', '?')}: {ev.get('path', '?')}")

    body = "\n".join(lines)

    subject = f"[MOJ Monitor] Critical FIM on {hostname}"

    try:

        send_smtp_email(

            host=cfg["host"],

            port=int(cfg["port"]),

            user=cfg.get("user") or None,

            password=cfg.get("password") or None,

            mail_from=cfg["from_addr"],

            mail_to=to_addr,

            subject=subject,

            body_text=body,

            use_tls=bool(cfg.get("use_tls")),

            starttls=bool(cfg.get("starttls")),

        )

    except Exception as e:

        logger.warning("Critical FIM email failed: %s", e)


def send_sms_twilio(*, account_sid: str, auth_token: str, from_number: str, to_number: str, body: str) -> None:
    if not account_sid or not auth_token or not from_number or not to_number:
        return
    if TwilioClient is None:
        logger.warning("Twilio package not installed; skipping SMS alert.")
        return
    try:
        client = TwilioClient(account_sid, auth_token)
        client.messages.create(from_=from_number, to=to_number, body=body)
    except Exception as e:
        logger.warning("Twilio SMS failed: %s", e)
