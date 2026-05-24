"""Optional interactive SMTP setup: writes backend/.env after user consent."""

from __future__ import annotations

import os
import re
from getpass import getpass
from pathlib import Path

try:
    from dotenv import dotenv_values
except ImportError:
    dotenv_values = None


def _backend_dotenv_path(agent_dir: Path) -> Path:
    return (agent_dir.parent / "backend" / ".env").resolve()


def _smtp_app_password_path(agent_dir: Path) -> Path:
    return (agent_dir.parent / "backend" / "smtp-app-password.txt").resolve()


def _smtp_configured_in_process() -> bool:
    h = (os.environ.get("MOJ_SMTP_HOST") or "").strip()
    f = (os.environ.get("MOJ_SMTP_FROM") or "").strip()
    return bool(h and f)


def _quote_env_value(value: str) -> str:
    if re.search(r'[\n\r"#=]', value) or value.strip() != value or " " in value:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _read_dotenv(path: Path) -> dict[str, str]:
    if dotenv_values is None or not path.exists():
        return {}
    raw = dotenv_values(path)
    out: dict[str, str] = {}
    for k, v in raw.items():
        if k and v is not None and str(v).strip() != "":
            out[k] = str(v)
    return out


def _smtp_in_dotenv(path: Path) -> bool:
    data = _read_dotenv(path)
    return bool((data.get("MOJ_SMTP_HOST") or "").strip() and (data.get("MOJ_SMTP_FROM") or "").strip())


def _smtp_password_on_disk(agent_dir: Path) -> bool:
    p = _smtp_app_password_path(agent_dir)
    if not p.is_file():
        return False
    try:
        return bool(p.read_text(encoding="utf-8").strip())
    except OSError:
        return False


def _smtp_setup_complete(env_path: Path, agent_dir: Path) -> bool:
    """Host + From in .env, and password either in .env or in smtp-app-password.txt."""
    if not _smtp_in_dotenv(env_path):
        return False
    data = _read_dotenv(env_path)
    if (data.get("MOJ_SMTP_PASSWORD") or "").strip():
        return True
    return _smtp_password_on_disk(agent_dir)


def _write_dotenv_merge(path: Path, updates: dict[str, str], *, remove_keys: frozenset[str] | None = None) -> None:
    if dotenv_values is None:
        raise RuntimeError("python-dotenv is not installed")
    merged: dict[str, str] = {}
    if path.exists():
        for k, v in dict(dotenv_values(path)).items():
            if k and v is not None and str(v).strip() != "":
                merged[k] = str(v)
    merged.update(updates)
    for k in remove_keys or frozenset():
        merged.pop(k, None)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []

    def _line(key: str, val: str) -> str:
        if "PASSWORD" in key.upper():
            escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
            return f'{key}="{escaped}"'
        return f"{key}={_quote_env_value(str(val))}"

    for key in sorted(merged.keys()):
        val = merged[key]
        if not str(val).strip():
            continue
        lines.append(_line(key, str(val)))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_optional_smtp_wizard(agent_dir: Path) -> None:
    if os.environ.get("MOJ_SKIP_EMAIL_SETUP", "").lower() in ("1", "true", "yes"):
        return
    if _smtp_configured_in_process():
        return

    if dotenv_values is None:
        print(
            "[MOJ] SMTP wizard needs python-dotenv. From the project venv run: "
            "python -m pip install -r agent/requirements.txt"
        )
        return

    env_path = _backend_dotenv_path(agent_dir)
    if not env_path.parent.is_dir():
        print(
            f"[MOJ] SMTP wizard skipped: no backend folder next to this agent ({env_path.parent}). "
            "Use the full project layout (agent/ and backend/ as siblings)."
        )
        return

    if _smtp_setup_complete(env_path, agent_dir):
        return

    print()
    print("MOJ Monitor - email (SMTP)")
    print("The web app sends registration and sign-in codes through your mail provider.")
    print(f"If you continue, settings are saved only to this file on disk:\n  {env_path}")
    print("The MOJ server reads that file when it starts (nothing is uploaded).")
    ans = input("Configure SMTP now? [y/N]: ").strip().lower()
    if ans not in ("y", "yes"):
        print("Skipped. To skip this question later, set environment variable MOJ_SKIP_EMAIL_SETUP=1 before starting the agent.")
        return

    print()
    print("Step 1: the mailbox that will send mail (same as your login for Gmail / Microsoft).")
    email_from = input("Send-from email address: ").strip().lower()
    if not email_from or "@" not in email_from:
        print("Aborted: enter a full email address (example@gmail.com).")
        return

    el = email_from.rsplit("@", 1)[-1]
    use_tls = False
    port = 587
    if el in ("gmail.com", "googlemail.com"):
        host = "smtp.gmail.com"
        print("\nGmail detected: using smtp.gmail.com, port 587, STARTTLS on (implicit TLS off).")
        print("Create an App password: Google Account - Security - 2-Step Verification - App passwords.")
    elif el in ("outlook.com", "hotmail.com", "live.com", "msn.com"):
        host = "smtp.office365.com"
        print("\nMicrosoft consumer mail detected: using smtp.office365.com, port 587, STARTTLS on.")
    else:
        print("\nCustom domain: enter SMTP details (press Enter for each bracketed default).")
        host = input("SMTP host [smtp.gmail.com]: ").strip() or "smtp.gmail.com"
        port_s = input("SMTP port [587]: ").strip() or "587"
        try:
            port = int(port_s)
        except ValueError:
            print("Invalid port; using 587.")
            port = 587
        implicit = input("Use implicit TLS (SMTP_SSL), e.g. port 465? [N]: ").strip().lower()
        use_tls = implicit in ("y", "yes")
        if use_tls and port == 587:
            port = 465
            print("Using port 465 for implicit TLS.")

    user = input(f"SMTP login username (usually same as address) [{email_from}]: ").strip() or email_from

    print("\nGmail: use a 16-character App password (not your normal password). Spaces are OK; they will be removed.")
    pw_hidden = getpass("App / SMTP password (hidden; paste then Enter): ").strip()
    password = re.sub(r"\s+", "", pw_hidden)
    if not password:
        print("Hidden input was empty (common in some cmd windows).")
        password = re.sub(r"\s+", "", input("Enter password again (VISIBLE on screen): ").strip())
    if not password:
        print("Aborted: password is required.")
        return

    starttls = "0" if use_tls else "1"
    use_tls_s = "1" if use_tls else "0"

    updates = {
        "MOJ_SMTP_HOST": host,
        "MOJ_SMTP_PORT": str(port),
        "MOJ_SMTP_FROM": email_from,
        "MOJ_SMTP_USER": user,
        "MOJ_SMTP_USE_TLS": use_tls_s,
        "MOJ_SMTP_STARTTLS": starttls,
    }
    pwd_path = _smtp_app_password_path(agent_dir)
    try:
        _write_dotenv_merge(env_path, updates, remove_keys=frozenset({"MOJ_SMTP_PASSWORD"}))
        pwd_path.write_text(password + "\n", encoding="utf-8")
    except Exception as e:
        print(f"Could not write SMTP config: {e}")
        return

    print()
    print(f"Saved SMTP settings to {env_path}")
    print(f"App password saved to {pwd_path} (one line; not in .env — safe for git).")
    print('Restart the "MOJ Monitor - server" window (Ctrl+C, then run the launcher again) so the web app loads them.')
    print()
