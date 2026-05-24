from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from windows_telemetry import (
    get_defender_security_status,
    get_machine_guid,
    get_recent_security_events,
    get_system_status,
)

AGENT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = AGENT_DIR / "agent-config.json"
DEFAULT_QUEUE = AGENT_DIR / "queue" / "pending_events.jsonl"
DEFAULT_LOG = AGENT_DIR / "logs" / "agent.log"


def _utc_now() -> str:
    return datetime.utcnow().isoformat() + "Z"


def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def _sha256_file(path: str, max_bytes: int) -> str | None:
    try:
        if not os.path.isfile(path):
            return None
        if os.path.getsize(path) > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


_SAMPLE_DEVICE_IDS = frozenset({"win-device-001", "win-device-employee"})


def _resolve_machine_id() -> str:
    guid = get_machine_guid()
    if guid:
        return f"win-{guid}"
    return f"win-{socket.gethostname().lower()}"


def _normalize_device_id(configured: str, machine_id: str) -> str:
    """Each physical PC needs its own id. Sample placeholders are replaced with machine_id."""
    cid = str(configured or "").strip()
    if not cid or cid in _SAMPLE_DEVICE_IDS:
        return machine_id
    return cid


def _local_ipv4() -> str | None:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(2)
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None


@dataclass
class AgentConfig:
    server_url: str
    device_id: str
    watched_folders: list[str]
    polling_interval_sec: int
    heartbeat_interval_sec: int
    config_poll_interval_sec: int
    verify_tls: bool
    api_key: str
    device_token: str
    queue_file: Path
    hash_max_bytes: int
    security_event_limit: int
    defender_check_interval_sec: int


def _default_config_payload() -> dict[str, Any]:
    return {
        "server_url": "http://127.0.0.1:8000",
        "device_id": _resolve_machine_id(),
        "watched_folders": [str(AGENT_DIR / "secure_docs")],
        "polling_interval_sec": 10,
        "heartbeat_interval_sec": 30,
        "config_poll_interval_sec": 20,
        "verify_tls": False,
        "auth": {"api_key": "DEMO-KEY-CHANGE-ME", "device_token": ""},
        "queue_file": str(DEFAULT_QUEUE),
        "hash_max_bytes": 2097152,
        "security_event_limit": 8,
        "defender_check_interval_sec": 15,
    }


def load_config(path: Path) -> AgentConfig:
    if not path.exists():
        _ensure_parent(path)
        path.write_text(json.dumps(_default_config_payload(), indent=2), encoding="utf-8")
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in {path} ({exc}). "
            "Use double backslashes in Windows paths (C:\\\\Users\\\\...). "
            "Copy agent/agent-config.employee.example.json as a clean template."
        ) from exc
    machine_id = _resolve_machine_id()
    configured_device_id = str(raw.get("device_id") or "").strip()
    device_id = _normalize_device_id(configured_device_id, machine_id)
    if device_id != configured_device_id:
        raw["device_id"] = device_id
        auth_block = raw.get("auth") or {}
        if auth_block.get("device_token"):
            auth_block["device_token"] = ""
            raw["auth"] = auth_block
        path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    auth = raw.get("auth") or {}
    server_url = str(raw.get("server_url") or "http://127.0.0.1:8000").rstrip("/")
    env_server_url = os.environ.get("MOJ_SERVER_URL", "").strip().rstrip("/")
    if env_server_url:
        server_url = env_server_url
    queue_file = Path(str(raw.get("queue_file") or DEFAULT_QUEUE))
    api_key = str(auth.get("api_key") or "").strip()
    env_api_key = os.environ.get("MOJ_API_KEY", "").strip()
    if env_api_key:
        api_key = env_api_key
    return AgentConfig(
        server_url=server_url,
        device_id=device_id,
        watched_folders=[str(p).strip() for p in (raw.get("watched_folders") or []) if str(p).strip()],
        polling_interval_sec=max(5, int(raw.get("polling_interval_sec") or 10)),
        heartbeat_interval_sec=max(10, int(raw.get("heartbeat_interval_sec") or 30)),
        config_poll_interval_sec=max(10, int(raw.get("config_poll_interval_sec") or 20)),
        verify_tls=bool(raw.get("verify_tls", False)),
        api_key=api_key,
        device_token=str(auth.get("device_token") or "").strip(),
        queue_file=queue_file,
        hash_max_bytes=max(1024, int(raw.get("hash_max_bytes") or 2097152)),
        security_event_limit=max(1, int(raw.get("security_event_limit") or 8)),
        defender_check_interval_sec=max(5, int(raw.get("defender_check_interval_sec") or 15)),
    )


def save_device_token(config_path: Path, token: str) -> None:
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    auth = raw.get("auth") or {}
    auth["device_token"] = token
    raw["auth"] = auth
    config_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")


class DurableQueue:
    def __init__(self, queue_file: Path) -> None:
        self.queue_file = queue_file
        _ensure_parent(queue_file)
        self._lock = threading.RLock()

    def _load_unlocked(self) -> list[dict]:
        if not self.queue_file.exists():
            return []
        out: list[dict] = []
        with self.queue_file.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    def load(self) -> list[dict]:
        with self._lock:
            return self._load_unlocked()

    def _save_unlocked(self, entries: list[dict]) -> None:
        with self.queue_file.open("w", encoding="utf-8") as f:
            for item in entries:
                f.write(json.dumps(item, separators=(",", ":")) + "\n")

    def save(self, entries: list[dict]) -> None:
        with self._lock:
            self._save_unlocked(entries)

    def append(self, payload: dict) -> None:
        with self._lock:
            entries = self._load_unlocked()
            entries.append(payload)
            self._save_unlocked(entries[-5000:])


class FolderMonitor(FileSystemEventHandler):
    def __init__(self, watched_folders: list[str], hash_max_bytes: int) -> None:
        self._lock = threading.Lock()
        self._changes: list[dict[str, Any]] = []
        self._roots = [os.path.abspath(p) for p in watched_folders]
        self._hash_max_bytes = hash_max_bytes

    def _rel_path(self, p: str) -> str:
        full = os.path.abspath(p)
        for root in self._roots:
            if full == root or full.startswith(root + os.sep):
                try:
                    return os.path.relpath(full, root).replace("\\", "/")
                except ValueError:
                    return full.replace("\\", "/")
        return full.replace("\\", "/")

    def _record(self, event_type: str, src_path: str, dest_path: str | None = None) -> None:
        if os.path.isdir(src_path):
            return
        entry: dict[str, Any] = {
            "path": self._rel_path(src_path),
            "event": event_type,
            "sha256": None,
            "severity": "info",
            "noise": False,
        }
        if event_type in ("created", "modified", "moved"):
            target = dest_path or src_path
            entry["sha256"] = _sha256_file(target, self._hash_max_bytes)
        if event_type == "moved" and dest_path:
            entry["dest_path"] = self._rel_path(dest_path)
        with self._lock:
            self._changes.append(entry)

    def on_created(self, event):  # noqa: N802
        self._record("created", event.src_path)

    def on_modified(self, event):  # noqa: N802
        self._record("modified", event.src_path)

    def on_deleted(self, event):  # noqa: N802
        self._record("deleted", event.src_path)

    def on_moved(self, event):  # noqa: N802
        self._record("moved", event.src_path, getattr(event, "dest_path", None))

    def drain(self) -> list[dict[str, Any]]:
        with self._lock:
            out = list(self._changes)
            self._changes.clear()
            return out


class EndpointClient:
    def __init__(self, config: AgentConfig, logger: logging.Logger) -> None:
        self.config = config
        self.logger = logger
        self.session = requests.Session()

    def _headers(self, include_api_key: bool = False) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.config.device_token:
            h["x-device-token"] = self.config.device_token
        if include_api_key and self.config.api_key:
            h["x-api-key"] = self.config.api_key
        return h

    def register(self, payload: dict[str, Any]) -> str:
        r = self.session.post(
            f"{self.config.server_url}/api/v1/agent/register",
            json=payload,
            headers=self._headers(include_api_key=True),
            timeout=20,
            verify=self.config.verify_tls,
        )
        r.raise_for_status()
        data = r.json()
        return str(data.get("device_token") or "")

    def heartbeat(self, payload: dict[str, Any]) -> None:
        r = self.session.post(
            f"{self.config.server_url}/api/v1/agent/heartbeat",
            json=payload,
            headers=self._headers(include_api_key=not bool(self.config.device_token)),
            timeout=20,
            verify=self.config.verify_tls,
        )
        r.raise_for_status()

    def send_events(self, payload: dict[str, Any]) -> None:
        r = self.session.post(
            f"{self.config.server_url}/api/v1/agent/events",
            json=payload,
            headers=self._headers(include_api_key=not bool(self.config.device_token)),
            timeout=30,
            verify=self.config.verify_tls,
        )
        r.raise_for_status()

    def send_security_alert(self, payload: dict[str, Any]) -> None:
        """Send high-priority posture alert immediately (bypasses DurableQueue)."""
        self.send_events(payload)

    def fetch_agent_config(self, machine_id: str) -> list[str]:
        r = self.session.get(
            f"{self.config.server_url}/api/v1/agent/config",
            params={"machine_id": machine_id},
            headers=self._headers(include_api_key=not bool(self.config.device_token)),
            timeout=5,
            verify=self.config.verify_tls,
        )
        r.raise_for_status()
        data = r.json() if r.content else {}
        items = data.get("watched_folders") or []
        out: list[str] = []
        if isinstance(items, list):
            for p in items:
                s = str(p or "").strip()
                if s:
                    out.append(s)
        return out


def _setup_logging() -> logging.Logger:
    _ensure_parent(DEFAULT_LOG)
    logger = logging.getLogger("moj-agent")
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    fh = logging.FileHandler(DEFAULT_LOG, encoding="utf-8")
    fh.setFormatter(formatter)
    sh = logging.StreamHandler()
    sh.setFormatter(formatter)
    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


def _normalize_folders(paths: list[str]) -> list[str]:
    out: list[str] = []
    for p in paths or []:
        s = str(p or "").strip()
        if not s:
            continue
        full = os.path.abspath(s)
        if full not in out:
            out.append(full)
    return out


def _build_security_alert_payload(
    *,
    config: AgentConfig,
    hostname: str,
    username: str,
    endpoint_ip: str | None,
    defender_status: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    posture = get_system_status()
    posture["defender"] = {
        "realtime_enabled": defender_status.get("realtime_enabled"),
        "windefend_running": defender_status.get("windefend_running"),
    }
    if defender_status.get("defender_off"):
        posture["defender"]["realtime_enabled"] = False
    return {
        "device_id": config.device_id,
        "machine_id": _resolve_machine_id(),
        "hostname": hostname,
        "username": username,
        "endpoint_ip": endpoint_ip,
        "document_changes": [],
        "windows_security_events": [],
        "security_alert": True,
        "alert_type": "defender_disabled",
        "alert_severity": "high",
        "alert_message": reason,
        "collected_at": _utc_now(),
        **posture,
    }


def _defender_monitor_loop(
    config: AgentConfig,
    client: EndpointClient,
    hostname: str,
    username: str,
    endpoint_ip: str | None,
    logger: logging.Logger,
    stop_event: threading.Event,
) -> None:
    """Background thread: detect Defender disabled and POST alert without queue delay."""
    last_off: bool | None = None
    while not stop_event.wait(config.defender_check_interval_sec):
        try:
            status = get_defender_security_status()
            is_off = bool(status.get("defender_off"))
            if is_off and last_off is not True:
                if status.get("windefend_running") is False:
                    reason = "Windows Defender service (WinDefend) is not running."
                else:
                    reason = "Windows Defender real-time protection is disabled."
                payload = _build_security_alert_payload(
                    config=config,
                    hostname=hostname,
                    username=username,
                    endpoint_ip=endpoint_ip,
                    defender_status=status,
                    reason=reason,
                )
                try:
                    client.send_security_alert(payload)
                    logger.warning("SECURITY ALERT sent immediately: %s", reason)
                except Exception as exc:
                    logger.error("Failed to send security alert: %s", exc)
            elif not is_off and last_off is True:
                logger.info("Windows Defender protection restored.")
            last_off = is_off
        except Exception as exc:
            logger.warning("Defender monitor check failed: %s", exc)


def _start_observer_for_folders(folders: list[str], hash_max_bytes: int, logger: logging.Logger) -> tuple[Observer, FolderMonitor, list[str]]:
    valid: list[str] = []
    for folder in _normalize_folders(folders):
        try:
            Path(folder).mkdir(parents=True, exist_ok=True)
            valid.append(folder)
        except Exception as exc:
            logger.warning("Unable to prepare watch folder %s: %s", folder, exc)
    monitor = FolderMonitor(valid, hash_max_bytes)
    observer = Observer()
    for folder in valid:
        observer.schedule(monitor, folder, recursive=True)
    observer.start()
    return observer, monitor, valid


def run(config_path: Path = DEFAULT_CONFIG) -> None:
    logger = _setup_logging()
    config = load_config(config_path)
    if not config.watched_folders:
        config.watched_folders = [str(AGENT_DIR / "secure_docs")]

    hostname = socket.gethostname()
    username = os.environ.get("USERNAME", "unknown")
    endpoint_ip = _local_ipv4()

    observer, monitor, active_folders = _start_observer_for_folders(config.watched_folders, config.hash_max_bytes, logger)
    config.watched_folders = list(active_folders)

    queue = DurableQueue(config.queue_file)
    client = EndpointClient(config, logger)

    machine_id = _resolve_machine_id()
    register_payload = {
        "device_id": config.device_id,
        "machine_id": machine_id,
        "hostname": hostname,
        "username": username,
        "platform": "windows",
        "watched_folders": config.watched_folders,
    }
    if not config.device_token:
        try:
            token = client.register(register_payload)
            if token:
                config.device_token = token
                save_device_token(config_path, token)
                logger.info("Device registered successfully.")
        except Exception as exc:
            logger.error("Registration failed: %s", exc)
    else:
        logger.info("Using existing device token from config.")

    logger.info("Device id: %s | Machine id: %s", config.device_id, machine_id)
    if config.device_id in _SAMPLE_DEVICE_IDS:
        logger.warning(
            "device_id is still a sample value; restart agent after load_config migrates it, "
            "or set a unique device_id per PC in agent-config.json"
        )

    logger.info("Watching folders: %s", ", ".join(config.watched_folders))
    logger.info("Reporting to: %s", config.server_url)

    defender_stop = threading.Event()
    defender_thread = threading.Thread(
        target=_defender_monitor_loop,
        args=(config, client, hostname, username, endpoint_ip, logger, defender_stop),
        name="defender-monitor",
        daemon=True,
    )
    defender_thread.start()
    logger.info(
        "Defender monitor started (check every %ss)",
        config.defender_check_interval_sec,
    )

    last_heartbeat = 0.0
    last_config_poll = 0.0
    last_status_report = 0.0
    try:
        while True:
            logger.info("DEBUG: Step 003 - while loop tick start")
            now = time.time()
            logger.info("DEBUG: Step 004 - computed now=%s", now)
            if now - last_config_poll >= config.config_poll_interval_sec:
                logger.info("DEBUG: Step 005 - config poll window open")
                try:
                    logger.info("DEBUG: Step 006 - calling fetch_agent_config")
                    polled = client.fetch_agent_config(config.device_id)
                    logger.info("DEBUG: Step 007 - fetch_agent_config returned %d folders", len(polled))
                    polled_norm = _normalize_folders(polled)
                    logger.info("DEBUG: Step 008 - normalized polled folders")
                    active_norm = _normalize_folders(active_folders)
                    logger.info("DEBUG: Step 009 - normalized active folders")
                    if polled_norm != active_norm:
                        logger.info("DEBUG: Step 010 - detected folder change, entering hot-reload")
                        logger.info("Hot-reload FIM watch paths from server: %s", ", ".join(polled_norm))
                        logger.info("DEBUG: Step 011 - draining monitor before reload")
                        pending = monitor.drain()
                        logger.info("DEBUG: Step 012 - drained monitor entries=%d", len(pending))
                        if pending:
                            logger.info("DEBUG: Step 013 - queue append bootstrap payload")
                            bootstrap_payload = {
                                "device_id": config.device_id,
                                "machine_id": machine_id,
                                "hostname": hostname,
                                "username": username,
                                "endpoint_ip": endpoint_ip,
                                "document_changes": pending,
                                "windows_security_events": [],
                                "collected_at": _utc_now(),
                                **get_system_status(),
                            }
                            queue.append(bootstrap_payload)
                            logger.info("DEBUG: Step 014 - bootstrap payload appended")
                        try:
                            logger.info("DEBUG: Step 015 - stopping observer")
                            observer.stop()
                            logger.info("DEBUG: Step 016 - joining observer")
                            observer.join(timeout=5)
                            logger.info("DEBUG: Step 017 - observer stopped/joined")
                        except Exception:
                            logger.exception("DEBUG: Step 017b - observer stop/join exception")
                            pass
                        logger.info("DEBUG: Step 018 - starting observer with new folders")
                        observer, monitor, active_folders = _start_observer_for_folders(polled_norm, config.hash_max_bytes, logger)
                        logger.info("DEBUG: Step 019 - observer restart complete")
                        config.watched_folders = list(active_folders)
                        logger.info("DEBUG: Step 020 - active folders updated in memory")
                    last_config_poll = now
                    logger.info("DEBUG: Step 021 - config poll timestamp updated")
                except Exception as exc:
                    last_config_poll = now
                    logger.warning("Agent config poll failed, keeping current watched paths: %s", exc)
                    logger.info("DEBUG: Step 022 - config poll exception handled")
            else:
                logger.info("DEBUG: Step 023 - config poll skipped this tick")
            logger.info("DEBUG: Step 024 - draining monitor for normal payload")
            file_events = monitor.drain()
            logger.info("DEBUG: Step 025 - drain complete, file_events=%d", len(file_events))
            logger.info("DEBUG: Step 026 - collecting recent security events")
            security_events = get_recent_security_events(config.security_event_limit)
            logger.info("DEBUG: Step 027 - security events collected, count=%d", len(security_events))
            logger.info("DEBUG: Step 028 - building payload")
            status_due = (now - last_status_report) >= config.polling_interval_sec
            if file_events or security_events or status_due:
                payload = {
                    "device_id": config.device_id,
                    "machine_id": machine_id,
                    "hostname": hostname,
                    "username": username,
                    "endpoint_ip": endpoint_ip,
                    "document_changes": file_events,
                    "windows_security_events": security_events,
                    "collected_at": _utc_now(),
                    **get_system_status(),
                }
                logger.info("DEBUG: Step 029 - payload built")
                logger.info("DEBUG: Step 030 - appending payload to queue")
                queue.append(payload)
                last_status_report = now
                logger.info("DEBUG: Step 031 - payload appended")
            else:
                logger.info("DEBUG: Step 032 - status report skipped this tick")

            logger.info("DEBUG: Step 033 - loading pending queue")
            pending = queue.load()
            logger.info("DEBUG: Step 034 - pending queue loaded, count=%d", len(pending))
            if pending:
                logger.info("DEBUG: Step 035 - processing pending queue")
                still_pending: list[dict] = []
                for item in pending:
                    try:
                        logger.info("DEBUG: Step 036 - sending queued item")
                        client.send_events(item)
                        logger.info("DEBUG: Step 037 - queued item sent")
                    except Exception as exc:
                        logger.warning("Send failed, keeping in local queue: %s", exc)
                        still_pending.append(item)
                        logger.info("DEBUG: Step 038 - queued item retained")
                queue.save(still_pending)
                logger.info("DEBUG: Step 039 - pending queue save complete, remaining=%d", len(still_pending))
            else:
                logger.info("DEBUG: Step 040 - no pending queue items")

            if now - last_heartbeat >= config.heartbeat_interval_sec:
                logger.info("DEBUG: Step 041 - heartbeat window open")
                try:
                    logger.info("DEBUG: Step 042 - sending heartbeat")
                    client.heartbeat(
                        {
                            "device_id": config.device_id,
                            "machine_id": machine_id,
                            "hostname": hostname,
                            "username": username,
                            "heartbeat_at": _utc_now(),
                        }
                    )
                    last_heartbeat = now
                    logger.info("DEBUG: Step 043 - heartbeat success")
                except Exception as exc:
                    logger.warning("Heartbeat failed: %s", exc)
                    logger.info("DEBUG: Step 044 - heartbeat exception handled")
            else:
                logger.info("DEBUG: Step 045 - heartbeat skipped this tick")

            logger.info("DEBUG: Step 046 - sleeping for %s sec", config.polling_interval_sec)
            time.sleep(config.polling_interval_sec)
    finally:
        defender_stop.set()
        defender_thread.join(timeout=5)
        observer.stop()
        observer.join()


if __name__ == "__main__":
    run()
