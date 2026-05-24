from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Boolean
from datetime import datetime
from db import Base


class FimGlobalPolicy(Base):
    """Single-row (id=1): fleet-wide watch paths and noise filters for FIM."""

    __tablename__ = "fim_global_policy"

    id = Column(Integer, primary_key=True)
    watch_paths = Column(Text, default="[]")
    ignore_extensions = Column(Text, default="[]")
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class FimEventLog(Base):
    """Append-only file-change events for timeline / change log (one row per file event in a report)."""

    __tablename__ = "fim_event_logs"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(Integer, nullable=True, index=True)
    machine_id = Column(String, index=True)
    hostname = Column(String, index=True)
    username = Column(String, nullable=True)
    client_ip = Column(String, nullable=True)
    received_at = Column(DateTime, default=datetime.utcnow, index=True)
    path = Column(Text)
    event = Column(String)
    severity = Column(String)
    noise = Column(Integer, default=0)
    sha256 = Column(String, nullable=True)


class AgentReport(Base):
    __tablename__ = "agent_reports"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True)
    hostname = Column(String, index=True)
    username = Column(String, index=True)
    received_at = Column(DateTime, default=datetime.utcnow, index=True)

    firewall = Column(Text)
    defender = Column(Text)
    bitlocker = Column(Text)
    windows_update = Column(Text)
    risk_score = Column(Integer, default=0)

    document_logs = Column(Text, default="[]")
    recommendations = Column(Text, default="[]")
    alerts_detail = Column(Text, default="[]")


class UserAccount(Base):
    __tablename__ = "user_accounts"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=True)
    email = Column(String, unique=True, index=True, nullable=False)
    phone = Column(String, nullable=True)
    password_hash = Column(String, nullable=False)
    mfa_channel = Column(String, default="email", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class PendingRegistration(Base):
    """Email verification before the single UserAccount row is created."""

    __tablename__ = "pending_registrations"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    email = Column(String, index=True, nullable=False)
    code = Column(String, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    consumed = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AuthChallenge(Base):
    __tablename__ = "auth_challenges"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("user_accounts.id"), nullable=False, index=True)
    code = Column(String, nullable=False)
    purpose = Column(String, nullable=False)  # login / reset / delete
    expires_at = Column(DateTime, nullable=False)
    consumed = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class FolderWatch(Base):
    __tablename__ = "folder_watches"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("user_accounts.id"), nullable=False, index=True)
    display_name = Column(String, nullable=False)
    folder_path = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class MonitoredDevice(Base):
    """Endpoint agent registration and online heartbeat status."""

    __tablename__ = "monitored_devices"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String, unique=True, index=True, nullable=False)
    machine_id = Column(String, index=True, nullable=False)
    hostname = Column(String, index=True, nullable=False)
    display_name = Column(String, nullable=True)
    username = Column(String, nullable=True)
    platform = Column(String, nullable=False, default="windows")
    status = Column(String, nullable=False, default="offline")
    auth_token_hash = Column(String, nullable=False, index=True)
    watched_folders = Column(Text, nullable=False, default="[]")
    last_seen_at = Column(DateTime, nullable=True, index=True)
    last_ip = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
