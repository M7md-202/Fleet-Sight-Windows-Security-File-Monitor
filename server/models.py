from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from db import Base

class AgentReport(Base):
    __tablename__ = "agent_reports"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True)
    hostname = Column(String, index=True)
    username = Column(String, index=True)
    received_at = Column(DateTime, default=datetime.utcnow, index=True)

    firewall = Column(Text)     # JSON string
    defender = Column(Text)     # JSON string
    bitlocker = Column(Text)    # JSON string
    windows_update = Column(Text) # JSON string
    risk_score = Column(Integer, default=0)
    
    # New fields for File Integrity Monitoring and Alerting
    document_logs = Column(Text, default="[]") # JSON string of file changes
    recommendations = Column(Text, default="[]") # JSON string of alerts


class UserAccount(Base):
    __tablename__ = "user_accounts"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    phone = Column(String, unique=True, nullable=True)
    password_hash = Column(String, nullable=False)
    mfa_channel = Column(String, default="email")  # email or sms
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    folders = relationship("FolderWatch", back_populates="user", cascade="all, delete-orphan")
    devices = relationship("ConnectedDevice", back_populates="user", cascade="all, delete-orphan")


class FolderWatch(Base):
    __tablename__ = "folder_watches"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("user_accounts.id"), nullable=False, index=True)
    display_name = Column(String, nullable=False)
    folder_path = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("UserAccount", back_populates="folders")


class ConnectedDevice(Base):
    __tablename__ = "connected_devices"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("user_accounts.id"), nullable=False, index=True)
    machine_id = Column(String, nullable=False, index=True)
    hostname = Column(String, nullable=False)
    ip_address = Column(String, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("UserAccount", back_populates="devices")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True, nullable=False)
    hostname = Column(String, nullable=False)
    category = Column(String, nullable=False)  # integrity / confidentiality / availability
    action = Column(String, nullable=False)
    severity = Column(String, default="informational", nullable=False)
    file_name = Column(String, nullable=True)
    details = Column(Text, default="", nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class AuthChallenge(Base):
    __tablename__ = "auth_challenges"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, nullable=False, index=True)
    code = Column(String, nullable=False)
    purpose = Column(String, nullable=False)  # login / delete / reset
    expires_at = Column(DateTime, nullable=False)
    consumed = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
