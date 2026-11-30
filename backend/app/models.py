"""SQLAlchemy ORM models for SentinelX SQLite persistence."""

import uuid
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all SentinelX ORM models."""


class User(Base):
    """Application user account with RBAC role."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: f"usr-{uuid.uuid4().hex[:10]}")
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="viewer", index=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    audit_logs: Mapped[list["AuditLog"]] = relationship("AuditLog", back_populates="user")


class SecurityEvent(Base):
    """Normalized cloud security telemetry event."""

    __tablename__ = "security_events"

    id: Mapped[str] = mapped_column(String(80), primary_key=True, default=lambda: f"evt-{uuid.uuid4().hex[:12]}")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    user_principal: Mapped[str] = mapped_column(String(320), index=True, nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    location: Mapped[str] = mapped_column(String(160), default="Unknown", nullable=False)
    action: Mapped[str] = mapped_column(String(240), index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    device: Mapped[str] = mapped_column(String(160), default="Unknown", nullable=False)
    raw_data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    incidents: Mapped[list["Incident"]] = relationship(
        "Incident",
        secondary="incident_events",
        back_populates="events",
    )


class Incident(Base):
    """Detected or analyst-created security incident."""

    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(120), primary_key=True, default=lambda: f"inc-{uuid.uuid4().hex[:10]}")
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    assigned_to = mapped_column(String(320), nullable=True)
    mitre_technique: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(80), nullable=False)
    technique_name: Mapped[str] = mapped_column(String(160), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    ai_analysis: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    events: Mapped[list["SecurityEvent"]] = relationship(
        "SecurityEvent",
        secondary="incident_events",
        back_populates="incidents",
        order_by="SecurityEvent.timestamp.desc()",
    )


class IncidentEvent(Base):
    """Many-to-many join table correlating incidents and security events."""

    __tablename__ = "incident_events"

    incident_id: Mapped[str] = mapped_column(
        String(120),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        primary_key=True,
    )
    event_id: Mapped[str] = mapped_column(
        String(80),
        ForeignKey("security_events.id", ondelete="CASCADE"),
        primary_key=True,
    )


class Identity(Base):
    """Monitored cloud identity and privilege posture."""

    __tablename__ = "identities"

    id: Mapped[str] = mapped_column(String(80), primary_key=True, default=lambda: f"idn-{uuid.uuid4().hex[:10]}")
    user_principal: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    role: Mapped[str] = mapped_column(String(120), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    last_active: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    privilege_type: Mapped[str] = mapped_column(String(64), nullable=False)


class AuditLog(Base):
    """Immutable audit log capturing user and platform operations."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(80), primary_key=True, default=lambda: f"aud-{uuid.uuid4().hex[:12]}")
    user_id = mapped_column(
        String(64),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    action: Mapped[str] = mapped_column(String(160), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    resource_id: Mapped[str] = mapped_column(String(120), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="127.0.0.1", nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    user = relationship("User", back_populates="audit_logs")


class CloudAsset(Base):
    """Monitored Azure cloud infrastructure resource."""

    __tablename__ = "cloud_assets"

    id: Mapped[str] = mapped_column(String(80), primary_key=True, default=lambda: f"ast-{uuid.uuid4().hex[:10]}")
    name: Mapped[str] = mapped_column(String(160), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    region: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    subscription: Mapped[str] = mapped_column(String(160), index=True, nullable=False)
