"""Pydantic v2 request and response schemas for the SentinelX API."""

import re
from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator

UserRole = Literal["admin", "analyst", "viewer"]
SeverityLevel = Literal["critical", "high", "medium", "low"]
IncidentStatus = Literal["open", "investigating", "resolved", "closed"]

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ORMModel(BaseModel):
    """Base schema configured for ORM attribute serialization."""

    model_config = ConfigDict(from_attributes=True)


class HealthResponse(BaseModel):
    """Service health response."""

    status: str
    service: str
    version: str
    database: str


class LoginRequest(BaseModel):
    """Email and password authentication payload."""

    email: str = Field(..., min_length=3, max_length=320)
    password: str = Field(..., min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _EMAIL_PATTERN.match(normalized):
            raise ValueError("Invalid email address format")
        return normalized


class RefreshRequest(BaseModel):
    """Refresh token exchange payload."""

    refresh_token: str = Field(..., min_length=10)


class UserResponse(ORMModel):
    """Public user profile returned by auth endpoints."""

    id: str
    email: str
    full_name: str
    role: UserRole
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT access and refresh token bundle."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class SecurityEventResponse(ORMModel):
    """Serialized cloud security event."""

    id: str
    timestamp: datetime
    user_principal: str
    source_ip: str
    location: str
    action: str
    outcome: str
    risk_score: int
    source: str
    device: str
    raw_data: dict[str, Any]


class PaginatedEventsResponse(BaseModel):
    """Paginated security events response."""

    items: list[SecurityEventResponse]
    total: int
    page: int
    limit: int
    pages: int


class IncidentCreate(BaseModel):
    """Payload to create a new security incident."""

    title: str = Field(..., min_length=3, max_length=240)
    description: str = Field(..., min_length=5)
    severity: SeverityLevel
    status: IncidentStatus = "open"
    assigned_to: str | None = Field(default=None, max_length=320)
    mitre_technique: str = Field(..., min_length=2, max_length=32)
    mitre_tactic: str = Field(..., min_length=2, max_length=80)
    technique_name: str = Field(..., min_length=2, max_length=160)
    recommendation: str = Field(..., min_length=5)
    ai_analysis: str | None = None
    event_ids: list[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    """Payload to update an existing incident."""

    status: IncidentStatus | None = None
    severity: SeverityLevel | None = None
    assigned_to: str | None = Field(default=None, max_length=320)
    description: str | None = Field(default=None, min_length=5)
    recommendation: str | None = Field(default=None, min_length=5)


class IncidentResponse(ORMModel):
    """Incident summary and analysis metadata."""

    id: str
    title: str
    description: str
    severity: SeverityLevel
    status: IncidentStatus
    assigned_to: str | None
    mitre_technique: str
    mitre_tactic: str
    technique_name: str
    event_count: int
    recommendation: str
    ai_analysis: str
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(IncidentResponse):
    """Full incident record including correlated telemetry events."""

    events: list[SecurityEventResponse] = Field(default_factory=list)


class PaginatedIncidentsResponse(BaseModel):
    """Paginated incidents list."""

    items: list[IncidentResponse]
    total: int
    page: int
    limit: int
    pages: int


class DeleteResponse(BaseModel):
    """Confirmation payload for deleted resources."""

    detail: str
    id: str


class IdentityResponse(ORMModel):
    """Monitored identity security posture."""

    id: str
    user_principal: str
    display_name: str
    role: str
    risk_level: SeverityLevel
    last_active: datetime
    mfa_enabled: bool
    privilege_type: str


class IdentitySummary(BaseModel):
    """Aggregate identity risk summary."""

    total: int
    critical: int
    high: int
    mfa_disabled: int
    standing_privileges: int


class IdentityListResponse(BaseModel):
    """Identity list with summary counts."""

    items: list[IdentityResponse]
    total: int
    summary: IdentitySummary


class AuditLogResponse(ORMModel):
    """Serialized audit trail record."""

    id: str
    user_id: str | None
    user_email: str | None = None
    action: str
    resource_type: str
    resource_id: str
    details: dict[str, Any]
    ip_address: str
    timestamp: datetime


class PaginatedAuditResponse(BaseModel):
    """Paginated audit trail response."""

    items: list[AuditLogResponse]
    total: int
    page: int
    limit: int
    pages: int


class CloudAssetResponse(ORMModel):
    """Serialized cloud infrastructure asset."""

    id: str
    name: str
    resource_type: str
    region: str
    status: str
    risk_level: SeverityLevel
    subscription: str


class AssetSummary(BaseModel):
    """Aggregate cloud asset posture metrics."""

    total: int
    healthy: int
    warning: int
    at_risk: int
    subscriptions: int


class CloudAssetListResponse(BaseModel):
    """Cloud asset inventory response."""

    items: list[CloudAssetResponse]
    total: int
    summary: AssetSummary


class HourlyEventPoint(BaseModel):
    """Single hourly bucket for event volume charts."""

    hour: str
    events: int


class SeverityBreakdown(BaseModel):
    """Incident counts grouped by severity."""

    critical: int
    high: int
    medium: int
    low: int


class StatusBreakdown(BaseModel):
    """Incident counts grouped by workflow status."""

    open: int
    investigating: int
    resolved: int
    closed: int


class OverviewResponse(BaseModel):
    """SOC dashboard overview telemetry and metrics."""

    total_events: int
    events_24h: int
    total_incidents: int
    open_incidents: int
    critical_incidents: int
    severity_breakdown: SeverityBreakdown
    status_breakdown: StatusBreakdown
    events_by_hour: list[HourlyEventPoint]
    identity_risk: float
    high_risk_identities: int
    coverage: float
    total_assets: int


SimulateScenario = Literal[
    "brute_force",
    "suspicious_login",
    "privilege_escalation",
    "data_exfiltration",
]


class SimulateAttackRequest(BaseModel):
    """Payload to trigger a synthetic attack telemetry simulation."""

    scenario: SimulateScenario = "brute_force"
    target_user: str | None = Field(default=None, max_length=320)


class SimulateAttackResponse(BaseModel):
    """Summary of simulated telemetry events and triggered incidents."""

    scenario: SimulateScenario
    events_created: int
    incidents_created: int
    incident_ids: list[str]
    detail: str


ContainActionType = Literal[
    "revoke_sessions",
    "enforce_mfa",
    "block_ip",
    "disable_account",
]


class ContainIncidentRequest(BaseModel):
    """Payload to execute a SOAR containment action on an incident."""

    action: ContainActionType


class ContainIncidentResponse(BaseModel):
    """Result of executing a containment action."""

    incident_id: str
    action: ContainActionType
    target_user: str | None = None
    detail: str
    updated_at: datetime
