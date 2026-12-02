"""Security events query, filtering, pagination, and detail endpoints."""

import math
import uuid
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session
from ..ai_analyst import generate_investigation_report
from ..auth import get_current_user, require_analyst_or_admin
from ..database import get_db
from ..detection import detect
from ..models import AuditLog, Identity, Incident, SecurityEvent, User
from ..schemas import (
    PaginatedEventsResponse,
    SecurityEventResponse,
    SimulateAttackRequest,
    SimulateAttackResponse,
)

router = APIRouter(prefix="/events", tags=["Security Events"])

_SIMULATION_TEMPLATES: dict[str, list[dict]] = {
    "brute_force": [
        {
            "action": "UserLoginFailed",
            "outcome": "Failure",
            "source": "Entra ID",
            "source_ip": "185.220.101.47",
            "location": "Moscow, RU",
            "device": "Unknown Linux Browser",
            "risk_score": 82,
            "raw_data": {"error_code": "50126", "client_app": "Legacy IMAP", "simulated": True},
        }
        for _ in range(5)
    ],
    "suspicious_login": [
        {
            "action": "UserLoggedIn",
            "outcome": "Success",
            "source": "Entra ID",
            "source_ip": "91.214.124.88",
            "location": "Bucharest, RO",
            "device": "Unmanaged macOS 15",
            "risk_score": 88,
            "raw_data": {"impossible_travel": True, "anomaly": True, "simulated": True},
        }
    ],
    "privilege_escalation": [
        {
            "action": "Add member to role: Global Administrator",
            "outcome": "Success",
            "source": "Azure Activity",
            "source_ip": "45.148.10.212",
            "location": "Frankfurt, DE",
            "device": "Azure CLI / Linux",
            "risk_score": 94,
            "raw_data": {"role": "Global Administrator", "pim_bypass": True, "simulated": True},
        }
    ],
    "data_exfiltration": [
        {
            "action": "BulkStorageBlobExport",
            "outcome": "Success",
            "source": "Microsoft 365",
            "source_ip": "194.26.135.62",
            "location": "Amsterdam, NL",
            "device": "rclone-cli/1.68",
            "risk_score": 91,
            "raw_data": {"bytes_transferred": 450_000_000, "unusual_access": True, "simulated": True},
        }
    ],
}


@router.get("", response_model=PaginatedEventsResponse)
def list_events(
    q: str = Query(default="", description="Search across user, IP, location, action, source, device"),
    outcome: str = Query(default="all", description="Filter by outcome (Success, Failure, or all)"),
    source: str = Query(default="all", description="Filter by telemetry source"),
    min_risk: int | None = Query(default=None, ge=0, le=100),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedEventsResponse:
    """List paginated security events with optional text search and attribute filters."""
    query = db.query(SecurityEvent)

    search = q.strip()
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                SecurityEvent.id.ilike(pattern),
                SecurityEvent.user_principal.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
                SecurityEvent.location.ilike(pattern),
                SecurityEvent.action.ilike(pattern),
                SecurityEvent.source.ilike(pattern),
                SecurityEvent.device.ilike(pattern),
            )
        )

    outcome_filter = outcome.strip().lower()
    if outcome_filter and outcome_filter != "all":
        query = query.filter(func.lower(SecurityEvent.outcome) == outcome_filter)

    source_filter = source.strip().lower()
    if source_filter and source_filter != "all":
        query = query.filter(func.lower(SecurityEvent.source) == source_filter)

    if min_risk is not None:
        query = query.filter(SecurityEvent.risk_score >= min_risk)

    total = query.count()
    pages = math.ceil(total / limit) if total else 0
    rows = (
        query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.asc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    return PaginatedEventsResponse(
        items=[SecurityEventResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        limit=limit,
        pages=pages,
    )


@router.post("/simulate", response_model=SimulateAttackResponse, status_code=status.HTTP_201_CREATED)
def simulate_attack(
    payload: SimulateAttackRequest,
    request: Request,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> SimulateAttackResponse:
    """Inject synthetic cloud attack telemetry and run the detection engine."""
    target_user = (payload.target_user or "").strip() or "alex.morgan@northstar.io"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    templates = _SIMULATION_TEMPLATES[payload.scenario]

    created_events: list[SecurityEvent] = []
    for idx, tpl in enumerate(templates):
        evt = SecurityEvent(
            id=f"evt-sim-{uuid.uuid4().hex[:8]}",
            timestamp=now - timedelta(seconds=(len(templates) - idx) * 15),
            user_principal=target_user,
            source_ip=tpl["source_ip"],
            location=tpl["location"],
            action=tpl["action"],
            outcome=tpl["outcome"],
            risk_score=tpl["risk_score"],
            source=tpl["source"],
            device=tpl["device"],
            raw_data=dict(tpl["raw_data"]),
        )
        db.add(evt)
        created_events.append(evt)
    db.flush()

    alerts = detect(created_events)
    ident = db.query(Identity).filter(Identity.user_principal == target_user).first()
    ident_ctx = (
        {"role": ident.role, "mfa_enabled": ident.mfa_enabled, "privilege_type": ident.privilege_type}
        if ident
        else None
    )

    incident_ids: list[str] = []
    for alert in alerts:
        inc_id = f"INC-SIM-{uuid.uuid4().hex[:6].upper()}"
        incident = Incident(
            id=inc_id,
            title=alert["title"],
            severity=alert["severity"],
            status="open",
            mitre_technique=alert["technique"],
            mitre_tactic=alert["tactic"],
            technique_name=alert["technique_name"],
            description=alert["summary"],
            recommendation=alert["recommendation"],
            ai_analysis=generate_investigation_report(
                title=alert["title"],
                severity=alert["severity"],
                mitre_technique=alert["technique"],
                mitre_tactic=alert["tactic"],
                technique_name=alert["technique_name"],
                summary=alert["summary"],
                recommendation=alert["recommendation"],
                events=created_events,
                user_principal=target_user,
                identity_context=ident_ctx,
            ),
            assigned_to=target_user,
        )
        incident.events = created_events
        db.add(incident)
        incident_ids.append(inc_id)

    db.add(
        AuditLog(
            user_id=current_user.id,
            action="telemetry.attack_simulated",
            resource_type="event",
            resource_id=payload.scenario,
            details={
                "scenario": payload.scenario,
                "target_user": target_user,
                "events_created": len(created_events),
                "incident_ids": incident_ids,
            },
            ip_address=request.client.host if request.client else "127.0.0.1",
        )
    )
    db.commit()

    return SimulateAttackResponse(
        scenario=payload.scenario,
        events_created=len(created_events),
        incidents_created=len(incident_ids),
        incident_ids=incident_ids,
        detail=f"Simulated '{payload.scenario}' against {target_user}: {len(created_events)} event(s) ingested, {len(incident_ids)} incident(s) triggered.",
    )


@router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event(
    event_id: str,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecurityEventResponse:
    """Return full telemetry details for a single security event."""
    event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security event '{event_id}' not found",
        )
    return SecurityEventResponse.model_validate(event)
