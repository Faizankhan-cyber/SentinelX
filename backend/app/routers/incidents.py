"""Incident management CRUD and AI investigation endpoints."""

import math
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session, selectinload
from ..ai_analyst import generate_investigation_report
from ..auth import get_current_user, require_admin, require_analyst_or_admin
from ..database import get_db
from ..models import AuditLog, Identity, Incident, SecurityEvent, User
from ..schemas import (
    ContainIncidentRequest,
    ContainIncidentResponse,
    DeleteResponse,
    IncidentCreate,
    IncidentDetailResponse,
    IncidentResponse,
    IncidentUpdate,
    PaginatedIncidentsResponse,
)

router = APIRouter(prefix="/incidents", tags=["Incidents"])

_SEVERITY_ORDER = case(
    (Incident.severity == "critical", 0),
    (Incident.severity == "high", 1),
    (Incident.severity == "medium", 2),
    else_=3,
)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def _load_incident_or_404(db: Session, incident_id: str) -> Incident:
    incident = (
        db.query(Incident)
        .options(selectinload(Incident.events))
        .filter(Incident.id == incident_id)
        .first()
    )
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )
    return incident


def _identity_context_for_events(db: Session, events: list[SecurityEvent]) -> dict | None:
    if not events:
        return None
    principal = events[0].user_principal
    ident = db.query(Identity).filter(Identity.user_principal == principal).first()
    if not ident:
        return None
    return {
        "role": ident.role,
        "mfa_enabled": ident.mfa_enabled,
        "privilege_type": ident.privilege_type,
    }


@router.get("", response_model=PaginatedIncidentsResponse)
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedIncidentsResponse:
    """List incidents with optional status, severity, and search filters."""
    query = db.query(Incident)

    if status_filter and status_filter.strip().lower() != "all":
        query = query.filter(func.lower(Incident.status) == status_filter.strip().lower())

    if severity and severity.strip().lower() != "all":
        query = query.filter(func.lower(Incident.severity) == severity.strip().lower())

    search = q.strip()
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Incident.id.ilike(pattern),
                Incident.title.ilike(pattern),
                Incident.description.ilike(pattern),
                Incident.mitre_technique.ilike(pattern),
                Incident.technique_name.ilike(pattern),
                Incident.assigned_to.ilike(pattern),
            )
        )

    total = query.count()
    pages = math.ceil(total / limit) if total else 0
    rows = (
        query.order_by(_SEVERITY_ORDER, Incident.created_at.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    return PaginatedIncidentsResponse(
        items=[IncidentResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        limit=limit,
        pages=pages,
    )


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(
    incident_id: str,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    """Retrieve a single incident with AI analysis, MITRE mapping, and correlated events."""
    incident = _load_incident_or_404(db, incident_id)
    return IncidentDetailResponse.model_validate(incident)


@router.post("", response_model=IncidentDetailResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    """Create a new security incident (admin or analyst only) and auto-generate AI analysis."""
    correlated_events: list[SecurityEvent] = []
    if payload.event_ids:
        correlated_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.id.in_(payload.event_ids))
            .all()
        )
        found_ids = {ev.id for ev in correlated_events}
        missing = [eid for eid in payload.event_ids if eid not in found_ids]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Referenced security event(s) not found: {', '.join(missing)}",
            )

    ai_analysis = (payload.ai_analysis or "").strip()
    if not ai_analysis:
        ai_analysis = generate_investigation_report(
            title=payload.title,
            severity=payload.severity,
            mitre_technique=payload.mitre_technique,
            mitre_tactic=payload.mitre_tactic,
            technique_name=payload.technique_name,
            summary=payload.description,
            recommendation=payload.recommendation,
            events=correlated_events,
            user_principal=correlated_events[0].user_principal if correlated_events else payload.assigned_to,
            identity_context=_identity_context_for_events(db, correlated_events),
        )

    now = datetime.now(timezone.utc)
    incident = Incident(
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        status=payload.status,
        assigned_to=payload.assigned_to,
        mitre_technique=payload.mitre_technique,
        mitre_tactic=payload.mitre_tactic,
        technique_name=payload.technique_name,
        event_count=len(correlated_events),
        recommendation=payload.recommendation,
        ai_analysis=ai_analysis,
        created_at=now,
        updated_at=now,
    )
    incident.events = correlated_events
    db.add(incident)
    db.flush()

    db.add(
        AuditLog(
            user_id=current_user.id,
            action="incident.created",
            resource_type="incident",
            resource_id=incident.id,
            details={
                "severity": incident.severity,
                "status": incident.status,
                "mitre_technique": incident.mitre_technique,
                "event_count": incident.event_count,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    return IncidentDetailResponse.model_validate(_load_incident_or_404(db, incident.id))


@router.patch("/{incident_id}", response_model=IncidentDetailResponse)
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    request: Request,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    """Update incident workflow status, severity, assignee, or notes (admin or analyst only)."""
    incident = _load_incident_or_404(db, incident_id)
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="No updatable fields provided",
        )

    changes: dict[str, dict[str, object]] = {}
    for field, new_value in updates.items():
        old_value = getattr(incident, field)
        if old_value != new_value:
            changes[field] = {"from": old_value, "to": new_value}
            setattr(incident, field, new_value)

    incident.updated_at = datetime.now(timezone.utc)

    db.add(
        AuditLog(
            user_id=current_user.id,
            action="incident.updated",
            resource_type="incident",
            resource_id=incident.id,
            details={"changes": changes, "actor_role": current_user.role},
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    return IncidentDetailResponse.model_validate(_load_incident_or_404(db, incident_id))


@router.post("/{incident_id}/analyze", response_model=IncidentDetailResponse)
def regenerate_incident_analysis(
    incident_id: str,
    request: Request,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    """Regenerate the deterministic AI investigation report for an incident."""
    incident = _load_incident_or_404(db, incident_id)
    incident.ai_analysis = generate_investigation_report(
        title=incident.title,
        severity=incident.severity,
        mitre_technique=incident.mitre_technique,
        mitre_tactic=incident.mitre_tactic,
        technique_name=incident.technique_name,
        summary=incident.description,
        recommendation=incident.recommendation,
        events=incident.events,
        user_principal=incident.events[0].user_principal if incident.events else incident.assigned_to,
        identity_context=_identity_context_for_events(db, incident.events),
    )
    incident.updated_at = datetime.now(timezone.utc)

    db.add(
        AuditLog(
            user_id=current_user.id,
            action="ai_analyst.report_generated",
            resource_type="incident",
            resource_id=incident.id,
            details={"technique": incident.mitre_technique, "event_count": len(incident.events)},
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    return IncidentDetailResponse.model_validate(_load_incident_or_404(db, incident_id))


_CONTAINMENT_MESSAGES: dict[str, str] = {
    "revoke_sessions": "Revoked all active Entra ID refresh tokens and sessions",
    "enforce_mfa": "Enforced phishing-resistant MFA requirement on target identity",
    "block_ip": "Added offending source IP(s) to Conditional Access blocklist",
    "disable_account": "Disabled compromised account sign-in in Entra ID",
}


@router.post("/{incident_id}/contain", response_model=ContainIncidentResponse)
def contain_incident(
    incident_id: str,
    payload: ContainIncidentRequest,
    request: Request,
    current_user: User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> ContainIncidentResponse:
    """Execute a SOAR containment action for an incident and record an audit trail entry."""
    incident = _load_incident_or_404(db, incident_id)
    target_user = incident.events[0].user_principal if incident.events else incident.assigned_to

    if target_user:
        ident = db.query(Identity).filter(Identity.user_principal == target_user).first()
        if ident:
            if payload.action == "enforce_mfa":
                ident.mfa_enabled = True
                if ident.risk_level == "critical":
                    ident.risk_level = "high"
            elif payload.action == "disable_account":
                ident.risk_level = "low"

    now = datetime.now(timezone.utc)
    incident.updated_at = now
    if incident.status == "open":
        incident.status = "investigating"

    summary = _CONTAINMENT_MESSAGES[payload.action]
    detail = f"{summary} ({target_user})." if target_user else f"{summary}."

    db.add(
        AuditLog(
            user_id=current_user.id,
            action=f"incident.containment.{payload.action}",
            resource_type="incident",
            resource_id=incident.id,
            details={"action": payload.action, "target_user": target_user},
            ip_address=_client_ip(request),
        )
    )
    db.commit()

    return ContainIncidentResponse(
        incident_id=incident.id,
        action=payload.action,
        target_user=target_user,
        detail=detail,
        updated_at=now,
    )


@router.delete("/{incident_id}", response_model=DeleteResponse)
def delete_incident(
    incident_id: str,
    request: Request,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DeleteResponse:
    """Delete an incident record (admin role required)."""
    incident = _load_incident_or_404(db, incident_id)
    title = incident.title
    db.delete(incident)
    db.add(
        AuditLog(
            user_id=current_user.id,
            action="incident.deleted",
            resource_type="incident",
            resource_id=incident_id,
            details={"title": title},
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    return DeleteResponse(detail="Incident deleted successfully", id=incident_id)
