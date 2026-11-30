"""Security events query, filtering, pagination, and detail endpoints."""

import math
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session
from ..auth import get_current_user
from ..database import get_db
from ..models import SecurityEvent, User
from ..schemas import PaginatedEventsResponse, SecurityEventResponse

router = APIRouter(prefix="/events", tags=["Security Events"])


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
