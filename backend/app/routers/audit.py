"""Audit trail query, search, and pagination endpoints."""

import math
from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, func, or_
from sqlalchemy.orm import Session, joinedload
from ..auth import get_current_user
from ..database import get_db
from ..models import AuditLog, User
from ..schemas import AuditLogResponse, PaginatedAuditResponse

router = APIRouter(prefix="/audit", tags=["Audit Trail"])


@router.get("", response_model=PaginatedAuditResponse)
def list_audit_logs(
    q: str = Query(default="", description="Search audit actions, resource IDs, actor email, IP, or details"),
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedAuditResponse:
    """List paginated audit trail records with search and optional attribute filters."""
    query = db.query(AuditLog).outerjoin(User, AuditLog.user_id == User.id).options(joinedload(AuditLog.user))

    if action and action.strip().lower() != "all":
        query = query.filter(func.lower(AuditLog.action) == action.strip().lower())

    if resource_type and resource_type.strip().lower() != "all":
        query = query.filter(func.lower(AuditLog.resource_type) == resource_type.strip().lower())

    search = q.strip()
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                AuditLog.id.ilike(pattern),
                AuditLog.action.ilike(pattern),
                AuditLog.resource_type.ilike(pattern),
                AuditLog.resource_id.ilike(pattern),
                AuditLog.ip_address.ilike(pattern),
                User.email.ilike(pattern),
                cast(AuditLog.details, String).ilike(pattern),
            )
        )

    total = query.count()
    pages = math.ceil(total / limit) if total else 0
    rows = (
        query.order_by(AuditLog.timestamp.desc(), AuditLog.id.asc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    items = [
        AuditLogResponse(
            id=row.id,
            user_id=row.user_id,
            user_email=row.user.email if row.user else None,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            details=row.details,
            ip_address=row.ip_address,
            timestamp=row.timestamp,
        )
        for row in rows
    ]

    return PaginatedAuditResponse(
        items=items,
        total=total,
        page=page,
        limit=limit,
        pages=pages,
    )
