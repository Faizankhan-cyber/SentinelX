"""Identity security posture endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session
from ..auth import get_current_user
from ..database import get_db
from ..models import Identity, User
from ..schemas import IdentityListResponse, IdentityResponse, IdentitySummary

router = APIRouter(prefix="/identity", tags=["Identity Security"])

_RISK_ORDER = case(
    (Identity.risk_level == "critical", 0),
    (Identity.risk_level == "high", 1),
    (Identity.risk_level == "medium", 2),
    else_=3,
)


@router.get("", response_model=IdentityListResponse)
def list_identities(
    risk_level: str | None = Query(default=None),
    q: str = Query(default=""),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IdentityListResponse:
    """Return monitored cloud identities, privilege posture, and risk summary."""
    query = db.query(Identity)

    if risk_level and risk_level.strip().lower() != "all":
        query = query.filter(func.lower(Identity.risk_level) == risk_level.strip().lower())

    search = q.strip()
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Identity.user_principal.ilike(pattern),
                Identity.display_name.ilike(pattern),
                Identity.role.ilike(pattern),
                Identity.privilege_type.ilike(pattern),
            )
        )

    rows = query.order_by(_RISK_ORDER, Identity.user_principal.asc()).all()
    summary = IdentitySummary(
        total=len(rows),
        critical=sum(1 for r in rows if r.risk_level == "critical"),
        high=sum(1 for r in rows if r.risk_level == "high"),
        mfa_disabled=sum(1 for r in rows if not r.mfa_enabled),
        standing_privileges=sum(1 for r in rows if r.privilege_type.lower() == "standing"),
    )

    return IdentityListResponse(
        items=[IdentityResponse.model_validate(row) for row in rows],
        total=len(rows),
        summary=summary,
    )
