"""Cloud asset inventory endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session
from ..auth import get_current_user
from ..database import get_db
from ..models import CloudAsset, User
from ..schemas import AssetSummary, CloudAssetListResponse, CloudAssetResponse

router = APIRouter(prefix="/assets", tags=["Cloud Assets"])

_RISK_ORDER = case(
    (CloudAsset.risk_level == "critical", 0),
    (CloudAsset.risk_level == "high", 1),
    (CloudAsset.risk_level == "medium", 2),
    else_=3,
)


@router.get("", response_model=CloudAssetListResponse)
def list_cloud_assets(
    risk_level: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    subscription: str | None = Query(default=None),
    q: str = Query(default=""),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> CloudAssetListResponse:
    """List monitored Azure cloud assets with optional filters and posture summary."""
    query = db.query(CloudAsset)

    if risk_level and risk_level.strip().lower() != "all":
        query = query.filter(func.lower(CloudAsset.risk_level) == risk_level.strip().lower())
    if resource_type and resource_type.strip().lower() != "all":
        query = query.filter(func.lower(CloudAsset.resource_type) == resource_type.strip().lower())
    if status_filter and status_filter.strip().lower() != "all":
        query = query.filter(func.lower(CloudAsset.status) == status_filter.strip().lower())
    if subscription and subscription.strip().lower() != "all":
        query = query.filter(func.lower(CloudAsset.subscription) == subscription.strip().lower())

    search = q.strip()
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                CloudAsset.name.ilike(pattern),
                CloudAsset.resource_type.ilike(pattern),
                CloudAsset.region.ilike(pattern),
                CloudAsset.subscription.ilike(pattern),
            )
        )

    rows = query.order_by(_RISK_ORDER, CloudAsset.name.asc()).all()
    summary = AssetSummary(
        total=len(rows),
        healthy=sum(1 for r in rows if r.status == "healthy"),
        warning=sum(1 for r in rows if r.status == "warning"),
        at_risk=sum(1 for r in rows if r.status == "at_risk"),
        subscriptions=len({r.subscription for r in rows}),
    )

    return CloudAssetListResponse(
        items=[CloudAssetResponse.model_validate(row) for row in rows],
        total=len(rows),
        summary=summary,
    )
