"""Dashboard overview statistics endpoint."""

from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from ..auth import get_current_user
from ..database import get_db
from ..models import CloudAsset, Identity, Incident, SecurityEvent, User
from ..schemas import (
    HourlyEventPoint,
    OverviewResponse,
    SeverityBreakdown,
    StatusBreakdown,
)

router = APIRouter(prefix="/overview", tags=["Overview"])

_IDENTITY_RISK_WEIGHTS = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.0,
}


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.get("", response_model=OverviewResponse)
def get_overview(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OverviewResponse:
    """Return aggregated SOC overview metrics derived from SQLite telemetry."""
    events = db.query(SecurityEvent).all()
    incidents = db.query(Incident).all()
    identities = db.query(Identity).all()
    assets = db.query(CloudAsset).all()

    now = datetime.now(timezone.utc)
    cutoff_24h = now - timedelta(hours=24)

    hourly_counts = {hour: 0 for hour in range(24)}
    events_24h = 0
    for event in events:
        ts = _as_utc(event.timestamp)
        if ts >= cutoff_24h:
            events_24h += 1
        hourly_counts[ts.hour] += 1

    events_by_hour = [
        HourlyEventPoint(hour=f"{hour:02d}:00", events=hourly_counts[hour])
        for hour in range(24)
    ]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    status_counts = {"open": 0, "investigating": 0, "resolved": 0, "closed": 0}
    for inc in incidents:
        if inc.severity in sev_counts:
            sev_counts[inc.severity] += 1
        if inc.status in status_counts:
            status_counts[inc.status] += 1

    open_incidents = status_counts["open"] + status_counts["investigating"]

    if identities:
        weighted_scores = []
        for ident in identities:
            base = _IDENTITY_RISK_WEIGHTS.get(ident.risk_level.lower(), 3.0)
            if not ident.mfa_enabled:
                base = min(10.0, base + 0.5)
            weighted_scores.append(base)
        identity_risk = round(sum(weighted_scores) / len(weighted_scores), 1)
    else:
        identity_risk = 0.0

    high_risk_identities = sum(
        1 for ident in identities if ident.risk_level in {"critical", "high"}
    )

    if assets:
        compliant_or_monitored = sum(1 for a in assets if a.status != "at_risk")
        coverage = round((compliant_or_monitored / len(assets)) * 100.0, 1)
    else:
        coverage = 100.0

    return OverviewResponse(
        total_events=len(events),
        events_24h=events_24h,
        total_incidents=len(incidents),
        open_incidents=open_incidents,
        critical_incidents=sev_counts["critical"],
        severity_breakdown=SeverityBreakdown(**sev_counts),
        status_breakdown=StatusBreakdown(**status_counts),
        events_by_hour=events_by_hour,
        identity_risk=identity_risk,
        high_risk_identities=high_risk_identities,
        coverage=coverage,
        total_assets=len(assets),
    )
