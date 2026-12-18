from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import ActivityEvent, Alert, Endpoint, Incident, User
from app.schemas import DashboardMetricsOut

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/metrics", response_model=DashboardMetricsOut)
def get_dashboard_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    org_id = current_user.organization_id

    endpoints = db.scalars(
        select(Endpoint).where(
            Endpoint.organization_id == org_id,
            Endpoint.status != "disabled",
        )
    ).all()
    alerts = db.scalars(select(Alert).where(Alert.organization_id == org_id)).all()
    incidents = db.scalars(select(Incident).where(Incident.organization_id == org_id)).all()
    events = db.scalars(select(ActivityEvent).where(ActivityEvent.organization_id == org_id)).all()

    online_count = sum(1 for e in endpoints if e.status in {"online", "active"})
    offline_count = sum(1 for e in endpoints if e.status == "offline")
    unhealthy_count = sum(1 for e in endpoints if e.status == "unhealthy")
    pending_count = sum(1 for e in endpoints if e.status == "pending")
    active_enforced = sum(1 for e in endpoints if e.enforcement_status == "active")

    critical_alerts = sum(
        1 for a in alerts if a.severity == "critical" and a.status not in {"resolved", "false_positive"}
    )
    high_alerts = sum(
        1 for a in alerts if a.severity == "high" and a.status not in {"resolved", "false_positive"}
    )
    open_incidents = sum(1 for i in incidents if i.status not in {"closed", "resolved"})
    violations_today = sum(
        1 for ev in events if ev.policy_decision in {"blocked", "alerted"}
    )

    total_ep = len(endpoints)
    rate = round((active_enforced / total_ep) * 1000) / 10 if total_ep else 0.0

    return DashboardMetricsOut(
        total_endpoints=total_ep,
        endpoints_online=online_count,
        endpoints_offline=offline_count,
        endpoints_unhealthy=unhealthy_count,
        endpoints_pending=pending_count,
        events_today=len(events),
        policy_violations_today=violations_today,
        open_critical_alerts=critical_alerts,
        open_high_alerts=high_alerts,
        open_incidents=open_incidents,
        verified_enforcement_rate=rate,
        last_updated_at=datetime.now(timezone.utc),
    )
