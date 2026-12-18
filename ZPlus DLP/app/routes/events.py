from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user, require_roles
from app.event_taxonomy import get_event_types
from app.models import ActivityEvent, Endpoint, User, utc_now
from app.schemas import ActivityEventCreate, ActivityEventList, ActivityEventOut
from app.services.policy_engine import evaluate_event
from app.services.uam_engine import evaluate_uam_rules

router = APIRouter(prefix="/events", tags=["Activity Events"])


@router.post(
    "",
    response_model=ActivityEventOut,
    status_code=status.HTTP_201_CREATED,
)
def create_event(
    payload: ActivityEventCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst")
    ),
):
    hostname = None
    if payload.endpoint_id is not None:
        endpoint = db.scalar(
            select(Endpoint).where(
                Endpoint.id == payload.endpoint_id,
                Endpoint.organization_id == current_user.organization_id,
            )
        )
        if endpoint is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Endpoint not found in your organization.",
            )
        hostname = endpoint.hostname

    event = ActivityEvent(
        organization_id=current_user.organization_id,
        endpoint_id=payload.endpoint_id,
        hostname=hostname,
        username=payload.username.strip() if payload.username else None,
        event_type=payload.event_type.strip(),
        source=payload.source,
        destination=payload.destination,
        data_classification=payload.data_classification,
        event_details=payload.event_details,
        occurred_at=payload.occurred_at or utc_now(),
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    evaluate_event(db, event)
    evaluate_uam_rules(db, event)
    db.refresh(event)
    return event


@router.get("", response_model=ActivityEventList)
def list_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    category: str | None = Query(default=None, min_length=1),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
            "auditor",
        )
    ),
):
    filters = [ActivityEvent.organization_id == current_user.organization_id]

    if start_time is not None and end_time is not None and start_time > end_time:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="start_time must be earlier than or equal to end_time.",
        )

    if start_time is not None:
        filters.append(ActivityEvent.occurred_at >= start_time)
    if end_time is not None:
        filters.append(ActivityEvent.occurred_at <= end_time)

    if category is not None:
        normalized_category = category.strip()
        if not normalized_category:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Category must not be blank.",
            )

        event_types = get_event_types(normalized_category)
        if not event_types:
            return ActivityEventList(items=[], total=0, limit=limit, offset=offset)

        filters.append(ActivityEvent.event_type.in_(event_types))

    total = db.scalar(select(func.count(ActivityEvent.id)).where(*filters)) or 0
    statement = (
        select(ActivityEvent)
        .where(*filters)
        .order_by(ActivityEvent.occurred_at.desc(), ActivityEvent.id.desc())
        .limit(limit)
        .offset(offset)
    )

    items = db.scalars(statement).all()
    return ActivityEventList(items=items, total=total, limit=limit, offset=offset)


@router.get("/{event_id}", response_model=ActivityEventOut)
def get_event(
    event_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
            "auditor",
        )
    ),
):
    event = db.scalar(
        select(ActivityEvent).where(
            ActivityEvent.id == event_id,
            ActivityEvent.organization_id == current_user.organization_id,
        )
    )
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Activity event not found.",
        )
    return event


@router.post("/{event_id}/evaluate")
def evaluate_activity_event(
    event_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst")
    ),
):
    event = db.scalar(
        select(ActivityEvent).where(
            ActivityEvent.id == event_id,
            ActivityEvent.organization_id == current_user.organization_id,
        )
    )
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Activity event not found.",
        )

    alerts = evaluate_event(db, event)
    alerts.extend(evaluate_uam_rules(db, event))

    return {
        "event_id": event.id,
        "matched_alerts": len(alerts),
        "alerts": [
            {
                "id": alert.id,
                "policy_id": alert.policy_id,
                "title": alert.title,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "status": alert.status,
            }
            for alert in alerts
        ],
    }
