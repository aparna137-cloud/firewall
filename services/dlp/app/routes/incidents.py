from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models, schemas
from app.database import get_db
from app.dependencies import require_roles
from app.services.audit_helper import record_audit_log

router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
)


@router.post(
    "",
    response_model=schemas.IncidentOut,
    status_code=status.HTTP_201_CREATED,
)
def create_incident(
    payload: schemas.IncidentCreate,
    current_user: models.User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
        )
    ),
    db: Session = Depends(get_db),
):
    alert_id = payload.alert_id
    if alert_id is not None:
        alert = db.scalar(
            select(models.Alert).where(
                models.Alert.id == alert_id,
                models.Alert.organization_id == current_user.organization_id,
            )
        )
        if alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Alert not found.",
            )

    if payload.assigned_to is not None:
        assignee = db.scalar(
            select(models.User).where(
                models.User.id == payload.assigned_to,
                models.User.organization_id == current_user.organization_id,
                models.User.is_active.is_(True),
            )
        )
        if assignee is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Assignee must be an active user in your organization.",
            )

    now = datetime.now(timezone.utc)
    linked_alerts = list(payload.linked_alert_ids or [])
    if alert_id is not None and alert_id not in linked_alerts:
        linked_alerts.append(alert_id)

    incident = models.Incident(
        organization_id=current_user.organization_id,
        alert_id=alert_id,
        title=payload.title,
        priority=payload.priority,
        description=payload.description,
        status="open",
        assigned_to=payload.assigned_to,
        owner=f"{current_user.email}",
        affected_endpoints=payload.affected_endpoints or [],
        affected_users=payload.affected_users or [],
        linked_alert_ids=linked_alerts,
        linked_event_ids=[],
        timeline=[
            {
                "timestamp": now.isoformat(),
                "author": current_user.email,
                "action": "Incident Created",
                "notes": payload.description or "",
            }
        ],
        updated_at=now,
    )

    db.add(incident)
    db.flush()

    for raw_aid in linked_alerts:
        try:
            aid_int = int(raw_aid)
        except (TypeError, ValueError):
            continue
        linked_alert = db.scalar(
            select(models.Alert).where(
                models.Alert.id == aid_int,
                models.Alert.organization_id == current_user.organization_id,
            )
        )
        if linked_alert is not None:
            linked_alert.incident_id = incident.id

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="INCIDENT_CREATE",
        category="INCIDENT",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="SUCCESS",
        details={
            "alert_id": incident.alert_id,
            "priority": incident.priority,
            "status": incident.status,
        },
    )

    db.commit()
    db.refresh(incident)
    return incident


@router.get("", response_model=list[schemas.IncidentOut])
def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: models.User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
            "auditor",
            "manager",
            "hr",
            "manager_hr",
        )
    ),
    db: Session = Depends(get_db),
):
    statement = (
        select(models.Incident)
        .where(models.Incident.organization_id == current_user.organization_id)
        .order_by(models.Incident.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return db.scalars(statement).all()


@router.get("/{incident_id}", response_model=schemas.IncidentOut)
def get_incident(
    incident_id: int,
    current_user: models.User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
            "auditor",
            "manager",
            "hr",
            "manager_hr",
        )
    ),
    db: Session = Depends(get_db),
):
    incident = db.scalar(
        select(models.Incident).where(
            models.Incident.id == incident_id,
            models.Incident.organization_id == current_user.organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return incident


@router.patch("/{incident_id}", response_model=schemas.IncidentOut)
def update_incident(
    incident_id: int,
    payload: schemas.IncidentUpdate,
    current_user: models.User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
            "manager",
            "manager_hr",
        )
    ),
    db: Session = Depends(get_db),
):
    incident = db.scalar(
        select(models.Incident).where(
            models.Incident.id == incident_id,
            models.Incident.organization_id == current_user.organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Provide at least one field to update.",
        )

    for field, value in updates.items():
        if field == "assigned_to" and value is not None:
            assignee = db.scalar(
                select(models.User).where(
                    models.User.id == value,
                    models.User.organization_id == current_user.organization_id,
                    models.User.is_active.is_(True),
                )
            )
            if assignee is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Assignee must be an active user in your organization.",
                )
        setattr(incident, field, value)

    now = datetime.now(timezone.utc)
    incident.updated_at = now
    if "status" in updates:
        timeline = list(incident.timeline or [])
        timeline.append(
            {
                "timestamp": now.isoformat(),
                "author": current_user.email,
                "action": f"Status Changed to {incident.status.upper()}",
                "notes": (
                    f"Reason: {payload.closure_reason}"
                    if payload.closure_reason
                    else None
                ),
            }
        )
        incident.timeline = timeline

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="INCIDENT_STATUS_CHANGE",
        category="INCIDENT",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="SUCCESS",
        details={
            "changed_fields": sorted(updates.keys()),
            "status": incident.status,
            "closure_reason": incident.closure_reason,
        },
    )

    db.commit()
    db.refresh(incident)
    return incident


@router.post("/{incident_id}/timeline", response_model=schemas.IncidentOut)
def add_incident_timeline_entry(
    incident_id: int,
    payload: schemas.IncidentTimelineEntryCreate,
    current_user: models.User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
        )
    ),
    db: Session = Depends(get_db),
):
    incident = db.scalar(
        select(models.Incident).where(
            models.Incident.id == incident_id,
            models.Incident.organization_id == current_user.organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    now = datetime.now(timezone.utc)
    timeline = list(incident.timeline or [])
    entry = {
        "timestamp": now.isoformat(),
        "author": current_user.email,
        "action": payload.action,
        "notes": payload.notes,
    }
    if payload.verified_action is not None:
        entry["verifiedAction"] = payload.verified_action
    timeline.append(entry)
    incident.timeline = timeline
    incident.updated_at = now

    db.commit()
    db.refresh(incident)
    return incident


@router.post("/{incident_id}/containment", response_model=schemas.IncidentOut)
def record_incident_containment(
    incident_id: int,
    payload: schemas.IncidentContainmentCreate,
    current_user: models.User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "incident_responder",
        )
    ),
    db: Session = Depends(get_db),
):
    incident = db.scalar(
        select(models.Incident).where(
            models.Incident.id == incident_id,
            models.Incident.organization_id == current_user.organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    now = datetime.now(timezone.utc)
    incident.containment_action = {
        "type": payload.type,
        "executedAt": now.isoformat(),
        "verifiedOnEndpoint": payload.verified_on_endpoint,
        "resultSummary": payload.result_summary,
    }
    incident.status = "contained"
    incident.updated_at = now

    timeline = list(incident.timeline or [])
    timeline.append(
        {
            "timestamp": now.isoformat(),
            "author": f"Endpoint Agent & {current_user.email}",
            "action": f"Containment Executed: {payload.type}",
            "notes": payload.result_summary,
            "verifiedAction": payload.verified_on_endpoint,
        }
    )
    incident.timeline = timeline

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="INCIDENT_CONTAINMENT_VERIFIED",
        category="INCIDENT",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="SUCCESS",
        details=incident.containment_action,
    )

    db.commit()
    db.refresh(incident)
    return incident
