from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models, schemas
from app.database import get_db
from app.dependencies import require_roles
from app.services.audit_helper import record_audit_log

router = APIRouter(
    prefix="/alerts",
    tags=["Alerts"],
)


@router.get("", response_model=list[schemas.AlertOut])
def list_alerts(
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
        select(models.Alert)
        .where(models.Alert.organization_id == current_user.organization_id)
        .order_by(models.Alert.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return db.scalars(statement).all()


@router.get("/{alert_id}", response_model=schemas.AlertOut)
def get_alert(
    alert_id: int,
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
    statement = select(models.Alert).where(
        models.Alert.id == alert_id,
        models.Alert.organization_id == current_user.organization_id,
    )
    alert = db.scalar(statement)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    return alert


@router.patch("/{alert_id}", response_model=schemas.AlertOut)
def update_alert(
    alert_id: int,
    payload: schemas.AlertUpdate,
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
    statement = select(models.Alert).where(
        models.Alert.id == alert_id,
        models.Alert.organization_id == current_user.organization_id,
    )
    alert = db.scalar(statement)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )

    previous_status = alert.status
    alert.status = payload.status
    if payload.resolution_notes is not None:
        alert.resolution_notes = payload.resolution_notes
    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to
    if payload.incident_id is not None:
        alert.incident_id = payload.incident_id

    if payload.status in {"resolved", "false_positive"}:
        alert.resolved_at = datetime.now(timezone.utc)
        alert.resolved_by = current_user.email

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="ALERT_STATUS_UPDATE",
        category="ALERT",
        resource_type="alert",
        resource_id=str(alert.id),
        outcome="SUCCESS",
        details={
            "previous_status": previous_status,
            "new_status": payload.status,
            "assigned_to": alert.assigned_to,
        },
    )

    db.commit()
    db.refresh(alert)
    return alert
