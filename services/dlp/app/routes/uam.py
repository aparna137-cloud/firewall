import json

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select

from app import models
from app.database import get_db
from app.dependencies import require_roles
from app.schemas import (
    UAMDetectionRuleCreate,
    UAMDetectionRuleOut,
    UAMDetectionRuleUpdate,
)
from app.services.uam_engine import detect_repeated_failed_logins


router = APIRouter(
    prefix="/uam",
    tags=["User Activity Monitoring"],
)


def record_uam_rule_audit(
    db: Session,
    current_user: models.User,
    action: str,
    rule: models.UAMDetectionRule,
    details: dict,
) -> None:
    """Add a UAM rule audit record to the current transaction."""
    db.add(
        models.AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action=action,
            resource_type="uam_detection_rule",
            resource_id=str(rule.id),
            outcome="success",
            details=json.dumps(details, sort_keys=True),
        )
    )


@router.post(
    "/rules",
    response_model=UAMDetectionRuleOut,
    status_code=status.HTTP_201_CREATED,
)
def create_uam_rule(
    payload: UAMDetectionRuleCreate,
    current_user: models.User = Depends(
        require_roles("security_admin_soc")
    ),
    db: Session = Depends(get_db),
):
    rule = models.UAMDetectionRule(
        organization_id=current_user.organization_id,
        name=payload.name,
        event_type=payload.event_type,
        threshold=payload.threshold,
        window_minutes=payload.window_minutes,
        severity=payload.severity,
        action=payload.action,
        risk_score=payload.risk_score,
        is_enabled=payload.is_enabled,
    )

    db.add(rule)
    db.flush()

    record_uam_rule_audit(
        db,
        current_user,
        "uam_rule.created",
        rule,
        {
            "name": rule.name,
            "event_type": rule.event_type,
            "threshold": rule.threshold,
            "window_minutes": rule.window_minutes,
            "severity": rule.severity,
            "action": rule.action,
            "risk_score": rule.risk_score,
            "is_enabled": rule.is_enabled,
        },
    )

    db.commit()
    db.refresh(rule)
    return rule


@router.get(
    "/rules",
    response_model=list[UAMDetectionRuleOut],
)
def list_uam_rules(
    current_user: models.User = Depends(
        require_roles("security_admin_soc")
    ),
    db: Session = Depends(get_db),
):
    statement = (
        select(models.UAMDetectionRule)
        .where(
            models.UAMDetectionRule.organization_id
            == current_user.organization_id
        )
        .order_by(models.UAMDetectionRule.id.desc())
    )
    return db.scalars(statement).all()


@router.get(
    "/rules/{rule_id}",
    response_model=UAMDetectionRuleOut,
)
def get_uam_rule(
    rule_id: int,
    current_user: models.User = Depends(
        require_roles("security_admin_soc")
    ),
    db: Session = Depends(get_db),
):
    statement = select(models.UAMDetectionRule).where(
        models.UAMDetectionRule.id == rule_id,
        models.UAMDetectionRule.organization_id
        == current_user.organization_id,
    )
    rule = db.scalar(statement)

    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="UAM detection rule not found.",
        )

    return rule


@router.patch(
    "/rules/{rule_id}",
    response_model=UAMDetectionRuleOut,
)
def update_uam_rule(
    rule_id: int,
    payload: UAMDetectionRuleUpdate,
    current_user: models.User = Depends(
        require_roles("security_admin_soc")
    ),
    db: Session = Depends(get_db),
):
    statement = select(models.UAMDetectionRule).where(
        models.UAMDetectionRule.id == rule_id,
        models.UAMDetectionRule.organization_id
        == current_user.organization_id,
    )
    rule = db.scalar(statement)

    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="UAM detection rule not found.",
        )

    changes = payload.model_dump(exclude_unset=True)

    if not changes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="At least one field must be provided.",
        )

    old_values = {
        field: getattr(rule, field)
        for field in changes
    }

    for field, value in changes.items():
        setattr(rule, field, value)

    new_values = {
        field: getattr(rule, field)
        for field in changes
    }

    record_uam_rule_audit(
        db,
        current_user,
        "uam_rule.updated",
        rule,
        {
            "changed_fields": sorted(changes.keys()),
            "changes": {
                field: {
                    "old": old_values[field],
                    "new": new_values[field],
                }
                for field in sorted(changes)
            },
        },
    )

    db.commit()
    db.refresh(rule)
    return rule


@router.post(
    "/rules/{rule_id}/disable",
    response_model=UAMDetectionRuleOut,
)
def disable_uam_rule(
    rule_id: int,
    current_user: models.User = Depends(
        require_roles("security_admin_soc")
    ),
    db: Session = Depends(get_db),
):
    statement = select(models.UAMDetectionRule).where(
        models.UAMDetectionRule.id == rule_id,
        models.UAMDetectionRule.organization_id
        == current_user.organization_id,
    )
    rule = db.scalar(statement)

    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="UAM detection rule not found.",
        )

    if rule.is_enabled:
        rule.is_enabled = False

        record_uam_rule_audit(
            db,
            current_user,
            "uam_rule.disabled",
            rule,
            {"is_enabled": False},
        )

        db.commit()
        db.refresh(rule)

    return rule



class FailedLoginDetectionRequest(BaseModel):
    username: str = Field(min_length=1, max_length=255)
    as_of: datetime | None = None


class FailedLoginDetectionResponse(BaseModel):
    detected: bool
    message: str
    alert_id: int | None = None
    username: str
    risk_score: int | None = None
    severity: str | None = None


@router.post(
    "/detect/failed-logins",
    response_model=FailedLoginDetectionResponse,
)
def evaluate_failed_login_detection(
    payload: FailedLoginDetectionRequest,
    current_user: models.User = Depends(
        require_roles("security_admin_soc")
    ),
    db: Session = Depends(get_db),
):
    username = payload.username.strip()

    if not username:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Username must not be blank.",
        )

    as_of = payload.as_of or datetime.now(timezone.utc)

    alert = detect_repeated_failed_logins(
        db=db,
        organization_id=current_user.organization_id,
        username=username,
        as_of=as_of,
    )

    if alert is None:
        return FailedLoginDetectionResponse(
            detected=False,
            message=(
                "No new alert was created. The threshold may not have "
                "been reached, or a detection state may already exist."
            ),
            username=username,
        )

    return FailedLoginDetectionResponse(
        detected=True,
        message="Repeated failed-login activity detected.",
        alert_id=alert.id,
        username=username,
        risk_score=alert.risk_score,
        severity=alert.severity,
    )
