import hashlib
import json
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent_auth import get_current_agent
from app.database import get_db
from app.dependencies import get_current_user, require_roles
from app.models import (
    ActivityEvent,
    AuditLog,
    DLPPolicy,
    Endpoint,
    Organization,
    OrganizationAdminGrant,
    User,
)
from app.schemas import (
    ActivityEventOut,
    AgentEnrollmentCreate,
    AgentEnrollmentOut,
    AgentHeartbeatOut,
    AgentProcessEventCreate,
    DLPPolicyOut,
)
from app.services.policy_engine import evaluate_event
from app.services.uam_engine import evaluate_uam_rules

router = APIRouter(
    prefix="/agent",
    tags=["Endpoint Agent"],
)


@router.post(
    "/enroll",
    response_model=AgentEnrollmentOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_roles("security_admin_soc", "platform_admin", "org_admin"))],
)
def enroll_endpoint(
    payload: AgentEnrollmentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    organization = db.get(Organization, payload.organization_id)
    if organization is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found.",
        )

    if current_user.organization_id != organization.id:
        grant = db.scalar(
            select(OrganizationAdminGrant).where(
                OrganizationAdminGrant.user_id == current_user.id,
                OrganizationAdminGrant.organization_id == organization.id,
            )
        )
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Organization not found.",
            )

    if organization.status != "active":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot enroll an endpoint in an inactive organization.",
        )

    agent_token = secrets.token_urlsafe(32)
    credential_hash = hashlib.sha256(agent_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)

    endpoint = Endpoint(
        organization_id=organization.id,
        hostname=payload.hostname.strip(),
        operating_system=payload.operating_system,
        agent_version=payload.agent_version,
        status="pending",
        credential_hash=credential_hash,
        credential_created_at=now,
    )
    db.add(endpoint)
    db.flush()

    audit_details = {
        "hostname": endpoint.hostname,
        "operating_system": endpoint.operating_system,
        "agent_version": endpoint.agent_version,
        "status": endpoint.status,
        "credential_generated": True,
    }

    db.add(
        AuditLog(
            organization_id=organization.id,
            actor_user_id=current_user.id,
            actor_email=current_user.email,
            actor_ip="127.0.0.1",
            action="endpoint.enrolled",
            category="ENDPOINT",
            resource_type="endpoint",
            resource_id=str(endpoint.id),
            outcome="SUCCESS",
            details=json.dumps(audit_details, sort_keys=True),
        )
    )

    db.commit()
    db.refresh(endpoint)

    return AgentEnrollmentOut(
        endpoint_id=endpoint.id,
        organization_id=endpoint.organization_id,
        hostname=endpoint.hostname,
        operating_system=endpoint.operating_system,
        agent_version=endpoint.agent_version,
        status=endpoint.status,
        agent_token=agent_token,
        message="Endpoint enrolled. Save this token securely; it will not be shown again.",
    )


@router.post(
    "/heartbeat",
    response_model=AgentHeartbeatOut,
)
def agent_heartbeat(
    endpoint: Endpoint = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    endpoint.last_seen_at = now
    if endpoint.status == "pending":
        endpoint.status = "online"

    db.commit()
    db.refresh(endpoint)

    return AgentHeartbeatOut(
        endpoint_id=endpoint.id,
        status=endpoint.status,
        server_time=now,
        message="Heartbeat received successfully",
    )


@router.get(
    "/policies",
    response_model=list[DLPPolicyOut],
)
def get_agent_policies(
    endpoint: Endpoint = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    """Return enabled DLP policies for the authenticated endpoint's organization."""
    policies = db.scalars(
        select(DLPPolicy).where(
            DLPPolicy.organization_id == endpoint.organization_id,
            DLPPolicy.is_enabled.is_(True),
        )
    ).all()
    endpoint.applied_policies_count = len(policies)
    db.commit()
    return policies


@router.post(
    "/events",
    response_model=ActivityEventOut,
    status_code=status.HTTP_201_CREATED,
)
def receive_agent_process_event(
    payload: AgentProcessEventCreate,
    endpoint: Endpoint = Depends(get_current_agent),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    event = ActivityEvent(
        organization_id=endpoint.organization_id,
        endpoint_id=endpoint.id,
        hostname=endpoint.hostname,
        username=payload.username,
        event_type="process_execution",
        source=payload.process_name,
        destination=None,
        event_details={
            "process_id": payload.process_id,
            "parent_process_id": payload.parent_process_id,
            "executable_path": payload.executable_path,
        },
        occurred_at=payload.occurred_at or now,
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    evaluate_event(db, event)
    evaluate_uam_rules(db, event)
    db.refresh(event)
    return event
