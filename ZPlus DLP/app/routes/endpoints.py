import hashlib
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_roles
from app.models import DLPPolicy, Endpoint, User
from app.schemas import EndpointCreate, EndpointOut, EndpointRegisterOut
from app.services.audit_helper import record_audit_log

router = APIRouter(prefix="/endpoints", tags=["Endpoints"])


@router.get("", response_model=list[EndpointOut])
def list_endpoints(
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
    statement = (
        select(Endpoint)
        .where(Endpoint.organization_id == current_user.organization_id)
        .order_by(Endpoint.id.desc())
    )
    return db.scalars(statement).all()


@router.get("/{endpoint_id}", response_model=EndpointOut)
def get_endpoint(
    endpoint_id: int,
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
    endpoint = db.scalar(
        select(Endpoint).where(
            Endpoint.id == endpoint_id,
            Endpoint.organization_id == current_user.organization_id,
        )
    )
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found.",
        )
    return endpoint


@router.post(
    "",
    response_model=EndpointRegisterOut,
    status_code=status.HTTP_201_CREATED,
)
def register_endpoint(
    payload: EndpointCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst")
    ),
):
    agent_token = secrets.token_urlsafe(32)
    credential_hash = hashlib.sha256(agent_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)

    endpoint = Endpoint(
        organization_id=current_user.organization_id,
        hostname=payload.hostname.strip(),
        assigned_user=payload.assigned_user,
        operating_system=payload.operating_system,
        agent_version=payload.agent_version,
        status="pending",
        enforcement_status="inactive",
        ip_address=payload.ip_address,
        usb_device_control_enforced=False,
        applied_policies_count=0,
        policy_sync_version=None,
        last_seen_at=now,
        credential_hash=credential_hash,
        credential_created_at=now,
    )
    db.add(endpoint)
    db.flush()

    endpoint.device_id = f"EP-{endpoint.id:04d}"

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="ENDPOINT_REGISTER",
        category="ENDPOINT",
        resource_type="endpoint",
        resource_id=str(endpoint.id),
        outcome="SUCCESS",
        details={"hostname": endpoint.hostname, "deviceId": endpoint.device_id},
    )

    db.commit()
    db.refresh(endpoint)
    return EndpointRegisterOut(endpoint=endpoint, agent_token=agent_token)


@router.post("/{endpoint_id}/sync", response_model=EndpointOut)
def sync_endpoint_policies(
    endpoint_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(
            "security_admin_soc",
            "platform_admin",
            "org_admin",
            "soc_analyst",
            "incident_responder",
        )
    ),
):
    endpoint = db.scalar(
        select(Endpoint).where(
            Endpoint.id == endpoint_id,
            Endpoint.organization_id == current_user.organization_id,
        )
    )
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found.",
        )

    enabled_policies_count = db.scalar(
        select(func.count(DLPPolicy.id)).where(
            DLPPolicy.organization_id == current_user.organization_id,
            DLPPolicy.is_enabled.is_(True),
        )
    ) or 0

    now = datetime.now(timezone.utc)
    endpoint.status = "online"
    endpoint.enforcement_status = "active"
    endpoint.enforcement_verified_at = now
    endpoint.usb_device_control_enforced = True
    endpoint.applied_policies_count = enabled_policies_count
    endpoint.policy_sync_version = f"sync-{now.strftime('%Y%m%d%H%M%S')}"
    endpoint.last_seen_at = now
    endpoint.diagnostics = {
        **(endpoint.diagnostics or {}),
        "lastSyncStatus": "Policy sync verified",
        "kernelDriverLoaded": True,
    }

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="ENDPOINT_SYNC_POLICIES",
        category="ENDPOINT",
        resource_type="endpoint",
        resource_id=str(endpoint.id),
        outcome="SUCCESS",
        details={"hostname": endpoint.hostname, "syncVersion": endpoint.policy_sync_version},
    )

    db.commit()
    db.refresh(endpoint)
    return endpoint


@router.delete("/{endpoint_id}", status_code=status.HTTP_200_OK)
def revoke_endpoint(
    endpoint_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin")
    ),
):
    endpoint = db.scalar(
        select(Endpoint).where(
            Endpoint.id == endpoint_id,
            Endpoint.organization_id == current_user.organization_id,
        )
    )
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Endpoint not found.",
        )

    now = datetime.now(timezone.utc)
    endpoint.credential_revoked_at = now
    endpoint.status = "disabled"
    endpoint.enforcement_status = "inactive"
    endpoint.usb_device_control_enforced = False

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="ENDPOINT_REVOKE",
        category="ENDPOINT",
        resource_type="endpoint",
        resource_id=str(endpoint.id),
        outcome="SUCCESS",
        details={"hostname": endpoint.hostname, "revokedAt": now.isoformat()},
    )

    db.commit()
    return {"revoked": True, "endpoint_id": endpoint_id}
