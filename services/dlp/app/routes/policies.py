import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user, require_roles
from app.models import Alert, ActivityEvent, DLPPolicy, Endpoint, User
from app.schemas import (
    DLPPolicyCreate,
    DLPPolicyOut,
    DLPPolicyUpdate,
    PolicySimulateRequest,
    PolicySimulateResponse,
)
from app.services.audit_helper import record_audit_log

router = APIRouter(prefix="/policies", tags=["DLP Policies"])


def _count_org_endpoints(db: Session, organization_id: int) -> tuple[int, int]:
    endpoints = db.scalars(
        select(Endpoint).where(
            Endpoint.organization_id == organization_id,
            Endpoint.status != "disabled",
        )
    ).all()
    total = len(endpoints)
    synced = sum(1 for e in endpoints if e.enforcement_status == "active")
    return total, synced


@router.post(
    "",
    response_model=DLPPolicyOut,
    status_code=status.HTTP_201_CREATED,
)
def create_policy(
    payload: DLPPolicyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst")
    ),
):
    total_ep, synced_ep = _count_org_endpoints(db, current_user.organization_id)
    now = datetime.now(timezone.utc)
    classifications = payload.data_classifications or [payload.data_classification]
    primary_classification = classifications[0] if classifications else payload.data_classification

    policy = DLPPolicy(
        organization_id=current_user.organization_id,
        name=payload.name.strip(),
        description=payload.description or "",
        category=payload.category,
        data_classification=primary_classification,
        data_classifications=classifications,
        destination_type=payload.destination_type,
        action=payload.action,
        severity=payload.severity,
        priority=payload.priority,
        is_enabled=payload.is_enabled,
        scope=payload.scope or {"type": "organization", "targets": ["All Endpoints"]},
        detection_criteria=payload.detection_criteria or {"patterns": [], "keywords": [], "fileExtensions": []},
        exceptions=payload.exceptions or {"usbVendorIds": [], "usbSerialNumbers": [], "userWhitelist": []},
        sync_status={
            "totalEndpoints": total_ep,
            "syncedEndpoints": synced_ep,
            "lastSyncedAt": now.isoformat(),
        },
        modified_at=now,
        modified_by=current_user.email,
        version=1,
    )

    db.add(policy)
    db.flush()

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="POLICY_CREATE",
        category="POLICY",
        resource_type="dlp_policy",
        resource_id=str(policy.id),
        outcome="SUCCESS",
        details={
            "name": policy.name,
            "data_classification": policy.data_classification,
            "destination_type": policy.destination_type,
            "action": policy.action,
            "severity": policy.severity,
            "is_enabled": policy.is_enabled,
        },
    )

    db.commit()
    db.refresh(policy)
    return policy


@router.get("", response_model=list[DLPPolicyOut])
def list_policies(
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
        select(DLPPolicy)
        .where(DLPPolicy.organization_id == current_user.organization_id)
        .order_by(DLPPolicy.priority.asc(), DLPPolicy.id.desc())
    )
    return db.scalars(statement).all()


@router.post("/simulate", response_model=PolicySimulateResponse)
def simulate_policy(
    payload: PolicySimulateRequest,
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst")
    ),
):
    criteria = payload.detection_criteria or {}
    keywords = criteria.get("keywords", []) or []
    patterns = criteria.get("patterns", []) or []
    extensions = criteria.get("fileExtensions", []) or []

    matched_patterns: list[str] = []
    matched_keywords: list[str] = []
    matched_extension = False

    content_lower = payload.sample_content.lower()
    for kw in keywords:
        if kw and kw.lower() in content_lower:
            matched_keywords.append(kw)

    if any("credit" in p.lower() or "card" in p.lower() for p in patterns):
        if re.search(r"\b(?:\d{4}[ -]?){3}\d{4}\b", payload.sample_content):
            matched_patterns.append("CreditCardRegex (Luhn Candidate)")

    if any("ssn" in p.lower() or "social" in p.lower() for p in patterns):
        if re.search(r"\b\d{3}-\d{2}-\d{4}\b", payload.sample_content):
            matched_patterns.append("SSNRegex (Standard US SSN)")

    if any("key" in p.lower() or "pem" in p.lower() for p in patterns):
        if (
            "BEGIN RSA PRIVATE KEY" in payload.sample_content
            or "SECRET_KEY" in payload.sample_content
            or "AKIA" in payload.sample_content
        ):
            matched_patterns.append("PrivateAPIKeyPattern")

    dot_idx = payload.filename.rfind(".")
    ext = payload.filename[dot_idx:].lower() if dot_idx != -1 else ""
    normalized_exts = [str(e).lower() for e in extensions]
    if "*" in normalized_exts or (ext and ext in normalized_exts):
        matched_extension = True

    matched = bool(matched_patterns or matched_keywords or (matched_extension and extensions))

    return PolicySimulateResponse(
        matched=matched,
        matched_patterns=matched_patterns,
        matched_keywords=matched_keywords,
        matched_extension=matched_extension,
        simulated_decision=(
            "MATCH: Policy violation detected -> Action enforced"
            if matched
            else "NO_MATCH: File passed inspection"
        ),
    )


@router.get("/{policy_id}", response_model=DLPPolicyOut)
def get_policy(
    policy_id: int,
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
    policy = db.scalar(
        select(DLPPolicy).where(
            DLPPolicy.id == policy_id,
            DLPPolicy.organization_id == current_user.organization_id,
        )
    )
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found.",
        )
    return policy


@router.patch("/{policy_id}", response_model=DLPPolicyOut)
def update_policy(
    policy_id: int,
    payload: DLPPolicyUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst")
    ),
):
    policy = db.scalar(
        select(DLPPolicy).where(
            DLPPolicy.id == policy_id,
            DLPPolicy.organization_id == current_user.organization_id,
        )
    )
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found.",
        )

    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Provide at least one field to update.",
        )

    old_values = {field: getattr(policy, field) for field in changes}

    for field, value in changes.items():
        if field == "name" and value is not None:
            value = value.strip()
        if value is None and field in {"name", "data_classification", "destination_type", "action", "severity", "is_enabled"}:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{field} cannot be null.",
            )
        setattr(policy, field, value)

    if "data_classifications" in changes and changes["data_classifications"]:
        policy.data_classification = changes["data_classifications"][0]

    policy.version = (policy.version or 1) + 1
    policy.modified_at = datetime.now(timezone.utc)
    policy.modified_by = current_user.email

    new_values = {field: getattr(policy, field) for field in changes}
    db.flush()

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="POLICY_UPDATE",
        category="POLICY",
        resource_type="dlp_policy",
        resource_id=str(policy.id),
        outcome="SUCCESS",
        details={
            "changed_fields": sorted(changes.keys()),
            "version": policy.version,
            "old": {k: str(v) for k, v in old_values.items()},
            "new": {k: str(v) for k, v in new_values.items()},
        },
    )

    db.commit()
    db.refresh(policy)
    return policy


@router.delete("/{policy_id}", response_model=DLPPolicyOut)
def delete_or_disable_policy(
    policy_id: int,
    hard: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin")
    ),
):
    policy = db.scalar(
        select(DLPPolicy).where(
            DLPPolicy.id == policy_id,
            DLPPolicy.organization_id == current_user.organization_id,
        )
    )
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found.",
        )

    snapshot = DLPPolicyOut.model_validate(policy)

    if hard:
        db.execute(
            update(Alert)
            .where(Alert.policy_id == policy.id)
            .values(policy_id=None)
        )
        db.execute(
            update(ActivityEvent)
            .where(ActivityEvent.matched_policy_id == policy.id)
            .values(matched_policy_id=None)
        )
        record_audit_log(
            db,
            organization_id=current_user.organization_id,
            actor_user=current_user,
            action="POLICY_DELETE",
            category="POLICY",
            resource_type="dlp_policy",
            resource_id=str(policy.id),
            outcome="SUCCESS",
            details={"name": policy.name},
        )
        db.delete(policy)
        db.commit()
        return snapshot

    if policy.is_enabled:
        policy.is_enabled = False
        policy.modified_at = datetime.now(timezone.utc)
        policy.modified_by = current_user.email
        db.flush()

        record_audit_log(
            db,
            organization_id=current_user.organization_id,
            actor_user=current_user,
            action="POLICY_DISABLE",
            category="POLICY",
            resource_type="dlp_policy",
            resource_id=str(policy.id),
            outcome="SUCCESS",
            details={"is_enabled": False},
        )

        db.commit()
        db.refresh(policy)

    return policy
