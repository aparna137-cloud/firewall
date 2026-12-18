import json
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog, User


def record_audit_log(
    db: Session,
    *,
    organization_id: int,
    actor_user: User | None = None,
    actor_email: str | None = None,
    actor_ip: str = "127.0.0.1",
    action: str,
    category: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: str = "SUCCESS",
    details: dict[str, Any] | str | None = None,
) -> AuditLog:
    """Append an audit log entry to the current database session."""
    serialized_details = (
        json.dumps(details, sort_keys=True)
        if isinstance(details, dict)
        else details
    )
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user.id if actor_user else None,
        actor_email=actor_email or (actor_user.email if actor_user else "system.daemon"),
        actor_ip=actor_ip,
        action=action,
        category=category,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details=serialized_details,
    )
    db.add(entry)
    return entry
