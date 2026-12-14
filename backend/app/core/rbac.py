"""Enterprise Role-Based Access Control (RBAC) & Immutable Audit Logging Helpers."""

from __future__ import annotations

import json
from typing import Any

from app.db.database import DBWrapper


ROLE_LABELS: dict[str, str] = {
    "super_admin": "Super Administrator",
    "admin": "Super Administrator",
    "security_admin": "Security Administrator",
    "security_analyst": "Security Analyst",
    "viewer": "Read-Only Viewer",
}

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "super_admin": [
        "manage_users",
        "manage_config",
        "manage_firewall",
        "manage_policies",
        "manage_websites",
        "approve_rules",
        "manage_incidents",
        "investigate_incidents",
        "escalate_threats",
        "manage_notifications",
        "view_events",
        "view_reports",
        "generate_reports",
        "view_audit_logs",
    ],
    "admin": [
        "manage_users",
        "manage_config",
        "manage_firewall",
        "manage_policies",
        "manage_websites",
        "approve_rules",
        "manage_incidents",
        "investigate_incidents",
        "escalate_threats",
        "manage_notifications",
        "view_events",
        "view_reports",
        "generate_reports",
        "view_audit_logs",
    ],
    "security_admin": [
        "manage_firewall",
        "manage_policies",
        "manage_websites",
        "approve_rules",
        "manage_incidents",
        "investigate_incidents",
        "escalate_threats",
        "manage_notifications",
        "view_events",
        "view_reports",
        "generate_reports",
        "view_audit_logs",
    ],
    "security_analyst": [
        "investigate_incidents",
        "escalate_threats",
        "manage_notifications",
        "view_events",
        "view_reports",
    ],
    "viewer": [
        "view_events",
        "view_reports",
    ],
}


def resolve_role_permissions(role: str, raw_permissions: list[str] | None = None) -> list[str]:
    """Return canonical permission list for an enterprise role while preserving explicit grants."""
    base = list(ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["viewer"]))
    if role == "viewer":
        return base
    if raw_permissions:
        merged = list(dict.fromkeys(base + list(raw_permissions)))
        if role == "security_analyst":
            # Analysts cannot override policy/user controls even if legacy JSON had defaults
            disallowed = {"manage_users", "manage_config", "manage_firewall", "manage_policies"}
            return [p for p in merged if p not in disallowed]
        return merged
    return base


def record_audit_log(
    db: DBWrapper,
    *,
    org_id: int,
    actor_user_id: int | None = None,
    actor_email: str = "system",
    actor_role: str = "system",
    action: str,
    resource_type: str,
    resource_id: str = "",
    details: dict[str, Any] | None = None,
    source_ip: str = "127.0.0.1",
) -> int:
    """Insert an administrative/security audit trail record."""
    return db.insert_returning_id(
        """
        INSERT INTO audit_logs (
            org_id, actor_user_id, actor_email, actor_role,
            action, resource_type, resource_id, details_json, source_ip
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            actor_user_id,
            actor_email,
            actor_role,
            action,
            resource_type,
            str(resource_id),
            json.dumps(details or {}),
            source_ip,
        ),
    )
