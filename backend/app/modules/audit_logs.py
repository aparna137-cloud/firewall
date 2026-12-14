"""Enterprise RBAC User Management & Immutable Audit Logs API."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.core.rbac import ROLE_LABELS, ROLE_PERMISSIONS, record_audit_log
from app.core.security import hash_password, validate_password_strength
from app.db.database import get_db
from app.modules.auth import get_current_user, require_permission


router = APIRouter(prefix="/api", tags=["RBAC & Audit Logs"])


class EnterpriseUserCreateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="security_analyst", pattern="^(super_admin|security_admin|security_analyst|viewer)$")


class EnterpriseUserRoleUpdateRequest(BaseModel):
    role: str = Field(..., pattern="^(super_admin|security_admin|security_analyst|viewer|admin)$")


@router.get("/audit-logs")
def list_audit_logs(
    action: str = Query(default="all"),
    resource_type: str = Query(default="all"),
    actor: str = Query(default=""),
    limit: int = Query(default=150, ge=10, le=500),
    current_user: dict[str, Any] = Depends(require_permission("view_audit_logs")),
) -> dict[str, Any]:
    """Return administrative audit logs scoped strictly to the caller's organization."""
    org_id = current_user["org_id"]
    clauses = ["org_id = ?"]
    params: list[Any] = [org_id]

    if action != "all":
        clauses.append("action = ?")
        params.append(action)
    if resource_type != "all":
        clauses.append("resource_type = ?")
        params.append(resource_type)
    if actor.strip():
        clauses.append("LOWER(actor_email) LIKE ?")
        params.append(f"%{actor.strip().lower()}%")

    where_sql = " AND ".join(clauses)
    with get_db() as db:
        rows = db.fetchall(
            f"""
            SELECT id, org_id, actor_user_id, actor_email, actor_role,
                   action, resource_type, resource_id, details_json, source_ip, created_at
            FROM audit_logs
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            (*params, limit),
        )
        actions_distinct = db.fetchall(
            "SELECT DISTINCT action FROM audit_logs WHERE org_id = ? ORDER BY action ASC",
            (org_id,),
        )

    for row in rows:
        try:
            row["details"] = json.loads(row.get("details_json") or "{}")
        except Exception:
            row["details"] = {}
        row["actor_role_label"] = ROLE_LABELS.get(str(row.get("actor_role") or ""), str(row.get("actor_role") or ""))

    return {
        "audit_logs": rows,
        "available_actions": [r["action"] for r in actions_distinct],
    }


@router.get("/users")
def list_org_users(current_user: dict[str, Any] = Depends(require_permission("manage_users"))) -> dict[str, Any]:
    """List organization users and available RBAC roles (Super Administrator only)."""
    with get_db() as db:
        rows = db.fetchall(
            """
            SELECT id, org_id, email, full_name, role, permissions_json,
                   two_factor_enabled, session_timeout_minutes, created_at
            FROM users
            WHERE org_id = ?
            ORDER BY id ASC
            """,
            (current_user["org_id"],),
        )
    users_out = []
    for row in rows:
        role = str(row["role"])
        users_out.append({
            "id": row["id"],
            "email": row["email"],
            "full_name": row["full_name"],
            "role": "super_admin" if role == "admin" else role,
            "role_label": ROLE_LABELS.get(role, role),
            "permissions": ROLE_PERMISSIONS.get(role, []),
            "two_factor_enabled": bool(row["two_factor_enabled"]),
            "created_at": str(row["created_at"]),
        })
    return {
        "users": users_out,
        "roles": [
            {"key": k, "label": ROLE_LABELS[k], "permissions": ROLE_PERMISSIONS[k]}
            for k in ("super_admin", "security_admin", "security_analyst", "viewer")
        ],
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_org_user(
    payload: EnterpriseUserCreateRequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_permission("manage_users")),
) -> dict[str, Any]:
    """Create a user inside the caller's organization with explicit RBAC role."""
    pw_errors = validate_password_strength(payload.password)
    if pw_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pw_errors))
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid email address")

    perms = ROLE_PERMISSIONS[payload.role]
    with get_db() as db:
        existing = db.fetchone("SELECT id FROM users WHERE email = ?", (email,))
        if existing:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User with this email already exists")
        uid = db.insert_returning_id(
            """
            INSERT INTO users (org_id, email, full_name, password_hash, role, permissions_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                current_user["org_id"],
                email,
                payload.full_name.strip(),
                hash_password(payload.password),
                payload.role,
                json.dumps(perms),
            ),
        )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="user_created",
            resource_type="user",
            resource_id=str(uid),
            details={"email": email, "role": payload.role},
            source_ip=request.client.host if request.client else "127.0.0.1",
        )
        row = db.fetchone("SELECT id, email, full_name, role, created_at FROM users WHERE id = ?", (uid,))
    return {
        "user": {
            **row,  # type: ignore[arg-type]
            "role_label": ROLE_LABELS.get(payload.role, payload.role),
            "permissions": perms,
        }
    }


@router.patch("/users/{user_id}/role")
def update_user_role(
    user_id: int,
    payload: EnterpriseUserRoleUpdateRequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_permission("manage_users")),
) -> dict[str, Any]:
    """Update a user's RBAC role within the same organization."""
    norm_role = "super_admin" if payload.role == "admin" else payload.role
    if user_id == current_user["id"] and norm_role != "super_admin":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot downgrade your own Super Administrator role")
    perms = ROLE_PERMISSIONS[norm_role]
    with get_db() as db:
        target = db.fetchone("SELECT id, email, role FROM users WHERE id = ? AND org_id = ?", (user_id, current_user["org_id"]))
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        db.execute(
            "UPDATE users SET role = ?, permissions_json = ? WHERE id = ? AND org_id = ?",
            (norm_role, json.dumps(perms), user_id, current_user["org_id"]),
        )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="user_role_updated",
            resource_type="user",
            resource_id=str(user_id),
            details={"email": target["email"], "previous_role": target["role"], "new_role": norm_role},
            source_ip=request.client.host if request.client else "127.0.0.1",
        )
    return {
        "user": {
            "id": user_id,
            "email": target["email"],
            "role": norm_role,
            "role_label": ROLE_LABELS[norm_role],
            "permissions": perms,
        }
    }


@router.delete("/users/{user_id}")
def delete_org_user(
    user_id: int,
    request: Request,
    current_user: dict[str, Any] = Depends(require_permission("manage_users")),
) -> dict[str, str]:
    """Remove a non-self user from the organization."""
    if user_id == current_user["id"]:
        raise HTTPException(status_code=400, detail="Cannot delete your own active account")
    with get_db() as db:
        target = db.fetchone("SELECT id, email, role FROM users WHERE id = ? AND org_id = ?", (user_id, current_user["org_id"]))
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        db.execute("DELETE FROM users WHERE id = ? AND org_id = ?", (user_id, current_user["org_id"]))
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="user_deleted",
            resource_type="user",
            resource_id=str(user_id),
            details={"email": target["email"], "role": target["role"]},
            source_ip=request.client.host if request.client else "127.0.0.1",
        )
    return {"message": "User removed"}
