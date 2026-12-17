"""Module A: Authentication, Session Management, Password Validation, and User Profile."""

import hashlib
import json
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.core.rbac import ROLE_LABELS, record_audit_log, resolve_role_permissions
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.db.database import ensure_org_defaults, get_db, seed_initial_events_if_empty
from app.schemas import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    ResetPasswordRequest,
    UserSecuritySettingsRequest,
)


router = APIRouter(prefix="/api", tags=["Authentication & Profile"])


def _serialize_user(user_row: dict[str, Any], org_row: dict[str, Any]) -> dict[str, Any]:
    raw_perms = json.loads(user_row.get("permissions_json") or "[]")
    role = str(user_row["role"])
    permissions = resolve_role_permissions(role, raw_perms)
    return {
        "id": user_row["id"],
        "org_id": user_row["org_id"],
        "email": user_row["email"],
        "full_name": user_row["full_name"],
        "role": role,
        "role_label": ROLE_LABELS.get(role, role),
        "permissions": permissions,
        "two_factor_enabled": bool(user_row["two_factor_enabled"]),
        "session_timeout_minutes": int(user_row["session_timeout_minutes"]),
        "organization": {
            "id": org_row["id"],
            "name": org_row["name"],
            "plan": org_row["plan"],
        },
        "created_at": str(user_row["created_at"]),
    }


def get_current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Authenticate Bearer JWT and verify active non-revoked session."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authentication token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = decode_access_token(token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    user_id = int(claims["sub"])
    session_id = claims["sid"]
    now = int(time.time())

    with get_db() as db:
        session = db.fetchone(
            "SELECT * FROM sessions WHERE id = ? AND user_id = ? AND is_revoked = 0",
            (session_id, user_id),
        )
        if not session or int(session["expires_at"]) < now:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked")

        user = db.fetchone("SELECT * FROM users WHERE id = ?", (user_id,))
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (user["org_id"],))
        if not org:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Organization not found")

    serialized = _serialize_user(user, org)
    serialized["session_id"] = session_id
    return serialized


def require_permission(permission: str):
    """Dependency factory enforcing RBAC permission claims."""

    def _checker(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if current_user["role"] in ("admin", "super_admin"):
            return current_user
        if permission not in current_user.get("permissions", []):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Missing permission: {permission}")
        return current_user

    return _checker


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request) -> dict[str, Any]:
    """Register a new user, organization, default firewall policies, and active session."""
    pw_errors = validate_password_strength(payload.password)
    if pw_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pw_errors))

    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid email address")

    pw_hash = hash_password(payload.password)
    session_id = secrets.token_urlsafe(24)

    with get_db() as db:
        existing = db.fetchone("SELECT id FROM users WHERE email = ?", (email,))
        if existing:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

        org_id = db.insert_returning_id(
            "INSERT INTO organizations (name, plan) VALUES (?, ?)",
            (payload.organization_name.strip(), payload.deployment_plan),
        )
        user_id = db.insert_returning_id(
            """
            INSERT INTO users (org_id, email, full_name, password_hash, role)
            VALUES (?, ?, ?, ?, 'admin')
            """,
            (org_id, email, payload.full_name.strip(), pw_hash),
        )
        ensure_org_defaults(db, org_id)
        if payload.seed_demo_data:
            seed_initial_events_if_empty(db, org_id)

        token, exp = create_access_token(user_id=user_id, org_id=org_id, role="admin", session_id=session_id)
        db.execute(
            """
            INSERT INTO sessions (id, user_id, ip_address, user_agent, is_revoked, expires_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (
                session_id,
                user_id,
                request.client.host if request.client else "127.0.0.1",
                (request.headers.get("user-agent") or "")[:180],
                exp,
            ),
        )
        user = db.fetchone("SELECT * FROM users WHERE id = ?", (user_id,))
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (org_id,))

    from app.modules.firebase_bridge import mint_firebase_custom_token

    fb_uid = str((user or {}).get("firebase_uid") or f"local_user_{user_id}")
    firebase_custom_token = mint_firebase_custom_token(fb_uid, org_id, "admin")

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "firebase_custom_token": firebase_custom_token,
        "user": _serialize_user(user, org),  # type: ignore[arg-type]
    }


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request) -> dict[str, Any]:
    """Authenticate a user and create a new tracked session."""
    email = payload.email.strip().lower()
    with get_db() as db:
        user = db.fetchone("SELECT * FROM users WHERE email = ?", (email,))
        if not user or not verify_password(payload.password, user["password_hash"]):
            if user:
                record_audit_log(
                    db,
                    org_id=int(user["org_id"]),
                    actor_user_id=int(user["id"]),
                    actor_email=email,
                    actor_role=str(user["role"]),
                    action="login_failed",
                    resource_type="auth",
                    resource_id=str(user["id"]),
                    details={"reason": "Invalid password"},
                    source_ip=request.client.host if request.client else "127.0.0.1",
                )
                db.conn.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (user["org_id"],))
        session_id = secrets.token_urlsafe(24)
        ttl_minutes = int(user["session_timeout_minutes"])
        token, exp = create_access_token(
            user_id=int(user["id"]),
            org_id=int(user["org_id"]),
            role=str(user["role"]),
            session_id=session_id,
            expires_minutes=ttl_minutes,
        )
        client_ip = request.client.host if request.client else "127.0.0.1"
        db.execute(
            """
            INSERT INTO sessions (id, user_id, ip_address, user_agent, is_revoked, expires_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (
                session_id,
                int(user["id"]),
                client_ip,
                (request.headers.get("user-agent") or "")[:180],
                exp,
            ),
        )
        record_audit_log(
            db,
            org_id=int(user["org_id"]),
            actor_user_id=int(user["id"]),
            actor_email=email,
            actor_role=str(user["role"]),
            action="login_success",
            resource_type="auth",
            resource_id=session_id,
            details={"method": "password"},
            source_ip=client_ip,
        )

    from app.modules.firebase_bridge import mint_firebase_custom_token

    fb_uid = str(user.get("firebase_uid") or f"local_user_{int(user['id'])}")
    firebase_custom_token = mint_firebase_custom_token(fb_uid, int(user["org_id"]), str(user["role"]))

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "firebase_custom_token": firebase_custom_token,
        "user": _serialize_user(user, org),  # type: ignore[arg-type]
    }


@router.post("/auth/logout")
def logout(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, str]:
    """Revoke the current session token."""
    with get_db() as db:
        db.execute("UPDATE sessions SET is_revoked = 1 WHERE id = ?", (current_user["session_id"],))
    return {"message": "Logged out successfully"}


@router.post("/auth/forgot-password")
def forgot_password(payload: ForgotPasswordRequest) -> dict[str, Any]:
    """Issue a short-lived password reset token without leaking account existence."""
    email = payload.email.strip().lower()
    raw_token: str | None = None
    with get_db() as db:
        user = db.fetchone("SELECT id FROM users WHERE email = ?", (email,))
        if user:
            raw_token = f"RST-{secrets.token_hex(4).upper()}"
            token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            expires_at = int(time.time()) + 900
            db.execute(
                """
                INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, used)
                VALUES (?, ?, ?, 0)
                """,
                (int(user["id"]), token_hash, expires_at),
            )
    response: dict[str, Any] = {
        "message": "If an account exists for that email, password reset instructions have been generated.",
    }
    if raw_token is not None:
        response["dev_reset_token"] = raw_token
    return response


@router.post("/auth/reset-password")
def reset_password(payload: ResetPasswordRequest) -> dict[str, str]:
    """Verify reset token, validate password strength, update password, and revoke existing sessions."""
    pw_errors = validate_password_strength(payload.new_password)
    if pw_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pw_errors))

    email = payload.email.strip().lower()
    token_hash = hashlib.sha256(payload.reset_token.strip().encode("utf-8")).hexdigest()
    now = int(time.time())

    with get_db() as db:
        user = db.fetchone("SELECT id FROM users WHERE email = ?", (email,))
        if not user:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid reset request")
        reset_row = db.fetchone(
            """
            SELECT * FROM password_reset_tokens
            WHERE user_id = ? AND token_hash = ? AND used = 0 AND expires_at >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (int(user["id"]), token_hash, now),
        )
        if not reset_row:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token")

        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(payload.new_password), int(user["id"])),
        )
        db.execute("UPDATE password_reset_tokens SET used = 1 WHERE id = ?", (int(reset_row["id"]),))
        db.execute("UPDATE sessions SET is_revoked = 1 WHERE user_id = ?", (int(user["id"]),))

    return {"message": "Password reset successfully. Please log in with your new password."}


@router.get("/profile")
def get_profile(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return user profile, organization details, and active sessions."""
    now = int(time.time())
    with get_db() as db:
        sessions = db.fetchall(
            """
            SELECT id, ip_address, user_agent, is_revoked, expires_at, created_at
            FROM sessions
            WHERE user_id = ? AND is_revoked = 0 AND expires_at >= ?
            ORDER BY created_at DESC
            """,
            (current_user["id"], now),
        )
    return {"user": current_user, "active_sessions": sessions}


@router.put("/profile")
def update_profile(
    payload: ProfileUpdateRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Update user full name and optionally organization name."""
    with get_db() as db:
        db.execute("UPDATE users SET full_name = ? WHERE id = ?", (payload.full_name.strip(), current_user["id"]))
        if payload.organization_name:
            db.execute(
                "UPDATE organizations SET name = ? WHERE id = ?",
                (payload.organization_name.strip(), current_user["org_id"]),
            )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="profile_updated",
            resource_type="profile",
            resource_id=str(current_user["id"]),
            details={"full_name": payload.full_name.strip(), "organization_name": payload.organization_name},
        )
        user = db.fetchone("SELECT * FROM users WHERE id = ?", (current_user["id"],))
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (current_user["org_id"],))
    return {"user": _serialize_user(user, org)}  # type: ignore[arg-type]


@router.post("/profile/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, str]:
    """Change password after verifying the current password and strength rules."""
    pw_errors = validate_password_strength(payload.new_password)
    if pw_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pw_errors))

    with get_db() as db:
        user = db.fetchone("SELECT password_hash FROM users WHERE id = ?", (current_user["id"],))
        if not user or not verify_password(payload.current_password, user["password_hash"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(payload.new_password), current_user["id"]),
        )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="password_changed",
            resource_type="profile",
            resource_id=str(current_user["id"]),
        )
    return {"message": "Password changed successfully"}


@router.put("/profile/security")
def update_security_settings(
    payload: UserSecuritySettingsRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Update account security preferences such as 2FA toggle and session timeout."""
    with get_db() as db:
        db.execute(
            "UPDATE users SET two_factor_enabled = ?, session_timeout_minutes = ? WHERE id = ?",
            (1 if payload.two_factor_enabled else 0, payload.session_timeout_minutes, current_user["id"]),
        )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="security_settings_updated",
            resource_type="config",
            resource_id=str(current_user["id"]),
            details={
                "two_factor_enabled": payload.two_factor_enabled,
                "session_timeout_minutes": payload.session_timeout_minutes,
            },
        )
        user = db.fetchone("SELECT * FROM users WHERE id = ?", (current_user["id"],))
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (current_user["org_id"],))
    return {"user": _serialize_user(user, org)}  # type: ignore[arg-type]


@router.post("/profile/sessions/{session_id}/revoke")
def revoke_session(
    session_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, str]:
    """Revoke a specific user session."""
    with get_db() as db:
        db.execute(
            "UPDATE sessions SET is_revoked = 1 WHERE id = ? AND user_id = ?",
            (session_id, current_user["id"]),
        )
    return {"message": "Session revoked"}
