import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.limiter import limiter
from app.models import AuditLog, Organization, User
from app.schemas import LoginRequest, TokenResponse, UserOut
from app.security import (
    ACCESS_TOKEN_MINUTES,
    create_access_token,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def record_login_failure(
    db: Session,
    organization_id: int,
    actor_user_id: int | None,
    reason: str,
    actor_email: str | None = None,
) -> None:
    """Record a failed login without storing credentials."""
    organization_exists = db.get(Organization, organization_id)
    if organization_exists is None:
        return

    db.add(
        AuditLog(
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            actor_ip="127.0.0.1",
            action="auth.login_failed",
            category="AUTHENTICATION",
            resource_type="authentication",
            resource_id=None,
            outcome="FAILED",
            details=json.dumps({"reason": reason}, sort_keys=True),
        )
    )
    db.commit()


@router.post("/login", response_model=TokenResponse)
@limiter.limit("30/minute")
def login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
):
    org_id = payload.organization_id or 1

    user: User | None = None
    if payload.email:
        email_norm = str(payload.email).strip().lower()
        query = select(User).where(User.email == email_norm)
        if payload.organization_id is not None:
            query = query.where(User.organization_id == payload.organization_id)
        user = db.scalar(query)
    elif payload.username:
        uname = payload.username.strip()
        if "@" in uname:
            query = select(User).where(User.email == uname.lower())
            if payload.organization_id is not None:
                query = query.where(User.organization_id == payload.organization_id)
            user = db.scalar(query)
        else:
            user = db.scalar(
                select(User).where(
                    User.organization_id == org_id,
                    User.username == uname,
                )
            )
    else:
        raise HTTPException(
            status_code=422,
            detail="Provide either username or email to sign in.",
        )

    effective_org_id = user.organization_id if user else org_id

    if user is None or not user.password_hash:
        record_login_failure(
            db,
            effective_org_id,
            user.id if user else None,
            "invalid_credentials",
            actor_email=str(payload.email or payload.username or ""),
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid username, organization, or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not verify_password(payload.password, user.password_hash):
        record_login_failure(
            db,
            user.organization_id,
            user.id,
            "invalid_credentials",
            actor_email=user.email,
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid username, organization, or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active or user.status == "suspended":
        record_login_failure(
            db,
            user.organization_id,
            user.id,
            "inactive_account",
            actor_email=user.email,
        )
        raise HTTPException(
            status_code=403,
            detail="This account is inactive. Contact your administrator.",
        )

    user.last_login_at = datetime.now(timezone.utc)
    if user.status == "invited":
        user.status = "active"

    token = create_access_token(
        user_id=user.id,
        organization_id=user.organization_id,
    )

    org = db.get(Organization, user.organization_id)

    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_email=user.email,
            actor_ip="127.0.0.1",
            action="auth.login_success",
            category="AUTHENTICATION",
            resource_type="authentication",
            resource_id=str(user.id),
            outcome="SUCCESS",
            details=None,
        )
    )
    db.commit()
    db.refresh(user)

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_MINUTES * 60,
        user=UserOut.model_validate(user),
        organization_name=org.name if org else None,
    )


@router.get("/me", response_model=UserOut)
def read_current_user(
    current_user: User = Depends(get_current_user),
):
    """Return the authenticated user's profile."""
    return current_user
