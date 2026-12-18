from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user, require_roles
from app.models import Organization, OrganizationAdminGrant, User
from app.schemas import UserCreate, UserOut, UserRoleUpdate
from app.security import hash_password
from app.services.audit_helper import record_audit_log

router = APIRouter(
    prefix="/users",
    tags=["Users"],
    dependencies=[Depends(require_roles("security_admin_soc", "platform_admin", "org_admin", "soc_analyst", "auditor"))],
)


def ensure_organization_access(
    db: Session,
    current_user: User,
    organization_id: int,
) -> None:
    if current_user.organization_id == organization_id:
        return

    grant = db.scalar(
        select(OrganizationAdminGrant.id).where(
            OrganizationAdminGrant.user_id == current_user.id,
            OrganizationAdminGrant.organization_id == organization_id,
        )
    )
    if grant is None:
        raise HTTPException(
            status_code=403,
            detail="You do not have access to this organization.",
        )


@router.post(
    "",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
)
def create_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin")
    ),
):
    target_org_id = payload.organization_id or current_user.organization_id
    organization = db.get(Organization, target_org_id)

    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")

    ensure_organization_access(db, current_user, target_org_id)

    email = str(payload.email).strip().lower()
    username = (payload.username or email.split("@")[0]).strip()

    if len(username) < 2:
        raise HTTPException(
            status_code=422,
            detail="Username must contain at least 2 characters.",
        )

    existing = db.scalar(
        select(User).where(
            User.organization_id == target_org_id,
            User.username == username,
        )
    )
    if existing:
        raise HTTPException(
            status_code=409,
            detail="This username already exists in the organization.",
        )

    existing_email = db.scalar(
        select(User).where(
            User.organization_id == target_org_id,
            User.email == email,
        )
    )
    if existing_email:
        raise HTTPException(
            status_code=409,
            detail="This email already exists in the organization.",
        )

    has_password = bool(payload.password)
    user = User(
        organization_id=target_org_id,
        username=username,
        full_name=payload.full_name or username,
        email=email,
        role=payload.role,
        is_active=has_password,
        status="active" if has_password else "invited",
        password_hash=hash_password(payload.password) if payload.password else None,
    )
    db.add(user)
    db.flush()

    record_audit_log(
        db,
        organization_id=user.organization_id,
        actor_user=current_user,
        action="USER_INVITE",
        category="USER",
        resource_type="user",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={
            "created_user_id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "status": user.status,
        },
    )

    db.commit()
    db.refresh(user)
    return user


@router.get("", response_model=list[UserOut])
def list_users(
    organization_id: int | None = Query(default=None, gt=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    target_organization_id = (
        organization_id
        if organization_id is not None
        else current_user.organization_id
    )
    ensure_organization_access(db, current_user, target_organization_id)

    query = (
        select(User)
        .where(User.organization_id == target_organization_id)
        .order_by(User.id)
    )
    return db.scalars(query).all()


@router.patch("/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin")
    ),
):
    user = db.scalar(
        select(User).where(
            User.id == user_id,
            User.organization_id == current_user.organization_id,
        )
    )
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")

    old_role = user.role
    user.role = payload.role

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action="USER_ROLE_CHANGE",
        category="USER",
        resource_type="user",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={"oldRole": old_role, "newRole": payload.role},
    )

    db.commit()
    db.refresh(user)
    return user


@router.patch("/{user_id}/toggle-status", response_model=UserOut)
def toggle_user_status(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("security_admin_soc", "platform_admin", "org_admin")
    ),
):
    user = db.scalar(
        select(User).where(
            User.id == user_id,
            User.organization_id == current_user.organization_id,
        )
    )
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")

    if user.status == "active":
        user.status = "suspended"
        user.is_active = False
        action = "USER_SUSPEND"
    else:
        user.status = "active"
        user.is_active = True
        action = "USER_ACTIVATE"

    record_audit_log(
        db,
        organization_id=current_user.organization_id,
        actor_user=current_user,
        action=action,
        category="USER",
        resource_type="user",
        resource_id=str(user.id),
        outcome="SUCCESS",
        details={"status": user.status, "email": user.email},
    )

    db.commit()
    db.refresh(user)
    return user
