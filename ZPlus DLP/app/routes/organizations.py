import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import AuditLog
from app.database import get_db
from app.dependencies import get_current_user, require_roles
from app.models import (
    Organization,
    OrganizationAdminGrant,
    User,
)
from app.schemas import OrganizationCreate, OrganizationOut

router = APIRouter(
    prefix="/organizations",
    tags=["Organizations"],
    dependencies=[Depends(require_roles("security_admin_soc"))],
)


@router.post(
    "",
    response_model=OrganizationOut,
    status_code=status.HTTP_201_CREATED,
)
def create_organization(
    payload: OrganizationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    name = payload.name.strip()

    if len(name) < 2:
        raise HTTPException(
            status_code=422,
            detail="Organization name must contain at least 2 characters.",
        )

    existing = db.scalar(
        select(Organization).where(Organization.name == name)
    )

    if existing:
        raise HTTPException(
            status_code=409,
            detail="An organization with this name already exists.",
        )

    organization = Organization(name=name)
    db.add(organization)
    db.flush()

    grant = OrganizationAdminGrant(
        user_id=current_user.id,
        organization_id=organization.id,
    )
    db.add(grant)

    db.add(
        AuditLog(
            organization_id=organization.id,
            actor_user_id=current_user.id,
            action="organization.created",
            resource_type="organization",
            resource_id=str(organization.id),
            outcome="success",
            details=json.dumps(
    {
        "name": organization.name,
        "initial_admin_grant": {
            "user_id": current_user.id,
            "organization_id": organization.id,
        },
    },
    sort_keys=True,
),
        )
    )

    db.commit()
    db.refresh(organization)

    return organization

@router.get("", response_model=list[OrganizationOut])
def list_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    granted_organization_ids = select(
        OrganizationAdminGrant.organization_id
    ).where(
        OrganizationAdminGrant.user_id == current_user.id
    )

    query = (
        select(Organization)
        .where(
            (Organization.id == current_user.organization_id)
            | (Organization.id.in_(granted_organization_ids))
        )
        .order_by(Organization.id)
    )

    return db.scalars(query).all()