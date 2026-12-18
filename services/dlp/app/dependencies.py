from typing import Callable

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.security import ALGORITHM, SECRET_KEY

bearer_scheme = HTTPBearer(auto_error=False)

# Map frontend/enterprise RBAC roles to equivalent legacy backend role scopes
ROLE_ALIASES: dict[str, set[str]] = {
    "platform_admin": {"platform_admin", "org_admin", "soc_analyst", "security_admin_soc"},
    "org_admin": {"org_admin", "security_admin_soc"},
    "soc_analyst": {"soc_analyst", "security_admin_soc"},
    "security_admin_soc": {"security_admin_soc", "platform_admin", "org_admin", "soc_analyst"},
    "incident_responder": {"incident_responder", "manager"},
    "auditor": {"auditor", "hr"},
    "report_viewer": {"report_viewer", "manager", "manager_hr"},
}


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid authentication is required.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None or not SECRET_KEY:
        raise unauthorized

    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )
        user_id = int(payload["sub"])
        organization_id = int(payload["org_id"])
    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError):
        raise unauthorized

    user = db.get(User, user_id)

    if user is None or user.organization_id != organization_id:
        raise unauthorized

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is inactive.",
        )

    return user


def require_roles(*allowed_roles: str) -> Callable:
    allowed_set = set(allowed_roles)

    def role_checker(
        current_user: User = Depends(get_current_user),
    ) -> User:
        effective_roles = ROLE_ALIASES.get(current_user.role, {current_user.role})
        if not (effective_roles & allowed_set):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource.",
            )
        return current_user

    return role_checker
