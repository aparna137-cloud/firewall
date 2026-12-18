"""Idempotent default organization and bridge service account bootstrap."""

from __future__ import annotations

import os
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import Organization, User
from app.security import hash_password


def bootstrap_defaults(db: Session | None = None) -> None:
    """Ensure a default organization and bridge admin account exist on first startup."""
    owns_session = db is None
    session = db or SessionLocal()
    try:
        org = session.scalar(select(Organization).order_by(Organization.id.asc()))
        if org is None:
            org = Organization(name=os.getenv("ZPLUS_DEFAULT_ORG", "SentinelWAF Enterprise"), status="active")
            session.add(org)
            session.flush()

        bridge_email = os.getenv("ZPLUS_BRIDGE_EMAIL", "dlp-bridge@sentinelwaf.io").strip().lower()
        bridge_password = os.getenv("ZPLUS_BRIDGE_PASSWORD", "SentinelDlpBridge#2026!")

        existing_user = session.scalar(
            select(User).where(
                User.organization_id == org.id,
                User.email == bridge_email,
            )
        )
        if existing_user is None:
            user = User(
                organization_id=org.id,
                username="dlp_bridge",
                full_name="SentinelWAF DLP Bridge",
                email=bridge_email,
                password_hash=hash_password(bridge_password),
                role="security_admin_soc",
                is_active=True,
                status="active",
            )
            session.add(user)

        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        if owns_session:
            session.close()
