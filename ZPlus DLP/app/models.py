from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    name: Mapped[str] = mapped_column(
        String(150), unique=True, nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(30), default="active", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    username: Mapped[str] = mapped_column(
        String(100), nullable=False
    )
    full_name: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    email: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    password_hash: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    role: Mapped[str] = mapped_column(
        String(30), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(30), default="active", nullable=False
    )
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class OrganizationAdminGrant(Base):
    __tablename__ = "organization_admin_grants"

    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "organization_id",
            name="uq_org_admin_grant_user_org",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"), nullable=False
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        Index(
            "uq_endpoints_credential_hash",
            "credential_hash",
            unique=True,
        ),
    )
    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(
        String(150), nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    assigned_user: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    operating_system: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(30), default="pending", nullable=False
    )
    enforcement_status: Mapped[str] = mapped_column(
        String(30), default="inactive", nullable=False
    )
    enforcement_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    ip_address: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    mac_address: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    usb_device_control_enforced: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    applied_policies_count: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    policy_sync_version: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    health_metrics: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    diagnostics: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    credential_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    credential_created_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    credential_revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    agent_version: Mapped[str | None] = mapped_column(
        String(30), nullable=True
    )


class ActivityEvent(Base):
    __tablename__ = "activity_events"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    endpoint_id: Mapped[int | None] = mapped_column(
        ForeignKey("endpoints.id"), nullable=True
    )
    hostname: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    username: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    event_type: Mapped[str] = mapped_column(
        String(100), nullable=False
    )
    source: Mapped[str | None] = mapped_column(
        String(500), nullable=True
    )
    destination: Mapped[str | None] = mapped_column(
        String(500), nullable=True
    )
    data_classification: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    policy_decision: Mapped[str] = mapped_column(
        String(30), default="allowed", nullable=False
    )
    matched_policy_id: Mapped[int | None] = mapped_column(
        ForeignKey("dlp_policies.id"), nullable=True
    )
    matched_policy_name: Mapped[str | None] = mapped_column(
        String(200), nullable=True
    )
    matched_rule_id: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    decision_reason: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    decision_evidence: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    risk_score: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    risk_factors: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    alert_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    collection_status: Mapped[str] = mapped_column(
        String(30), default="verified", nullable=False
    )
    event_details: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class DLPPolicy(Base):
    __tablename__ = "dlp_policies"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    name: Mapped[str] = mapped_column(
        String(150), nullable=False
    )
    description: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    category: Mapped[str] = mapped_column(
        String(50), default="data_protection", nullable=False
    )
    data_classification: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    data_classifications: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    destination_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )
    action: Mapped[str] = mapped_column(
        String(30), nullable=False
    )
    severity: Mapped[str] = mapped_column(
        String(30), nullable=False
    )
    priority: Mapped[int] = mapped_column(
        Integer, default=1, nullable=False
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    scope: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    detection_criteria: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    exceptions: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    sync_status: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    modified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    modified_by: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    version: Mapped[int] = mapped_column(
        Integer, default=1, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        Index(
            "uq_alert_org_event_policy",
            "organization_id",
            "event_id",
            "policy_id",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    event_id: Mapped[int | None] = mapped_column(
        ForeignKey("activity_events.id"), nullable=True
    )
    policy_id: Mapped[int | None] = mapped_column(
        ForeignKey("dlp_policies.id"), nullable=True
    )
    endpoint_id: Mapped[int | None] = mapped_column(
        ForeignKey("endpoints.id"), nullable=True
    )
    hostname: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    username: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    matched_policy_name: Mapped[str | None] = mapped_column(
        String(200), nullable=True
    )
    title: Mapped[str] = mapped_column(
        String(200), nullable=False
    )
    severity: Mapped[str] = mapped_column(
        String(30), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(30), default="open", nullable=False
    )
    risk_score: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    assigned_to: Mapped[str | None] = mapped_column(
        String(200), nullable=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    evidence_count: Mapped[int] = mapped_column(
        Integer, default=1, nullable=False
    )
    description: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    recommendation: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    resolution_notes: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    resolved_by: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id"), nullable=True
    )
    title: Mapped[str] = mapped_column(
        String(200), nullable=False
    )
    priority: Mapped[str] = mapped_column(
        String(50), default="P2 - High", nullable=False
    )
    description: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(30), default="open", nullable=False
    )
    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    owner: Mapped[str | None] = mapped_column(
        String(150), nullable=True
    )
    affected_endpoints: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    affected_users: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    linked_alert_ids: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    linked_event_ids: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    timeline: Mapped[list | None] = mapped_column(
        JSON, nullable=True
    )
    containment_action: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )
    closure_reason: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    actor_email: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    actor_ip: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    action: Mapped[str] = mapped_column(
        String(150), nullable=False
    )
    category: Mapped[str | None] = mapped_column(
        String(50), nullable=True
    )
    resource_type: Mapped[str] = mapped_column(
        String(100), nullable=False
    )
    resource_id: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    outcome: Mapped[str] = mapped_column(
        String(30), nullable=False
    )
    details: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )


class UAMDetectionState(Base):
    __tablename__ = "uam_detection_states"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False
    )
    detection_key: Mapped[str] = mapped_column(
        String(255), nullable=False
    )
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "detection_key",
            name="uq_uam_detection_org_key",
        ),
    )


class UAMDetectionRule(Base):
    __tablename__ = "uam_detection_rules"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(
        String(150), nullable=False
    )
    event_type: Mapped[str] = mapped_column(
        String(100), nullable=False
    )
    threshold: Mapped[int] = mapped_column(
        Integer, nullable=False
    )
    window_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False
    )
    severity: Mapped[str] = mapped_column(
        String(30), default="medium", nullable=False
    )
    action: Mapped[str] = mapped_column(
        String(30), default="alert", nullable=False
    )
    risk_score: Mapped[int] = mapped_column(
        Integer, default=30, nullable=False
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
