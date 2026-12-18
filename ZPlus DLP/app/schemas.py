from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    computed_field,
    field_validator,
)

from app.event_taxonomy import get_event_category


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    status: str
    created_at: datetime


class AgentEnrollmentCreate(BaseModel):
    organization_id: int = Field(gt=0)
    hostname: str = Field(min_length=1, max_length=150)
    operating_system: str | None = Field(default=None, max_length=100)
    agent_version: str | None = Field(default=None, max_length=30)


class AgentEnrollmentOut(BaseModel):
    endpoint_id: int
    organization_id: int
    hostname: str
    operating_system: str | None
    agent_version: str | None
    status: str
    agent_token: str
    message: str


class AgentHeartbeatOut(BaseModel):
    endpoint_id: int
    status: str
    server_time: datetime
    message: str


class EndpointCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=150)
    assigned_user: str | None = Field(default=None, max_length=255)
    operating_system: str | None = Field(default=None, max_length=100)
    ip_address: str | None = Field(default=None, max_length=64)
    agent_version: str | None = Field(default=None, max_length=30)


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    hostname: str
    device_id: str | None = None
    assigned_user: str | None = None
    operating_system: str | None = None
    agent_version: str | None = None
    status: str
    enforcement_status: str = "inactive"
    enforcement_verified_at: datetime | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    usb_device_control_enforced: bool = False
    applied_policies_count: int = 0
    policy_sync_version: str | None = None
    health_metrics: dict[str, Any] | None = None
    diagnostics: dict[str, Any] | None = None
    last_seen_at: datetime | None = None
    created_at: datetime


class EndpointRegisterOut(BaseModel):
    endpoint: EndpointOut
    agent_token: str


AllUserRole = Literal[
    "security_admin_soc",
    "hr",
    "manager",
    "employee",
    "manager_hr",
    "platform_admin",
    "org_admin",
    "soc_analyst",
    "incident_responder",
    "auditor",
    "report_viewer",
]


class UserCreate(BaseModel):
    organization_id: int | None = Field(default=None, gt=0)
    username: str | None = Field(default=None, min_length=2, max_length=100)
    full_name: str | None = Field(default=None, max_length=150)
    email: EmailStr
    role: AllUserRole
    password: str | None = Field(default=None, min_length=6, max_length=128)


class UserRoleUpdate(BaseModel):
    role: AllUserRole


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    username: str
    full_name: str | None = None
    email: str
    role: str
    is_active: bool
    status: str = "active"
    mfa_enabled: bool = False
    last_login_at: datetime | None = None
    created_at: datetime


class LoginRequest(BaseModel):
    organization_id: int | None = Field(default=None, gt=0)
    username: str | None = Field(default=None, min_length=1, max_length=255)
    email: EmailStr | None = None
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 1800
    user: UserOut | None = None
    organization_name: str | None = None


PolicyClassification = str
PolicyDestination = str
PolicyAction = Literal["allow", "alert", "block", "quarantine"]
PolicySeverity = Literal["low", "medium", "high", "critical", "informational"]


class DLPPolicyCreate(BaseModel):
    name: str = Field(min_length=3, max_length=150)
    description: str | None = Field(default="", max_length=2000)
    category: str = Field(default="data_protection", max_length=50)
    data_classification: str = Field(default="confidential", max_length=64)
    data_classifications: list[str] | None = None
    destination_type: str = Field(default="usb", max_length=50)
    action: PolicyAction
    severity: PolicySeverity
    priority: int = Field(default=1, ge=1, le=1000)
    is_enabled: bool = True
    scope: dict[str, Any] | None = None
    detection_criteria: dict[str, Any] | None = None
    exceptions: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Policy name must not be blank.")
        return value


class DLPPolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    category: str | None = Field(default=None, max_length=50)
    data_classification: str | None = Field(default=None, max_length=64)
    data_classifications: list[str] | None = None
    destination_type: str | None = Field(default=None, max_length=50)
    action: PolicyAction | None = None
    severity: PolicySeverity | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    is_enabled: bool | None = None
    scope: dict[str, Any] | None = None
    detection_criteria: dict[str, Any] | None = None
    exceptions: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def validate_optional_name(cls, value: str | None) -> str | None:
        if value is None:
            return value
        value = value.strip()
        if not value:
            raise ValueError("Policy name must not be blank.")
        return value


class DLPPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    name: str
    description: str | None = ""
    category: str = "data_protection"
    data_classification: str
    data_classifications: list[str] | None = None
    destination_type: str
    action: str
    severity: str
    priority: int = 1
    is_enabled: bool
    scope: dict[str, Any] | None = None
    detection_criteria: dict[str, Any] | None = None
    exceptions: dict[str, Any] | None = None
    sync_status: dict[str, Any] | None = None
    modified_at: datetime | None = None
    modified_by: str | None = None
    version: int = 1
    created_at: datetime


class PolicySimulateRequest(BaseModel):
    sample_content: str = ""
    filename: str = "sample.txt"
    destination: str = "removable_usb"
    detection_criteria: dict[str, Any] = Field(default_factory=dict)


class PolicySimulateResponse(BaseModel):
    matched: bool
    matched_patterns: list[str]
    matched_keywords: list[str]
    matched_extension: bool
    simulated_decision: str


class AgentProcessEventCreate(BaseModel):
    username: str | None = Field(default=None, max_length=150)
    process_name: str = Field(min_length=1, max_length=260)
    process_id: int = Field(gt=0)
    parent_process_id: int = Field(ge=0)
    executable_path: str | None = Field(default=None, max_length=500)
    occurred_at: datetime | None = None

    @field_validator("process_name")
    @classmethod
    def validate_process_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("process_name must not be blank.")
        return value


class ActivityEventCreate(BaseModel):
    endpoint_id: int | None = Field(default=None, gt=0)
    username: str | None = Field(default=None, max_length=150)
    event_type: str = Field(min_length=1, max_length=100)
    source: str | None = Field(default=None, max_length=500)
    destination: str | None = Field(default=None, max_length=500)
    data_classification: str | None = Field(default=None, max_length=64)
    event_details: dict[str, Any] | None = None
    occurred_at: datetime | None = None

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("event_type must not be blank.")
        return value


class ActivityEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    endpoint_id: int | None
    hostname: str | None = None
    username: str | None
    event_type: str
    source: str | None
    destination: str | None
    data_classification: str | None = None
    policy_decision: str = "allowed"
    matched_policy_id: int | None = None
    matched_policy_name: str | None = None
    matched_rule_id: str | None = None
    decision_reason: str | None = None
    decision_evidence: dict[str, Any] | None = None
    risk_score: int = 0
    risk_factors: list[dict[str, Any]] | None = None
    alert_id: int | None = None
    incident_id: int | None = None
    collection_status: str = "verified"
    event_details: dict[str, Any] | None
    occurred_at: datetime

    @computed_field
    @property
    def event_category(self) -> str | None:
        return get_event_category(self.event_type)


class ActivityEventList(BaseModel):
    items: list[ActivityEventOut]
    total: int
    limit: int
    offset: int


class AlertUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved", "new", "in_review", "triaged", "false_positive"]
    resolution_notes: str | None = Field(default=None, max_length=2000)
    assigned_to: str | None = Field(default=None, max_length=200)
    incident_id: int | None = Field(default=None, gt=0)


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    event_id: int | None
    policy_id: int | None
    endpoint_id: int | None = None
    hostname: str | None = None
    username: str | None = None
    matched_policy_name: str | None = None
    title: str
    severity: str
    status: str
    risk_score: int
    assigned_to: str | None = None
    incident_id: int | None = None
    evidence_count: int = 1
    description: str | None = None
    recommendation: str | None = None
    resolution_notes: str | None = None
    resolved_at: datetime | None = None
    resolved_by: str | None = None
    created_at: datetime


class IncidentCreate(BaseModel):
    alert_id: int | None = Field(default=None, gt=0)
    title: str = Field(min_length=3, max_length=200)
    priority: str = Field(default="P2 - High", max_length=50)
    description: str | None = Field(default=None, max_length=2000)
    assigned_to: int | None = Field(default=None, gt=0)
    linked_alert_ids: list[str | int] | None = None
    affected_endpoints: list[str] | None = None
    affected_users: list[str] | None = None

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Incident title must not be blank.")
        return value


class IncidentUpdate(BaseModel):
    status: Literal[
        "open",
        "investigating",
        "contained",
        "remediated",
        "resolved",
        "closed",
    ] = "open"
    assigned_to: int | None = Field(default=None, gt=0)
    closure_reason: str | None = Field(default=None, max_length=2000)


class IncidentTimelineEntryCreate(BaseModel):
    action: str = Field(min_length=1, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)
    verified_action: bool | None = None


class IncidentContainmentCreate(BaseModel):
    type: str = Field(min_length=1, max_length=200)
    verified_on_endpoint: bool = False
    result_summary: str = Field(min_length=1, max_length=2000)


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    alert_id: int | None
    title: str
    priority: str = "P2 - High"
    description: str | None
    status: str
    assigned_to: int | None
    owner: str | None = None
    affected_endpoints: list[str] | None = None
    affected_users: list[str] | None = None
    linked_alert_ids: list[str | int] | None = None
    linked_event_ids: list[str | int] | None = None
    timeline: list[dict[str, Any]] | None = None
    containment_action: dict[str, Any] | None = None
    closure_reason: str | None = None
    updated_at: datetime | None = None
    created_at: datetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    actor_user_id: int | None
    actor_email: str | None = None
    actor_ip: str | None = None
    action: str
    category: str | None = None
    resource_type: str
    resource_id: str | None
    outcome: str
    details: str | None
    created_at: datetime


class DashboardMetricsOut(BaseModel):
    total_endpoints: int
    endpoints_online: int
    endpoints_offline: int
    endpoints_unhealthy: int
    endpoints_pending: int
    events_today: int
    policy_violations_today: int
    open_critical_alerts: int
    open_high_alerts: int
    open_incidents: int
    verified_enforcement_rate: float
    last_updated_at: datetime


UAMRuleSeverity = Literal["low", "medium", "high", "critical"]
UAMRuleAction = Literal["alert"]


class UAMDetectionRuleCreate(BaseModel):
    name: str = Field(min_length=3, max_length=150)
    event_type: str = Field(min_length=1, max_length=100)
    threshold: int = Field(ge=2, le=1000)
    window_minutes: int = Field(ge=1, le=1440)
    severity: UAMRuleSeverity = "medium"
    action: UAMRuleAction = "alert"
    risk_score: int = Field(default=30, ge=0, le=100)
    is_enabled: bool = True

    @field_validator("name", "event_type")
    @classmethod
    def validate_nonblank_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Value must not be blank.")
        return value

    @field_validator("event_type")
    @classmethod
    def validate_known_event_type(cls, value: str) -> str:
        if get_event_category(value) is None:
            raise ValueError("event_type must exist in the event taxonomy.")
        return value


class UAMDetectionRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=150)
    event_type: str | None = Field(default=None, min_length=1, max_length=100)
    threshold: int | None = Field(default=None, ge=2, le=1000)
    window_minutes: int | None = Field(default=None, ge=1, le=1440)
    severity: UAMRuleSeverity | None = None
    action: UAMRuleAction | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    is_enabled: bool | None = None

    @field_validator("name", "event_type")
    @classmethod
    def validate_optional_nonblank_strings(
        cls, value: str | None
    ) -> str | None:
        if value is None:
            return value
        value = value.strip()
        if not value:
            raise ValueError("Value must not be blank.")
        return value

    @field_validator("event_type")
    @classmethod
    def validate_optional_known_event_type(
        cls, value: str | None
    ) -> str | None:
        if value is not None and get_event_category(value) is None:
            raise ValueError("event_type must exist in the event taxonomy.")
        return value


class UAMDetectionRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    name: str
    event_type: str
    threshold: int
    window_minutes: int
    severity: str
    action: str
    risk_score: int
    is_enabled: bool
    created_at: datetime
