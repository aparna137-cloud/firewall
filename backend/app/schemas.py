"""Pydantic request and response schemas for SentinelWAF API."""

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=8, max_length=128)
    organization_name: str = Field(default="My Organization", min_length=2, max_length=120)
    deployment_plan: str = Field(default="cloud", pattern="^(cloud|self-hosted)$")
    seed_demo_data: bool = True


class LoginRequest(BaseModel):
    email: str
    password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    email: str
    reset_token: str
    new_password: str = Field(..., min_length=8, max_length=128)


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    organization_name: str | None = Field(default=None, min_length=2, max_length=120)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=128)


class UserSecuritySettingsRequest(BaseModel):
    two_factor_enabled: bool
    session_timeout_minutes: int = Field(..., ge=15, le=1440)


class WebsiteCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    domain: str = Field(..., min_length=3, max_length=255)
    origin_url: str = Field(..., min_length=7, max_length=500)
    protection_enabled: bool = True


class WebsiteUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    origin_url: str | None = Field(default=None, min_length=7, max_length=500)
    protection_enabled: bool | None = None
    status: str | None = Field(default=None, pattern="^(active|paused|maintenance)$")


class FirewallConfigUpdateRequest(BaseModel):
    mode: str = Field(..., pattern="^(monitoring|blocking)$")
    rate_limit_requests: int = Field(..., ge=5, le=100000)
    rate_limit_window_seconds: int = Field(..., ge=10, le=3600)
    ip_block_duration_seconds: int = Field(..., ge=30, le=86400)
    ip_allowlist: list[str] = Field(default_factory=list)
    ip_blocklist: list[str] = Field(default_factory=list)
    blocked_ports: list[int] = Field(default_factory=list)
    ml_sensitivity: float = Field(..., ge=0.1, le=0.99)
    auto_response_enabled: bool = True
    auto_ban_high_risk_ips: bool = False


class FirewallRuleCreateRequest(BaseModel):
    rule_code: str = Field(..., min_length=3, max_length=40)
    name: str = Field(..., min_length=3, max_length=150)
    category: str = Field(..., min_length=2, max_length=60)
    pattern: str = Field(..., min_length=2, max_length=1000)
    target_field: str = Field(default="any", pattern="^(any|uri|query|body|headers)$")
    severity: str = Field(default="high", pattern="^(low|medium|high|critical)$")
    description: str = Field(default="", max_length=500)


class FirewallRuleToggleRequest(BaseModel):
    enabled: bool


class FirewallModeUpdateRequest(BaseModel):
    mode: str = Field(..., pattern="^(monitoring|blocking)$")


class InspectionRequest(BaseModel):
    website_domain: str = Field(default="shop.example.com")
    source_ip: str = Field(default="203.0.113.10")
    port: int | None = None
    method: str = Field(default="GET")
    endpoint: str = Field(default="/")
    query: str = Field(default="")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="")


class GatewayEventIngestRequest(BaseModel):
    org_id: int = 1
    website_domain: str
    source_ip: str
    method: str
    endpoint: str
    attack_type: str
    risk_level: str
    risk_score: float
    ml_anomaly_score: float = 0.0
    matched_rule: str = ""
    action_taken: str
    false_positive_mitigated: bool = False
    headers: dict[str, str] = Field(default_factory=dict)
    snippet: str = ""


class RecommendationDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approve|reject)$")


class AnalyzeRequestPayload(BaseModel):
    method: str = "GET"
    endpoint: str = "/"
    query: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    matched_rule_severity: str | None = None
    rule_hit_count: int = 0
    request_rate_ratio: float = 0.0
    ml_sensitivity: float = 0.65


class AiExplainRequest(BaseModel):
    attack_type: str = "SQL Injection"
    source_ip: str = "203.0.113.10"
    endpoint: str = "/"
    risk_level: str = "high"
    risk_score: float = 80.0
    action_taken: str = "blocked"
    matched_rule: str = ""


class AiAskRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=500)


class OneClickSecurityRequest(BaseModel):
    preset: str = Field(default="essential", pattern="^(essential|strict|monitor)$")


class UnifiedSecurityUpdateRequest(BaseModel):
    ips_enabled: bool = True
    ips_sensitivity: str = Field(default="balanced", pattern="^(low|balanced|high)$")
    vpn_enabled: bool = True
    vpn_subnet: str = Field(default="10.8.0.0/24", min_length=5, max_length=40)
    vpn_require_mfa: bool = True
    dns_shield_enabled: bool = True
    dns_doh_enabled: bool = True
    dns_blocked_domains: list[str] = Field(default_factory=list)
    app_protection_enabled: bool = True
    offline_mode_enabled: bool = True


class DnsCheckRequest(BaseModel):
    domain: str = Field(..., min_length=2, max_length=255)


class OfflineModeRequest(BaseModel):
    enabled: bool


class SelectPlanRequest(BaseModel):
    tier: str = Field(..., pattern="^(community|starter|business)$")


class AccessRuleItem(BaseModel):
    name: str = Field(default="Policy Rule", min_length=1, max_length=80)
    role: str = Field(default="student", pattern="^(admin|employee|student|all)$")
    user_email: str = Field(default="", max_length=200)
    blocked_categories: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    start_time: str = Field(default="09:00", pattern=r"^\d{2}:\d{2}$")
    end_time: str = Field(default="17:00", pattern=r"^\d{2}:\d{2}$")
    enabled: bool = True


class WebControlPolicyUpdateRequest(BaseModel):
    url_mode: str = Field(default="blacklist", pattern="^(blacklist|whitelist_only)$")
    url_whitelist: list[str] = Field(default_factory=list)
    url_blacklist: list[str] = Field(default_factory=list)
    blocked_categories: list[str] = Field(default_factory=list)
    blocked_apps: list[str] = Field(default_factory=list)
    https_inspection_enabled: bool = True
    https_legal_consent: bool = True
    malware_protection_enabled: bool = True
    block_dangerous_downloads: bool = True
    blocked_extensions: list[str] = Field(default_factory=list)
    phishing_protection_enabled: bool = True
    access_rules: list[AccessRuleItem] = Field(default_factory=list)
    bandwidth_limit_mbps: int = Field(default=50, ge=1, le=10000)
    max_download_mb: int = Field(default=100, ge=1, le=10000)
    limit_streaming: bool = False
    priority_domains: list[str] = Field(default_factory=list)


class WebFilterCheckRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=1000)
    user_role: str = Field(default="employee", pattern="^(admin|employee|student)$")
    user_email: str = Field(default="")
    source_ip: str = Field(default="198.51.100.10")
    download_filename: str = Field(default="")
    download_size_mb: float = Field(default=0.0, ge=0.0)
    current_time_ist: str | None = None


class MalwareFileScanRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content_sample: str = Field(default="", max_length=20000)
    source_url: str = Field(default="")
