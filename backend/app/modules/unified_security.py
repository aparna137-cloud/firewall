"""Unified Security (IPS, VPN, DNS, Apps), One-Click Security, Offline Operations, and Affordable Pricing."""

import json
import socket
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.config import get_settings
from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import get_current_user, require_permission
from app.schemas import (
    DnsCheckRequest,
    OfflineModeRequest,
    OneClickSecurityRequest,
    SelectPlanRequest,
    UnifiedSecurityUpdateRequest,
)


router = APIRouter(prefix="/api", tags=["One-Click, Unified Security & Offline Ops"])


ONE_CLICK_PRESETS = {
    "essential": {
        "label": "Essential Protection (Recommended)",
        "mode": "blocking",
        "rate_limit_requests": 60,
        "rate_limit_window_seconds": 60,
        "ip_block_duration_seconds": 300,
        "ml_sensitivity": 0.65,
        "auto_response_enabled": True,
        "ips_enabled": True,
        "ips_sensitivity": "balanced",
        "dns_shield_enabled": True,
        "dns_doh_enabled": True,
        "app_protection_enabled": True,
        "summary": "Enabled Blocking Mode, all OWASP CRS rules, 60 req/min rate limit, balanced IPS, DNS Shield, and ML protection across all websites.",
    },
    "strict": {
        "label": "Strict Lockdown (High Security)",
        "mode": "blocking",
        "rate_limit_requests": 30,
        "rate_limit_window_seconds": 60,
        "ip_block_duration_seconds": 900,
        "ml_sensitivity": 0.50,
        "auto_response_enabled": True,
        "ips_enabled": True,
        "ips_sensitivity": "high",
        "dns_shield_enabled": True,
        "dns_doh_enabled": True,
        "app_protection_enabled": True,
        "summary": "Applied Strict Lockdown: tight 30 req/min rate limit, 15-min IP bans, high IPS & ML sensitivity, and full OWASP CRS blocking.",
    },
    "monitor": {
        "label": "Safe Monitor (Audit Only)",
        "mode": "monitoring",
        "rate_limit_requests": 120,
        "rate_limit_window_seconds": 60,
        "ip_block_duration_seconds": 120,
        "ml_sensitivity": 0.70,
        "auto_response_enabled": True,
        "ips_enabled": True,
        "ips_sensitivity": "low",
        "dns_shield_enabled": True,
        "dns_doh_enabled": False,
        "app_protection_enabled": True,
        "summary": "Enabled Monitoring Mode: logs all threats and queues AI recommendations without blocking live visitor requests.",
    },
}


PRICING_PLANS = [
    {
        "tier": "community",
        "name": "Community Self-Hosted",
        "price_monthly_usd": 0,
        "billing_label": "$0 / forever",
        "badge": "Best for Learners & Self-Hosting",
        "features": [
            "Unlimited local/Docker self-hosted deployment",
            "100% Offline Operations (air-gapped ready)",
            "Coraza + OWASP CRS + Local ML Threat Detection",
            "Offline AI Security Assistant & One-Click Security",
        ],
    },
    {
        "tier": "starter",
        "name": "Starter Cloud",
        "price_monthly_usd": 19,
        "billing_label": "$19 / month",
        "badge": "Most Popular for Small Businesses",
        "features": [
            "Up to 5 protected websites with managed cloud gateway",
            "Unified Firewall + IPS + DNS Shield dashboard",
            "Automated threat response with admin approval",
            "Daily, Weekly & Monthly security reports",
        ],
    },
    {
        "tier": "business",
        "name": "Business Pro",
        "price_monthly_usd": 49,
        "billing_label": "$49 / month",
        "badge": "Best for Growing Startups",
        "features": [
            "Unlimited websites & high-availability cloud replicas",
            "VPN Zero-Trust admin access policy + MFA enforcement",
            "Custom regex & SecLang security rules",
            "Priority automated threat response & full audit exports",
        ],
    },
]


def _serialize_unified(row: dict[str, Any], fw_cfg: dict[str, Any], websites: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "security_profile": row["security_profile"],
        "offline_mode_enabled": bool(row.get("force_offline", 0)),
        "pricing_tier": row.get("pricing_tier", "community"),
        "firewall": {
            "enabled": True,
            "mode": fw_cfg["mode"],
            "rate_limit_requests": int(fw_cfg["rate_limit_requests"]),
            "ml_sensitivity": float(fw_cfg["ml_sensitivity"]),
        },
        "ips": {
            "enabled": bool(row["ips_enabled"]),
            "sensitivity": row["ips_sensitivity"],
        },
        "vpn": {
            "enabled": bool(row["vpn_enabled"]),
            "subnet": row["vpn_subnet"],
            "require_mfa": bool(row["vpn_require_mfa"]),
        },
        "dns_shield": {
            "enabled": bool(row["dns_shield_enabled"]),
            "doh_enabled": bool(row["dns_doh_enabled"]),
            "blocked_domains": json.loads(row.get("dns_blocked_domains_json") or "[]"),
        },
        "applications": {
            "enabled": bool(row["app_protection_enabled"]),
            "total_apps": len(websites),
            "protected_apps": sum(1 for w in websites if w["protection_enabled"]),
            "apps": [
                {
                    "id": w["id"],
                    "name": w["name"],
                    "domain": w["domain"],
                    "protection_enabled": bool(w["protection_enabled"]),
                    "status": w["status"],
                }
                for w in websites
            ],
        },
        "updated_at": str(row["updated_at"]),
    }


@router.post("/firewall/one-click-secure")
def apply_one_click_security(
    payload: OneClickSecurityRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Automatically configure secure firewall, rules, IPS, DNS, and website protection in one click."""
    preset = ONE_CLICK_PRESETS[payload.preset]
    org_id = current_user["org_id"]

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            """
            UPDATE firewall_configs
            SET mode = ?,
                rate_limit_requests = ?,
                rate_limit_window_seconds = ?,
                ip_block_duration_seconds = ?,
                ml_sensitivity = ?,
                auto_response_enabled = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE org_id = ?
            """,
            (
                preset["mode"],
                preset["rate_limit_requests"],
                preset["rate_limit_window_seconds"],
                preset["ip_block_duration_seconds"],
                preset["ml_sensitivity"],
                1 if preset["auto_response_enabled"] else 0,
                org_id,
            ),
        )
        db.execute("UPDATE firewall_rules SET enabled = 1 WHERE org_id = ?", (org_id,))
        db.execute("UPDATE websites SET protection_enabled = 1, status = 'active' WHERE org_id = ?", (org_id,))
        db.execute(
            """
            UPDATE unified_security_configs
            SET security_profile = ?,
                ips_enabled = ?,
                ips_sensitivity = ?,
                dns_shield_enabled = ?,
                dns_doh_enabled = ?,
                app_protection_enabled = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE org_id = ?
            """,
            (
                payload.preset,
                1 if preset["ips_enabled"] else 0,
                preset["ips_sensitivity"],
                1 if preset["dns_shield_enabled"] else 0,
                1 if preset["dns_doh_enabled"] else 0,
                1 if preset["app_protection_enabled"] else 0,
                org_id,
            ),
        )
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        unified = db.fetchone("SELECT * FROM unified_security_configs WHERE org_id = ?", (org_id,))
        websites = db.fetchall("SELECT * FROM websites WHERE org_id = ?", (org_id,))

    return {
        "applied_preset": payload.preset,
        "label": preset["label"],
        "summary": preset["summary"],
        "unified": _serialize_unified(unified, cfg, websites),  # type: ignore[arg-type]
    }


@router.get("/unified")
def get_unified_security(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return combined Firewall, IPS, VPN, DNS Shield, and Application protection status."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        unified = db.fetchone("SELECT * FROM unified_security_configs WHERE org_id = ?", (org_id,))
        websites = db.fetchall("SELECT * FROM websites WHERE org_id = ? ORDER BY id DESC", (org_id,))
    return {"unified": _serialize_unified(unified, cfg, websites), "presets": ONE_CLICK_PRESETS}  # type: ignore[arg-type]


@router.put("/unified")
def update_unified_security(
    payload: UnifiedSecurityUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Update IPS, VPN, DNS Shield, Applications, and Offline Operations settings."""
    org_id = current_user["org_id"]
    domains = [d.strip().lower() for d in payload.dns_blocked_domains if d.strip()]

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            """
            UPDATE unified_security_configs
            SET ips_enabled = ?,
                ips_sensitivity = ?,
                vpn_enabled = ?,
                vpn_subnet = ?,
                vpn_require_mfa = ?,
                dns_shield_enabled = ?,
                dns_doh_enabled = ?,
                dns_blocked_domains_json = ?,
                app_protection_enabled = ?,
                offline_mode_enabled = ?,
                force_offline = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE org_id = ?
            """,
            (
                1 if payload.ips_enabled else 0,
                payload.ips_sensitivity,
                1 if payload.vpn_enabled else 0,
                payload.vpn_subnet.strip(),
                1 if payload.vpn_require_mfa else 0,
                1 if payload.dns_shield_enabled else 0,
                1 if payload.dns_doh_enabled else 0,
                json.dumps(domains),
                1 if payload.app_protection_enabled else 0,
                1 if payload.offline_mode_enabled else 0,
                1 if payload.offline_mode_enabled else 0,
                org_id,
            ),
        )
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        unified = db.fetchone("SELECT * FROM unified_security_configs WHERE org_id = ?", (org_id,))
        websites = db.fetchall("SELECT * FROM websites WHERE org_id = ? ORDER BY id DESC", (org_id,))
    return {"unified": _serialize_unified(unified, cfg, websites)}  # type: ignore[arg-type]


@router.post("/unified/dns-check")
def check_dns_domain(
    payload: DnsCheckRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Test whether DNS Shield blocks a domain locally."""
    org_id = current_user["org_id"]
    target = payload.domain.strip().lower()
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        unified = db.fetchone("SELECT dns_shield_enabled, dns_blocked_domains_json FROM unified_security_configs WHERE org_id = ?", (org_id,))

    shield_on = bool(unified["dns_shield_enabled"]) if unified else True
    blocked_list = json.loads(unified.get("dns_blocked_domains_json") or "[]") if unified else []
    suspicious_keywords = ("malware", "phish", "ransom", "c2", "botnet")
    matched_blocklist = any(target == b or target.endswith(f".{b}") for b in blocked_list)
    matched_heuristic = any(k in target for k in suspicious_keywords)
    is_blocked = shield_on and (matched_blocklist or matched_heuristic)

    return {
        "domain": target,
        "dns_shield_enabled": shield_on,
        "action": "blocked" if is_blocked else "allowed",
        "reason": (
            "Blocked by local DNS Shield domain policy"
            if matched_blocklist
            else "Blocked by local DNS threat heuristic"
            if is_blocked
            else "Domain is clean"
        ),
    }


def _check_internet_connected() -> bool:
    """Quick non-blocking check to see if outbound internet is reachable."""
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        try:
            with socket.create_connection((host, port), timeout=0.8):
                return True
        except OSError:
            continue
    return False


@router.get("/system/offline-status")
def get_offline_status(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Report real-time internet connectivity and offline / air-gapped operation readiness."""
    org_id = current_user["org_id"]
    settings = get_settings()
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        unified = db.fetchone(
            "SELECT offline_mode_enabled, force_offline FROM unified_security_configs WHERE org_id = ?",
            (org_id,),
        )
        rules_cnt = db.fetchone("SELECT COUNT(*) AS cnt FROM firewall_rules WHERE org_id = ? AND enabled = 1", (org_id,))

    internet_connected = _check_internet_connected()
    force_offline = bool(unified.get("force_offline", 0)) if unified else False
    effective_offline = force_offline or (not internet_connected)

    db_engine = "PostgreSQL (Local/Docker)" if settings.database_url.startswith("postgres") else "SQLite (Embedded Local)"
    rate_engine = "Redis (Local/Docker)" if settings.redis_url else "In-Memory Sliding Window"

    return {
        "internet_connected": internet_connected,
        "force_offline": force_offline,
        "offline_mode_enabled": effective_offline,
        "effective_mode": "offline" if effective_offline else "online",
        "external_internet_required": False,
        "components": [
            {"name": "WAF Rule Engine (OWASP CRS + Custom)", "status": "ready_offline", "detail": f"{int(rules_cnt['cnt']) if rules_cnt else 0} local rules active"},
            {"name": "ML Threat Detector (IsolationForest)", "status": "ready_offline", "detail": "In-process scikit-learn model"},
            {"name": "AI Security Assistant", "status": "ready_offline", "detail": "Local plain-language explainer"},
            {"name": "Database Storage", "status": "ready_offline", "detail": db_engine},
            {"name": "Rate Limiter", "status": "ready_offline", "detail": rate_engine},
        ],
    }


@router.put("/system/offline-mode")
def toggle_offline_mode(
    payload: OfflineModeRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Enable or disable forced offline mode (auto-detects internet when false)."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            "UPDATE unified_security_configs SET force_offline = ?, offline_mode_enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (1 if payload.enabled else 0, 1 if payload.enabled else 0, org_id),
        )
    internet_connected = _check_internet_connected()
    effective_offline = payload.enabled or (not internet_connected)
    return {
        "force_offline": payload.enabled,
        "internet_connected": internet_connected,
        "offline_mode_enabled": effective_offline,
        "effective_mode": "offline" if effective_offline else "online",
    }


@router.get("/billing/plans")
def get_pricing_plans(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return affordable pricing tiers and the organization's active plan."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        unified = db.fetchone("SELECT pricing_tier FROM unified_security_configs WHERE org_id = ?", (org_id,))
    active_tier = unified.get("pricing_tier", "community") if unified else "community"
    return {"active_tier": active_tier, "plans": PRICING_PLANS}


@router.post("/billing/select-plan")
def select_pricing_plan(
    payload: SelectPlanRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Switch the organization's active SentinelWAF plan."""
    org_id = current_user["org_id"]
    org_plan = "self-hosted" if payload.tier == "community" else "cloud"
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            "UPDATE unified_security_configs SET pricing_tier = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (payload.tier, org_id),
        )
        db.execute("UPDATE organizations SET plan = ? WHERE id = ?", (org_plan, org_id))
    selected = next((p for p in PRICING_PLANS if p["tier"] == payload.tier), PRICING_PLANS[0])
    return {"active_tier": payload.tier, "plan": selected}
