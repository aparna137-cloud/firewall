"""Module F: Firewall Settings, OWASP CRS Rules, Custom Rules, and IP/Rate Limit Configuration."""

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.rbac import record_audit_log
from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import get_current_user, require_permission
from app.schemas import (
    FirewallConfigUpdateRequest,
    FirewallModeUpdateRequest,
    FirewallRuleCreateRequest,
    FirewallRuleToggleRequest,
)


router = APIRouter(prefix="/api/firewall", tags=["Firewall Settings"])


def _serialize_config(cfg: dict[str, Any]) -> dict[str, Any]:
    return {
        "org_id": cfg["org_id"],
        "mode": cfg["mode"],
        "rate_limit_requests": int(cfg["rate_limit_requests"]),
        "rate_limit_window_seconds": int(cfg["rate_limit_window_seconds"]),
        "ip_block_duration_seconds": int(cfg["ip_block_duration_seconds"]),
        "ip_allowlist": json.loads(cfg.get("ip_allowlist_json") or "[]"),
        "ip_blocklist": json.loads(cfg.get("ip_blocklist_json") or "[]"),
        "blocked_ports": json.loads(cfg.get("blocked_ports_json") or "[]"),
        "ml_sensitivity": float(cfg["ml_sensitivity"]),
        "auto_response_enabled": bool(cfg["auto_response_enabled"]),
        "auto_ban_high_risk_ips": bool(cfg.get("auto_ban_high_risk_ips", 0)),
        "updated_at": str(cfg["updated_at"]),
    }


@router.get("/settings")
def get_firewall_settings(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Get firewall mode, IP lists, rate limit config, and all security rules."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        rules = db.fetchall(
            "SELECT * FROM firewall_rules WHERE org_id = ? ORDER BY is_custom ASC, id ASC",
            (org_id,),
        )
    for r in rules:
        r["enabled"] = bool(r["enabled"])
        r["is_custom"] = bool(r["is_custom"])
    return {"config": _serialize_config(cfg), "rules": rules}  # type: ignore[arg-type]


@router.put("/settings")
def update_firewall_settings(
    payload: FirewallConfigUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Update monitoring/blocking mode, rate limits, IP restrictions, and ML sensitivity."""
    org_id = current_user["org_id"]
    allowlist = [ip.strip() for ip in payload.ip_allowlist if ip.strip()]
    blocklist = [ip.strip() for ip in payload.ip_blocklist if ip.strip()]
    blocked_ports = sorted({int(p) for p in payload.blocked_ports if 1 <= int(p) <= 65535})

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            """
            UPDATE firewall_configs
            SET mode = ?,
                rate_limit_requests = ?,
                rate_limit_window_seconds = ?,
                ip_block_duration_seconds = ?,
                ip_allowlist_json = ?,
                ip_blocklist_json = ?,
                blocked_ports_json = ?,
                ml_sensitivity = ?,
                auto_response_enabled = ?,
                auto_ban_high_risk_ips = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE org_id = ?
            """,
            (
                payload.mode,
                payload.rate_limit_requests,
                payload.rate_limit_window_seconds,
                payload.ip_block_duration_seconds,
                json.dumps(allowlist),
                json.dumps(blocklist),
                json.dumps(blocked_ports),
                payload.ml_sensitivity,
                1 if payload.auto_response_enabled else 0,
                1 if payload.auto_ban_high_risk_ips else 0,
                org_id,
            ),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="firewall_config_updated",
            resource_type="firewall_policy",
            resource_id=str(org_id),
            details={
                "mode": payload.mode,
                "rate_limit_requests": payload.rate_limit_requests,
                "blocklist_count": len(blocklist),
                "allowlist_count": len(allowlist),
                "blocked_ports": blocked_ports,
            },
        )
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
    return {"config": _serialize_config(cfg)}  # type: ignore[arg-type]


@router.patch("/mode")
def switch_firewall_mode(
    payload: FirewallModeUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Quickly exchange firewall mode between blocking and monitoring without altering other settings."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            """
            UPDATE firewall_configs
            SET mode = ?, updated_at = CURRENT_TIMESTAMP
            WHERE org_id = ?
            """,
            (payload.mode, org_id),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="firewall_mode_switched",
            resource_type="firewall_policy",
            resource_id=str(org_id),
            details={"mode": payload.mode},
        )
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
    return {"mode": cfg["mode"], "config": _serialize_config(cfg)}  # type: ignore[index,arg-type]


@router.post("/rules", status_code=status.HTTP_201_CREATED)
def create_custom_rule(
    payload: FirewallRuleCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Create a new custom security rule after validating its regex pattern."""
    try:
        re.compile(payload.pattern)
    except re.error as exc:
        raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}") from exc

    org_id = current_user["org_id"]
    with get_db() as db:
        rule_id = db.insert_returning_id(
            """
            INSERT INTO firewall_rules (
                org_id, rule_code, name, category, pattern, target_field,
                severity, enabled, is_custom, description
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
            """,
            (
                org_id,
                payload.rule_code.strip().upper(),
                payload.name.strip(),
                payload.category.strip(),
                payload.pattern,
                payload.target_field,
                payload.severity,
                payload.description.strip(),
            ),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="rule_created",
            resource_type="firewall_rule",
            resource_id=str(rule_id),
            details={"rule_code": payload.rule_code.strip().upper(), "category": payload.category.strip()},
        )
        rule = db.fetchone("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,))
    rule["enabled"] = bool(rule["enabled"])  # type: ignore[index]
    rule["is_custom"] = bool(rule["is_custom"])  # type: ignore[index]
    return {"rule": rule}


@router.patch("/rules/{rule_id}")
def toggle_rule(
    rule_id: int,
    payload: FirewallRuleToggleRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Enable or disable a built-in OWASP CRS or custom security rule."""
    with get_db() as db:
        rule = db.fetchone(
            "SELECT * FROM firewall_rules WHERE id = ? AND org_id = ?",
            (rule_id, current_user["org_id"]),
        )
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
        db.execute(
            "UPDATE firewall_rules SET enabled = ? WHERE id = ? AND org_id = ?",
            (1 if payload.enabled else 0, rule_id, current_user["org_id"]),
        )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="rule_toggled",
            resource_type="firewall_rule",
            resource_id=str(rule_id),
            details={"rule_code": rule["rule_code"], "enabled": payload.enabled},
        )
        updated = db.fetchone("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,))
    updated["enabled"] = bool(updated["enabled"])  # type: ignore[index]
    updated["is_custom"] = bool(updated["is_custom"])  # type: ignore[index]
    return {"rule": updated}


@router.delete("/rules/{rule_id}")
def delete_custom_rule(
    rule_id: int,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, str]:
    """Delete a custom security rule (built-in CRS rules can be disabled but not deleted)."""
    with get_db() as db:
        rule = db.fetchone(
            "SELECT * FROM firewall_rules WHERE id = ? AND org_id = ?",
            (rule_id, current_user["org_id"]),
        )
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
        if not rule["is_custom"]:
            raise HTTPException(status_code=400, detail="Built-in OWASP CRS rules can be disabled but not deleted")
        db.execute("DELETE FROM firewall_rules WHERE id = ? AND org_id = ?", (rule_id, current_user["org_id"]))
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="rule_deleted",
            resource_type="firewall_rule",
            resource_id=str(rule_id),
            details={"rule_code": rule["rule_code"]},
        )
    return {"message": "Custom rule deleted"}
