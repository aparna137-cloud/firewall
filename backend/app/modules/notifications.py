"""Enterprise Alerting, Deduplicated Notifications & Channel Delivery Engine (Phase 11)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import smtplib
import socket
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
import requests

from app.core.rbac import record_audit_log
from app.db.database import DBWrapper, ensure_org_defaults, get_db
from app.modules.auth import get_current_user, require_permission


router = APIRouter(prefix="/api", tags=["Notifications & Alerting"])

_SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class AlertRuleCreateRequest(BaseModel):
    rule_name: str = Field(..., min_length=3, max_length=120)
    trigger_type: str = Field(..., pattern="^(incident_critical|high_severity_event|suspicious_burst|policy_change|health_warning)$")
    min_severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    channel: str = Field(default="in_app", pattern="^(in_app|webhook|email|syslog)$")
    target: str = Field(default="", max_length=300)
    cooldown_seconds: int = Field(default=300, ge=30, le=86400)


class AlertRuleToggleRequest(BaseModel):
    enabled: bool


def _deliver_external(channel: str, target: str, title: str, message: str, severity: str) -> tuple[str, str]:
    """Attempt delivery only for genuinely configured external channels; never fabricate delivery."""
    if channel == "in_app":
        return "delivered", ""

    if channel == "webhook":
        url = target.strip() or os.getenv("SENTINEL_ALERT_WEBHOOK", "").strip()
        if not url:
            return "not_configured", "Webhook URL is not configured on this rule or SENTINEL_ALERT_WEBHOOK."
        try:
            resp = requests.post(
                url,
                json={"title": title, "message": message, "severity": severity, "source": "SentinelWAF"},
                timeout=3,
            )
            if 200 <= resp.status_code < 300:
                return "delivered", ""
            return "failed", f"Webhook returned HTTP {resp.status_code}"
        except Exception as exc:
            return "failed", str(exc)[:180]

    if channel == "email":
        smtp_host = os.getenv("SENTINEL_SMTP_HOST", "").strip()
        if not smtp_host or not target.strip():
            return "not_configured", "SMTP server (SENTINEL_SMTP_HOST) or recipient email is not configured."
        try:
            port = int(os.getenv("SENTINEL_SMTP_PORT", "25"))
            with smtplib.SMTP(smtp_host, port, timeout=3) as smtp:
                body = f"Subject: [SentinelWAF {severity}] {title}\n\n{message}"
                smtp.sendmail(os.getenv("SENTINEL_SMTP_FROM", "alerts@sentinelwaf.local"), [target.strip()], body)
            return "delivered", ""
        except Exception as exc:
            return "failed", str(exc)[:180]

    if channel == "syslog":
        host = (target.strip() or os.getenv("SENTINEL_SYSLOG_HOST", "")).strip()
        if not host:
            return "not_configured", "Syslog host is not configured on this rule or SENTINEL_SYSLOG_HOST."
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(f"<134>SentinelWAF [{severity}] {title}: {message}".encode("utf-8"), (host, 514))
            sock.close()
            return "delivered", ""
        except Exception as exc:
            return "failed", str(exc)[:180]

    return "not_configured", f"Unsupported channel: {channel}"


def emit_notification(
    db: DBWrapper,
    *,
    org_id: int,
    trigger_type: str,
    dedup_key: str,
    title: str,
    message: str,
    severity: str,
) -> list[int]:
    """Emit deduplicated notifications for matching enabled alert rules."""
    ensure_org_defaults(db, org_id)
    rules = db.fetchall(
        "SELECT * FROM alert_rules WHERE org_id = ? AND trigger_type = ? AND enabled = 1",
        (org_id, trigger_type),
    )
    sev_upper = severity.upper()
    created_ids: list[int] = []
    now = datetime.now(timezone.utc)

    for rule in rules:
        if _SEV_ORDER.get(sev_upper, 1) < _SEV_ORDER.get(str(rule["min_severity"]).upper(), 2):
            continue
        cooldown = int(rule.get("cooldown_seconds") or 300)
        cutoff = (now - timedelta(seconds=cooldown)).strftime("%Y-%m-%d %H:%M:%S")
        recent = db.fetchone(
            """
            SELECT id FROM notifications
            WHERE org_id = ? AND dedup_key = ? AND alert_rule_id = ? AND created_at >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (org_id, dedup_key, rule["id"], cutoff),
        )
        if recent:
            continue

        delivery_status, delivery_error = _deliver_external(
            str(rule["channel"]),
            str(rule.get("target") or ""),
            title,
            message,
            sev_upper,
        )
        nid = db.insert_returning_id(
            """
            INSERT INTO notifications (
                org_id, alert_rule_id, dedup_key, title, message,
                severity, channel, delivery_status, delivery_error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                org_id,
                rule["id"],
                dedup_key,
                title,
                message,
                sev_upper,
                rule["channel"],
                delivery_status,
                delivery_error,
            ),
        )
        created_ids.append(nid)
    return created_ids


@router.get("/notifications")
def list_notifications(
    acknowledged: str = Query(default="all"),
    severity: str = Query(default="all"),
    limit: int = Query(default=100, ge=10, le=300),
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return alert notification history and unacknowledged count for the organization."""
    org_id = current_user["org_id"]
    clauses = ["org_id = ?"]
    params: list[Any] = [org_id]
    if acknowledged == "unacknowledged":
        clauses.append("acknowledged = 0")
    elif acknowledged == "acknowledged":
        clauses.append("acknowledged = 1")
    if severity != "all":
        clauses.append("UPPER(severity) = ?")
        params.append(severity.upper())

    where_sql = " AND ".join(clauses)
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        items = db.fetchall(
            f"SELECT * FROM notifications WHERE {where_sql} ORDER BY id DESC LIMIT ?",
            (*params, limit),
        )
        unack = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM notifications WHERE org_id = ? AND acknowledged = 0",
            (org_id,),
        )
        rules = db.fetchall("SELECT * FROM alert_rules WHERE org_id = ? ORDER BY id ASC", (org_id,))
    return {
        "notifications": items,
        "unacknowledged_count": int(unack["cnt"]) if unack else 0,
        "alert_rules": rules,
    }


@router.post("/notifications/{notification_id}/acknowledge")
def acknowledge_notification(
    notification_id: int,
    current_user: dict[str, Any] = Depends(require_permission("manage_notifications")),
) -> dict[str, Any]:
    with get_db() as db:
        row = db.fetchone(
            "SELECT id FROM notifications WHERE id = ? AND org_id = ?",
            (notification_id, current_user["org_id"]),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Notification not found")
        db.execute(
            """
            UPDATE notifications
            SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = CURRENT_TIMESTAMP
            WHERE id = ? AND org_id = ?
            """,
            (current_user["email"], notification_id, current_user["org_id"]),
        )
        updated = db.fetchone("SELECT * FROM notifications WHERE id = ?", (notification_id,))
    return {"notification": updated}


@router.post("/notifications/{notification_id}/escalate")
def escalate_notification(
    notification_id: int,
    current_user: dict[str, Any] = Depends(require_permission("escalate_threats")),
) -> dict[str, Any]:
    with get_db() as db:
        row = db.fetchone(
            "SELECT id, title FROM notifications WHERE id = ? AND org_id = ?",
            (notification_id, current_user["org_id"]),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Notification not found")
        db.execute(
            "UPDATE notifications SET escalated = 1 WHERE id = ? AND org_id = ?",
            (notification_id, current_user["org_id"]),
        )
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="notification_escalated",
            resource_type="notification",
            resource_id=str(notification_id),
            details={"title": row["title"]},
        )
        updated = db.fetchone("SELECT * FROM notifications WHERE id = ?", (notification_id,))
    return {"notification": updated}


@router.get("/alert-rules")
def get_alert_rules(current_user: dict[str, Any] = Depends(require_permission("view_events"))) -> dict[str, Any]:
    with get_db() as db:
        ensure_org_defaults(db, current_user["org_id"])
        rules = db.fetchall(
            "SELECT * FROM alert_rules WHERE org_id = ? ORDER BY id ASC",
            (current_user["org_id"],),
        )
    return {"alert_rules": rules}


@router.post("/alert-rules", status_code=201)
def create_alert_rule(
    payload: AlertRuleCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    org_id = current_user["org_id"]
    with get_db() as db:
        rid = db.insert_returning_id(
            """
            INSERT INTO alert_rules (org_id, rule_name, trigger_type, min_severity, channel, target, cooldown_seconds, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                org_id,
                payload.rule_name.strip(),
                payload.trigger_type,
                payload.min_severity,
                payload.channel,
                payload.target.strip(),
                payload.cooldown_seconds,
            ),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="alert_rule_created",
            resource_type="alert_rule",
            resource_id=str(rid),
            details={"rule_name": payload.rule_name, "channel": payload.channel},
        )
        rule = db.fetchone("SELECT * FROM alert_rules WHERE id = ?", (rid,))
    return {"alert_rule": rule}


@router.patch("/alert-rules/{rule_id}")
def toggle_alert_rule(
    rule_id: int,
    payload: AlertRuleToggleRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    org_id = current_user["org_id"]
    with get_db() as db:
        rule = db.fetchone("SELECT * FROM alert_rules WHERE id = ? AND org_id = ?", (rule_id, org_id))
        if not rule:
            raise HTTPException(status_code=404, detail="Alert rule not found")
        db.execute("UPDATE alert_rules SET enabled = ? WHERE id = ? AND org_id = ?", (1 if payload.enabled else 0, rule_id, org_id))
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="alert_rule_toggled",
            resource_type="alert_rule",
            resource_id=str(rule_id),
            details={"rule_name": rule["rule_name"], "enabled": payload.enabled},
        )
        updated = db.fetchone("SELECT * FROM alert_rules WHERE id = ?", (rule_id,))
    return {"alert_rule": updated}
