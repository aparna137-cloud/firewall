"""Module E: Security Event Logging with Strict Sensitive Data Redaction."""

from __future__ import annotations

import json
from typing import Any
import uuid

from fastapi import APIRouter, Depends, Query

from app.core.sanitizer import redact_headers, redact_text
from app.db.database import DBWrapper, get_db
from app.modules.auth import get_current_user


router = APIRouter(prefix="/api", tags=["Attack Monitoring & Logs"])


def record_security_event(
    db: DBWrapper,
    *,
    org_id: int,
    website_id: int | None,
    website_domain: str,
    source_ip: str,
    method: str,
    endpoint: str,
    attack_type: str,
    risk_level: str,
    risk_score: float,
    ml_anomaly_score: float,
    matched_rule: str,
    action_taken: str,
    false_positive_mitigated: bool,
    headers: dict[str, str] | None = None,
    raw_snippet: str = "",
    destination_ip: str = "",
    source_port: int | None = None,
    destination_port: int | None = None,
    protocol: str = "",
    direction: str = "inbound",
    packet_count: int = 1,
    detection_status: str = "",
    enforcement_status: str = "",
    event_category: str = "",
    source_component: str = "",
    application: str = "",
    confidence: float | None = None,
    bytes_transferred: int = 0,
    connection_state: str = "",
    evidence: dict[str, Any] | None = None,
) -> int:
    """Persist a sanitized security event (never storing raw passwords, cookies, or auth tokens)."""
    _ = redact_headers(headers)
    safe_endpoint = redact_text(endpoint, max_len=240)
    safe_snippet = redact_text(raw_snippet, max_len=320)
    ev_uuid = str(uuid.uuid4())

    resolved_protocol = protocol.strip().upper()
    if not resolved_protocol:
        m_upper = method.upper()
        if m_upper == "CONNECT" or destination_port == 443:
            resolved_protocol = "HTTPS"
        elif m_upper in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "DOWNLOAD"):
            resolved_protocol = "HTTP"
        elif m_upper in ("TCP", "UDP", "ICMP", "IP"):
            resolved_protocol = m_upper
        else:
            resolved_protocol = "HTTP"

    resolved_detection = detection_status.strip()
    if not resolved_detection:
        if attack_type == "None":
            resolved_detection = "Normal Traffic"
        elif matched_rule == "WEB-CONTROL":
            resolved_detection = "Blocked Policy Connection"
        elif attack_type == "Anomalous Traffic" or action_taken == "monitored":
            resolved_detection = "Suspicious Activity"
        elif action_taken in ("blocked", "rate_limited"):
            resolved_detection = "Confirmed Attack"
        else:
            resolved_detection = "Potential Attack"

    resolved_enforcement = enforcement_status.strip()
    if not resolved_enforcement:
        resolved_enforcement = {
            "blocked": "Blocked",
            "rate_limited": "Dropped",
            "monitored": "Alert Generated",
            "allowed": "Allowed",
        }.get(action_taken, "Logged")

    resolved_source_component = source_component.strip() or (
        "Windows Socket Monitor"
        if matched_rule.startswith("SYS-")
        else "WAF Proxy"
        if matched_rule in ("WEB-CONTROL", "RATE-LIMIT")
        else "WAF Engine"
    )
    resolved_category = event_category.strip() or (
        "URL Filtering Event"
        if matched_rule == "WEB-CONTROL"
        else "System Monitoring Event"
        if matched_rule.startswith("SYS-")
        else "Blocked Connection Event"
        if resolved_enforcement in ("Blocked", "Dropped", "Connection Refused") and attack_type == "None"
        else "WAF Security Event"
        if attack_type != "None"
        else "Network Connection Event"
    )
    resolved_confidence = (
        round(float(confidence), 2)
        if confidence is not None
        else round(min(0.99, max(0.25, float(risk_score) / 100.0)), 2)
    )
    resolved_bytes = int(bytes_transferred) if bytes_transferred > 0 else len(safe_snippet.encode("utf-8"))

    return db.insert_returning_id(
        """
        INSERT INTO security_events (
            org_id, website_id, website_domain, source_ip, destination_ip,
            source_port, destination_port, protocol, direction, packet_count,
            method, endpoint, attack_type, risk_level, risk_score, ml_anomaly_score,
            matched_rule, action_taken, detection_status, enforcement_status,
            false_positive_mitigated, sanitized_snippet,
            event_uuid, event_category, source_component, application,
            confidence, bytes_transferred, connection_state, evidence_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            website_id,
            website_domain,
            source_ip,
            destination_ip or website_domain,
            source_port,
            destination_port,
            resolved_protocol,
            direction,
            max(1, int(packet_count)),
            method.upper()[:12],
            safe_endpoint,
            attack_type,
            risk_level,
            float(risk_score),
            float(ml_anomaly_score),
            matched_rule,
            action_taken,
            resolved_detection,
            resolved_enforcement,
            1 if false_positive_mitigated else 0,
            safe_snippet,
            ev_uuid,
            resolved_category,
            resolved_source_component,
            application.strip() or "Unknown",
            resolved_confidence,
            resolved_bytes,
            connection_state.strip(),
            json.dumps(evidence or {"matched_rule": matched_rule, "endpoint": safe_endpoint}),
        ),
    )


@router.get("/events")
def list_security_events(
    attack_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    action_taken: str | None = Query(default=None),
    website_domain: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve filtered security events for the Attack Monitoring dashboard."""
    clauses = ["org_id = ?"]
    params: list[Any] = [current_user["org_id"]]

    if attack_type and attack_type != "all":
        clauses.append("attack_type = ?")
        params.append(attack_type)
    if risk_level and risk_level != "all":
        clauses.append("risk_level = ?")
        params.append(risk_level)
    if action_taken and action_taken != "all":
        clauses.append("action_taken = ?")
        params.append(action_taken)
    if website_domain and website_domain != "all":
        clauses.append("LOWER(website_domain) LIKE ?")
        params.append(f"%{website_domain.strip().lower()}%")
    if source_ip:
        clauses.append("source_ip LIKE ?")
        params.append(f"%{source_ip.strip()}%")

    where_sql = " AND ".join(clauses)
    params.append(limit)
    org_id = current_user["org_id"]

    with get_db() as db:
        rows = db.fetchall(
            f"""
            SELECT id, website_id, website_domain, source_ip, destination_ip,
                   source_port, destination_port, protocol, direction, packet_count,
                   method, endpoint, attack_type, risk_level, risk_score, ml_anomaly_score,
                   matched_rule, action_taken, detection_status, enforcement_status,
                   false_positive_mitigated, sanitized_snippet, created_at
            FROM security_events
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        )
        sites = db.fetchall(
            """
            SELECT CASE WHEN TRIM(website_domain) = '' THEN '(unknown)' ELSE website_domain END AS website_domain,
                   COUNT(*) AS total_requests,
                   SUM(CASE WHEN action_taken = 'allowed' THEN 1 ELSE 0 END) AS allowed_count,
                   SUM(CASE WHEN action_taken IN ('blocked', 'rate_limited') THEN 1 ELSE 0 END) AS blocked_count,
                   SUM(CASE WHEN action_taken = 'monitored' THEN 1 ELSE 0 END) AS monitored_count,
                   MAX(risk_score) AS max_risk_score,
                   MAX(created_at) AS last_seen
            FROM security_events
            WHERE org_id = ?
            GROUP BY CASE WHEN TRIM(website_domain) = '' THEN '(unknown)' ELSE website_domain END
            ORDER BY MAX(id) DESC
            """,
            (org_id,),
        )
        totals = db.fetchone(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN action_taken = 'allowed' THEN 1 ELSE 0 END) AS allowed,
                   SUM(CASE WHEN action_taken IN ('blocked', 'rate_limited') THEN 1 ELSE 0 END) AS blocked,
                   SUM(CASE WHEN action_taken = 'monitored' THEN 1 ELSE 0 END) AS monitored
            FROM security_events
            WHERE org_id = ?
            """,
            (org_id,),
        ) or {}
        type_rows = db.fetchall(
            """
            SELECT DISTINCT attack_type
            FROM security_events
            WHERE org_id = ? AND TRIM(attack_type) != ''
            ORDER BY attack_type ASC
            """,
            (org_id,),
        )
    return {
        "events": rows,
        "count": len(rows),
        "sites": sites,
        "attack_types": [r["attack_type"] for r in type_rows],
        "counts": {
            "total": int(totals.get("total") or 0),
            "allowed": int(totals.get("allowed") or 0),
            "blocked": int(totals.get("blocked") or 0),
            "monitored": int(totals.get("monitored") or 0),
        },
    }
