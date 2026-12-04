"""Module E: Security Event Logging with Strict Sensitive Data Redaction."""

from typing import Any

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
) -> int:
    """Persist a sanitized security event (never storing raw passwords, cookies, or auth tokens)."""
    _ = redact_headers(headers)
    safe_endpoint = redact_text(endpoint, max_len=240)
    safe_snippet = redact_text(raw_snippet, max_len=320)
    return db.insert_returning_id(
        """
        INSERT INTO security_events (
            org_id, website_id, website_domain, source_ip, method, endpoint,
            attack_type, risk_level, risk_score, ml_anomaly_score, matched_rule,
            action_taken, false_positive_mitigated, sanitized_snippet
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            website_id,
            website_domain,
            source_ip,
            method.upper()[:12],
            safe_endpoint,
            attack_type,
            risk_level,
            float(risk_score),
            float(ml_anomaly_score),
            matched_rule,
            action_taken,
            1 if false_positive_mitigated else 0,
            safe_snippet,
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
        clauses.append("website_domain = ?")
        params.append(website_domain)
    if source_ip:
        clauses.append("source_ip LIKE ?")
        params.append(f"%{source_ip.strip()}%")

    where_sql = " AND ".join(clauses)
    params.append(limit)

    with get_db() as db:
        rows = db.fetchall(
            f"""
            SELECT id, website_id, website_domain, source_ip, method, endpoint,
                   attack_type, risk_level, risk_score, ml_anomaly_score,
                   matched_rule, action_taken, false_positive_mitigated,
                   sanitized_snippet, created_at
            FROM security_events
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        )
    return {"events": rows, "count": len(rows)}
