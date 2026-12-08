"""Module H: Automated Response Engine & Administrator Approval Workflow."""

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.db.database import DBWrapper, get_db
from app.modules.auth import get_current_user, require_permission
from app.schemas import RecommendationDecisionRequest


router = APIRouter(prefix="/api/recommendations", tags=["Automated Response"])


def decide_policy_action(
    *,
    protection_enabled: bool,
    mode: str,
    rate_result: dict[str, Any],
    waf_matched: bool,
    threat_result: dict[str, Any],
) -> str:
    """Determine final request action based on protection toggle, firewall mode, rate limits, and risk."""
    if not protection_enabled:
        return "allowed"

    if rate_result.get("blocked_permanently"):
        return "blocked"

    if rate_result.get("rate_limited"):
        return "rate_limited" if mode == "blocking" else "monitored"

    is_threat = waf_matched or threat_result.get("anomalous_behavior", False)
    if not is_threat:
        return "allowed"

    if threat_result.get("false_positive_mitigated") and threat_result.get("risk_score", 0) < 40:
        return "allowed"

    if mode == "monitoring":
        return "monitored"

    return "blocked"


def maybe_create_recommendation(
    db: DBWrapper,
    *,
    org_id: int,
    source_ip: str,
    attack_type: str,
    threat_result: dict[str, Any],
    auto_ban: bool = False,
) -> int | None:
    """Queue a recommendation for admin approval, or auto-ban immediately when auto_ban is enabled."""
    rec = threat_result.get("recommendation")
    if not rec:
        return None

    ip_addr = source_ip.strip()
    if auto_ban:
        cfg = db.fetchone(
            "SELECT ip_allowlist_json, ip_blocklist_json FROM firewall_configs WHERE org_id = ?",
            (org_id,),
        )
        allowlist = json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []
        blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []
        if ip_addr in allowlist:
            return None
        if ip_addr not in blocklist:
            blocklist.append(ip_addr)
            db.execute(
                "UPDATE firewall_configs SET ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
                (json.dumps(blocklist), org_id),
            )
            return db.insert_returning_id(
                """
                INSERT INTO rule_recommendations (
                    org_id, title, recommendation_type, reason, proposed_payload_json, risk_score, status, reviewed_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'auto_enforced', CURRENT_TIMESTAMP)
                """,
                (
                    org_id,
                    f"Auto-banned high-risk IP {ip_addr} ({attack_type})",
                    rec.get("recommendation_type", "block_ip"),
                    rec.get("reason", "Automatically enforced by Auto-Ban High-Risk IPs policy."),
                    json.dumps({"ip": ip_addr, "attack_type": attack_type}),
                    float(threat_result.get("risk_score", 0)),
                ),
            )
        return None

    existing = db.fetchone(
        """
        SELECT id FROM rule_recommendations
        WHERE org_id = ? AND status = 'pending' AND proposed_payload_json LIKE ?
        """,
        (org_id, f'%"ip": "{ip_addr}"%'),
    )
    if existing:
        return None

    title = f"Block high-risk IP {ip_addr} ({attack_type})"
    payload = {"ip": ip_addr, "attack_type": attack_type}
    return db.insert_returning_id(
        """
        INSERT INTO rule_recommendations (
            org_id, title, recommendation_type, reason, proposed_payload_json, risk_score, status
        ) VALUES (?, ?, ?, ?, ?, ?, 'pending')
        """,
        (
            org_id,
            title,
            rec.get("recommendation_type", "block_ip"),
            rec.get("reason", "Repeated high-risk activity detected."),
            json.dumps(payload),
            float(threat_result.get("risk_score", 0)),
        ),
    )


@router.get("")
def list_recommendations(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """List pending and historical security recommendations."""
    with get_db() as db:
        rows = db.fetchall(
            """
            SELECT * FROM rule_recommendations
            WHERE org_id = ?
            ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
            LIMIT 50
            """,
            (current_user["org_id"],),
        )
    for r in rows:
        r["proposed_payload"] = json.loads(r.get("proposed_payload_json") or "{}")
    return {"recommendations": rows}


@router.post("/{rec_id}/decision")
def decide_recommendation(
    rec_id: int,
    payload: RecommendationDecisionRequest,
    current_user: dict[str, Any] = Depends(require_permission("approve_rules")),
) -> dict[str, Any]:
    """Administrator approves or rejects an automated security change before enforcement."""
    org_id = current_user["org_id"]
    with get_db() as db:
        rec = db.fetchone(
            "SELECT * FROM rule_recommendations WHERE id = ? AND org_id = ?",
            (rec_id, org_id),
        )
        if not rec:
            raise HTTPException(status_code=404, detail="Recommendation not found")
        if rec["status"] != "pending":
            raise HTTPException(status_code=400, detail="Recommendation already reviewed")

        new_status = "approved" if payload.decision == "approve" else "rejected"
        if new_status == "approved":
            proposed = json.loads(rec.get("proposed_payload_json") or "{}")
            rec_type = rec["recommendation_type"]
            if rec_type == "block_ip" and proposed.get("ip"):
                cfg = db.fetchone("SELECT ip_blocklist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
                if cfg:
                    blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]")
                    ip_addr = str(proposed["ip"]).strip()
                    if ip_addr not in blocklist:
                        blocklist.append(ip_addr)
                        db.execute(
                            "UPDATE firewall_configs SET ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
                            (json.dumps(blocklist), org_id),
                        )

        db.execute(
            """
            UPDATE rule_recommendations
            SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP
            WHERE id = ? AND org_id = ?
            """,
            (new_status, current_user["id"], rec_id, org_id),
        )
        updated = db.fetchone("SELECT * FROM rule_recommendations WHERE id = ?", (rec_id,))
    updated["proposed_payload"] = json.loads(updated.get("proposed_payload_json") or "{}")  # type: ignore[index]
    return {"recommendation": updated}
