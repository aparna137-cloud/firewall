"""Module B (Dashboard) & E (Reports): Dashboard Overview and Daily/Weekly/Monthly Security Reports."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query

from app.config import get_settings
from app.db.database import get_db
from app.modules.auth import get_current_user


router = APIRouter(prefix="/api", tags=["Dashboard & Security Reports"])


def _parse_ts(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    s = str(raw or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(s[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


@router.get("/dashboard/summary")
def get_dashboard_summary(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return overall security KPIs, recent alerts, and activity timeline for the Main Dashboard."""
    org_id = current_user["org_id"]
    settings = get_settings()

    with get_db() as db:
        websites = db.fetchall("SELECT * FROM websites WHERE org_id = ?", (org_id,))
        events = db.fetchall(
            """
            SELECT id, website_domain, source_ip, method, endpoint, attack_type,
                   risk_level, risk_score, ml_anomaly_score, matched_rule,
                   action_taken, false_positive_mitigated, created_at
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 500
            """,
            (org_id,),
        )
        cfg = db.fetchone("SELECT mode, ml_sensitivity FROM firewall_configs WHERE org_id = ?", (org_id,))
        pending_recs = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM rule_recommendations WHERE org_id = ? AND status = 'pending'",
            (org_id,),
        )

    total_websites = len(websites)
    protected_websites = sum(1 for w in websites if w["protection_enabled"])
    blocked_requests = sum(1 for e in events if e["action_taken"] in ("blocked", "rate_limited"))
    allowed_requests = sum(1 for e in events if e["action_taken"] == "allowed")
    monitored_requests = sum(1 for e in events if e["action_taken"] == "monitored")
    total_attacks = sum(1 for e in events if e["attack_type"] != "None" or e["action_taken"] != "allowed")

    recent_alerts = [e for e in events if e["attack_type"] != "None" or e["action_taken"] != "allowed"][:8]

    by_type: dict[str, int] = defaultdict(int)
    for e in events:
        if e["attack_type"] != "None":
            by_type[str(e["attack_type"])] += 1
        elif e["action_taken"] == "rate_limited":
            by_type["Rate Limit"] += 1

    buckets: dict[str, dict[str, int]] = {}
    today = datetime.now(timezone.utc).date()
    for offset in range(6, -1, -1):
        d = (today - timedelta(days=offset)).isoformat()
        buckets[d] = {"label": d[5:], "allowed": 0, "blocked": 0, "attacks": 0}

    for e in events:
        dt = _parse_ts(e.get("created_at")).date().isoformat()
        if dt in buckets:
            if e["action_taken"] == "allowed":
                buckets[dt]["allowed"] += 1
            elif e["action_taken"] in ("blocked", "rate_limited"):
                buckets[dt]["blocked"] += 1
            if e["attack_type"] != "None" or e["action_taken"] != "allowed":
                buckets[dt]["attacks"] += 1

    return {
        "kpis": {
            "total_websites": total_websites,
            "protected_websites": protected_websites,
            "total_attacks_detected": total_attacks,
            "blocked_requests": blocked_requests,
            "allowed_requests": allowed_requests,
            "monitored_requests": monitored_requests,
            "pending_recommendations": int(pending_recs["cnt"]) if pending_recs else 0,
        },
        "firewall_mode": cfg["mode"] if cfg else "blocking",
        "deployment_mode": settings.deployment_mode,
        "recent_alerts": recent_alerts,
        "attack_breakdown": [{"type": k, "count": v} for k, v in sorted(by_type.items(), key=lambda x: -x[1])],
        "activity_series": list(buckets.values()),
    }


@router.get("/reports")
def get_security_reports(
    period: str = Query(default="daily", pattern="^(daily|weekly|monthly)$"),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Generate daily, weekly, or monthly attack statistics and blocked traffic reports."""
    org_id = current_user["org_id"]
    days = {"daily": 1, "weekly": 7, "monthly": 30}[period]
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    with get_db() as db:
        events = db.fetchall(
            """
            SELECT id, website_domain, source_ip, method, endpoint, attack_type,
                   risk_level, risk_score, matched_rule, action_taken,
                   false_positive_mitigated, created_at
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            """,
            (org_id,),
        )

    filtered = [e for e in events if _parse_ts(e.get("created_at")) >= cutoff]
    total_requests = len(filtered)
    blocked = [e for e in filtered if e["action_taken"] in ("blocked", "rate_limited")]
    allowed = [e for e in filtered if e["action_taken"] == "allowed"]
    monitored = [e for e in filtered if e["action_taken"] == "monitored"]
    fp_mitigated = sum(1 for e in filtered if e["false_positive_mitigated"])

    attack_counts: dict[str, int] = defaultdict(int)
    ip_counts: dict[str, int] = defaultdict(int)
    site_counts: dict[str, int] = defaultdict(int)
    risk_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for e in filtered:
        rk = str(e.get("risk_level", "low")).lower()
        risk_counts[rk] = risk_counts.get(rk, 0) + 1
        if e["attack_type"] != "None" or e["action_taken"] != "allowed":
            atype = e["attack_type"] if e["attack_type"] != "None" else "Rate Limit"
            attack_counts[str(atype)] += 1
            ip_counts[str(e["source_ip"])] += 1
            site_counts[str(e["website_domain"] or "unknown")] += 1

    timeline_buckets: dict[str, dict[str, Any]] = {}
    if period == "daily":
        now = datetime.now(timezone.utc)
        for h in range(23, -1, -1):
            slot = (now - timedelta(hours=h)).strftime("%H:00")
            timeline_buckets[slot] = {"label": slot, "blocked": 0, "allowed": 0}
        for e in filtered:
            slot = _parse_ts(e.get("created_at")).strftime("%H:00")
            if slot in timeline_buckets:
                if e["action_taken"] in ("blocked", "rate_limited"):
                    timeline_buckets[slot]["blocked"] += 1
                else:
                    timeline_buckets[slot]["allowed"] += 1
    else:
        today = datetime.now(timezone.utc).date()
        for offset in range(days - 1, -1, -1):
            d = (today - timedelta(days=offset)).isoformat()
            timeline_buckets[d] = {"label": d[5:], "blocked": 0, "allowed": 0}
        for e in filtered:
            d = _parse_ts(e.get("created_at")).date().isoformat()
            if d in timeline_buckets:
                if e["action_taken"] in ("blocked", "rate_limited"):
                    timeline_buckets[d]["blocked"] += 1
                else:
                    timeline_buckets[d]["allowed"] += 1

    return {
        "period": period,
        "window_days": days,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_requests": total_requests,
            "blocked_requests": len(blocked),
            "allowed_requests": len(allowed),
            "monitored_requests": len(monitored),
            "false_positives_mitigated": fp_mitigated,
            "block_rate_percent": round((len(blocked) / total_requests) * 100, 1) if total_requests else 0.0,
        },
        "attack_statistics": [
            {"attack_type": k, "count": v}
            for k, v in sorted(attack_counts.items(), key=lambda x: -x[1])
        ],
        "top_attacker_ips": [
            {"source_ip": k, "count": v}
            for k, v in sorted(ip_counts.items(), key=lambda x: -x[1])[:10]
        ],
        "affected_websites": [
            {"website_domain": k, "count": v}
            for k, v in sorted(site_counts.items(), key=lambda x: -x[1])
        ],
        "risk_distribution": risk_counts,
        "timeline": list(timeline_buckets.values()),
        "blocked_traffic": blocked[:50],
    }
