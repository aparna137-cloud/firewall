"""WAF Inspection Pipeline & Go Gateway Integration Endpoints."""

import json
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, status

from app.config import get_settings
from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import get_current_user
from app.modules.automated_response import decide_policy_action, maybe_create_recommendation
from app.modules.logging_service import record_security_event
from app.modules.rate_limit import get_rate_limiter
from app.modules.threat_intel import get_threat_detector
from app.modules.waf_engine import evaluate_waf_rules
from app.schemas import AnalyzeRequestPayload, GatewayEventIngestRequest, InspectionRequest


router = APIRouter(prefix="/api", tags=["WAF Engine & Gateway"])


def _verify_gateway_key(x_gateway_key: str | None = Header(default=None)) -> None:
    expected = get_settings().gateway_shared_key
    if not x_gateway_key or x_gateway_key != expected:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid gateway shared key")


@router.post("/waf/inspect")
def inspect_request_pipeline(
    payload: InspectionRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Execute the full SentinelWAF inspection pipeline on a request and log the result."""
    org_id = current_user["org_id"]
    domain = payload.website_domain.strip().lower()

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        site = db.fetchone(
            "SELECT * FROM websites WHERE org_id = ? AND domain = ?",
            (org_id, domain),
        )
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        rules = db.fetchall("SELECT * FROM firewall_rules WHERE org_id = ? AND enabled = 1", (org_id,))

    protection_enabled = bool(site["protection_enabled"]) if site else True
    website_id = int(site["id"]) if site else None

    allowlist = json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []
    blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []
    blocked_ports = [int(p) for p in json.loads(cfg.get("blocked_ports_json") or "[]")] if cfg else []
    limit = int(cfg["rate_limit_requests"]) if cfg else 60
    window = int(cfg["rate_limit_window_seconds"]) if cfg else 60
    block_dur = int(cfg["ip_block_duration_seconds"]) if cfg else 300
    mode = str(cfg["mode"]) if cfg else "blocking"
    ml_sensitivity = float(cfg["ml_sensitivity"]) if cfg else 0.65

    port_blocked = payload.port is not None and int(payload.port) in blocked_ports
    domain_blocked = domain in [b.lower() for b in blocklist]

    limiter = get_rate_limiter()
    rate_result = limiter.check_ip_and_rate(
        org_id=org_id,
        source_ip=payload.source_ip.strip(),
        limit=limit,
        window_seconds=window,
        block_duration_seconds=block_dur,
        allowlist=allowlist,
        blocklist=blocklist,
    )
    if port_blocked or domain_blocked:
        rate_result["allowed"] = False
        rate_result["blocked_permanently"] = True
        rate_result["reason"] = "blocked_port" if port_blocked else "blocked_destination"

    waf_result = evaluate_waf_rules(
        method=payload.method,
        endpoint=payload.endpoint,
        query=payload.query,
        headers=payload.headers,
        body=payload.body,
        rules=rules,
    )

    detector = get_threat_detector()
    threat_result = detector.analyze(
        method=payload.method,
        endpoint=payload.endpoint,
        query=payload.query,
        headers=payload.headers,
        body=payload.body,
        matched_rule_severity=waf_result.highest_severity if waf_result.matched else None,
        rule_hit_count=len(waf_result.matches),
        request_rate_ratio=float(rate_result["rate_ratio"]),
        ml_sensitivity=ml_sensitivity,
    )

    action = decide_policy_action(
        protection_enabled=protection_enabled,
        mode=mode,
        rate_result=rate_result,
        waf_matched=waf_result.matched,
        threat_result=threat_result,
    )

    if port_blocked:
        attack_type = f"Blocked Port ({payload.port})"
    elif domain_blocked:
        attack_type = f"Blocked Domain/IP ({domain})"
    elif rate_result.get("blocked_permanently"):
        attack_type = "Blocked IP"
    elif rate_result.get("rate_limited"):
        attack_type = "Rate Limit"
    elif waf_result.matched:
        attack_type = waf_result.attack_type
    elif threat_result.get("anomalous_behavior"):
        attack_type = "Anomalous Traffic"
    else:
        attack_type = "None"

    snippet = f"{payload.method.upper()} {payload.endpoint}"
    if payload.query:
        snippet += f"?{payload.query}"
    if payload.body:
        snippet += f" {payload.body}"

    with get_db() as db:
        event_id = record_security_event(
            db,
            org_id=org_id,
            website_id=website_id,
            website_domain=domain,
            source_ip=payload.source_ip.strip(),
            method=payload.method,
            endpoint=payload.endpoint,
            attack_type=attack_type,
            risk_level=threat_result["risk_level"],
            risk_score=threat_result["risk_score"],
            ml_anomaly_score=threat_result["ml_anomaly_score"],
            matched_rule=waf_result.primary_rule,
            action_taken=action,
            false_positive_mitigated=threat_result["false_positive_mitigated"],
            headers=payload.headers,
            raw_snippet=snippet,
        )
        rec_id = None
        if cfg and cfg["auto_response_enabled"] and action in ("blocked", "rate_limited", "monitored"):
            rec_id = maybe_create_recommendation(
                db,
                org_id=org_id,
                source_ip=payload.source_ip.strip(),
                attack_type=attack_type,
                threat_result=threat_result,
                auto_ban=bool(cfg.get("auto_ban_high_risk_ips", 0)) and action in ("blocked", "rate_limited"),
            )

    return {
        "event_id": event_id,
        "action_taken": action,
        "firewall_mode": mode,
        "protection_enabled": protection_enabled,
        "attack_type": attack_type,
        "matched_rules": [
            {
                "rule_code": m.rule_code,
                "name": m.rule_name,
                "category": m.category,
                "severity": m.severity,
            }
            for m in waf_result.matches
        ],
        "rate_limit": rate_result,
        "threat_intel": threat_result,
        "recommendation_created_id": rec_id,
    }


@router.post("/threat-intel/analyze", dependencies=[Depends(_verify_gateway_key)])
def gateway_analyze_threat(payload: AnalyzeRequestPayload) -> dict[str, Any]:
    """Called by the Go Coraza WAF Gateway to run ML anomaly scoring and false-positive mitigation."""
    detector = get_threat_detector()
    return detector.analyze(
        method=payload.method,
        endpoint=payload.endpoint,
        query=payload.query,
        headers=payload.headers,
        body=payload.body,
        matched_rule_severity=payload.matched_rule_severity,
        rule_hit_count=payload.rule_hit_count,
        request_rate_ratio=payload.request_rate_ratio,
        ml_sensitivity=payload.ml_sensitivity,
    )


def resolve_gateway_org_id(db: Any, requested_org_id: int) -> int | None:
    """Resolve the organization whose policy the gateway should enforce."""
    if get_settings().deployment_mode == "self-hosted" and requested_org_id == 1:
        latest_wc = db.fetchone(
            "SELECT org_id FROM web_control_policies ORDER BY updated_at DESC, id DESC LIMIT 1"
        )
        if latest_wc:
            return int(latest_wc["org_id"])
    org = db.fetchone("SELECT id FROM organizations WHERE id = ?", (requested_org_id,))
    if not org:
        org = db.fetchone("SELECT id FROM organizations ORDER BY id ASC LIMIT 1")
    return int(org["id"]) if org else None


@router.get("/gateway/config", dependencies=[Depends(_verify_gateway_key)])
def gateway_sync_config(org_id: int = 1) -> dict[str, Any]:
    """Return active websites, firewall mode, IP lists, rate limits, and custom rules for the Go gateway."""
    with get_db() as db:
        resolved_org_id = resolve_gateway_org_id(db, org_id)
        if resolved_org_id is None:
            return {
                "org_id": org_id,
                "mode": "blocking",
                "rate_limit_requests": 60,
                "rate_limit_window_seconds": 60,
                "ip_block_duration_seconds": 300,
                "ip_allowlist": [],
                "ip_blocklist": [],
                "ml_sensitivity": 0.65,
                "websites": [],
                "rules": [],
            }
        ensure_org_defaults(db, resolved_org_id)
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (resolved_org_id,))
        websites = db.fetchall(
            "SELECT id, domain, origin_url, protection_enabled, status FROM websites WHERE org_id = ?",
            (resolved_org_id,),
        )
        rules = db.fetchall("SELECT * FROM firewall_rules WHERE org_id = ? AND enabled = 1", (resolved_org_id,))
        wc = db.fetchone("SELECT * FROM web_control_policies WHERE org_id = ?", (resolved_org_id,))
    return {
        "org_id": resolved_org_id,
        "mode": cfg["mode"] if cfg else "blocking",
        "rate_limit_requests": int(cfg["rate_limit_requests"]) if cfg else 60,
        "rate_limit_window_seconds": int(cfg["rate_limit_window_seconds"]) if cfg else 60,
        "ip_block_duration_seconds": int(cfg["ip_block_duration_seconds"]) if cfg else 300,
        "ip_allowlist": json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else [],
        "ip_blocklist": json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else [],
        "blocked_ports": [int(p) for p in json.loads(cfg.get("blocked_ports_json") or "[]")] if cfg else [],
        "ml_sensitivity": float(cfg["ml_sensitivity"]) if cfg else 0.65,
        "web_control": {
            "url_mode": wc["url_mode"] if wc else "blacklist",
            "url_whitelist": json.loads(wc.get("url_whitelist_json") or "[]") if wc else [],
            "url_blacklist": json.loads(wc.get("url_blacklist_json") or "[]") if wc else [],
            "blocked_categories": json.loads(wc.get("blocked_categories_json") or "[]") if wc else [],
            "blocked_apps": json.loads(wc.get("blocked_apps_json") or "[]") if wc else [],
            "phishing_protection_enabled": bool(wc["phishing_protection_enabled"]) if wc else True,
            "malware_protection_enabled": bool(wc["malware_protection_enabled"]) if wc else True,
            "block_dangerous_downloads": bool(wc["block_dangerous_downloads"]) if wc else True,
            "blocked_extensions": json.loads(wc.get("blocked_extensions_json") or "[]") if wc else [],
            "max_download_mb": int(wc["max_download_mb"]) if wc else 100,
            "limit_streaming": bool(wc["limit_streaming"]) if wc else False,
        },
        "websites": [
            {
                "id": w["id"],
                "domain": w["domain"],
                "origin_url": w["origin_url"],
                "protection_enabled": bool(w["protection_enabled"]),
                "status": w["status"],
            }
            for w in websites
        ],
        "rules": rules,
    }


@router.post("/gateway/events", dependencies=[Depends(_verify_gateway_key)])
def gateway_ingest_event(payload: GatewayEventIngestRequest) -> dict[str, Any]:
    """Ingest a security event from the Go Coraza WAF Gateway with redaction and recommendation queuing."""
    with get_db() as db:
        org = db.fetchone("SELECT id FROM organizations WHERE id = ?", (payload.org_id,))
        if not org:
            org = db.fetchone("SELECT id FROM organizations ORDER BY id ASC LIMIT 1")
        if not org:
            return {"event_id": None, "recommendation_created_id": None}
        resolved_org_id = int(org["id"])
        site = db.fetchone(
            "SELECT id FROM websites WHERE org_id = ? AND domain = ?",
            (resolved_org_id, payload.website_domain.lower()),
        )
        event_id = record_security_event(
            db,
            org_id=resolved_org_id,
            website_id=int(site["id"]) if site else None,
            website_domain=payload.website_domain.lower(),
            source_ip=payload.source_ip,
            method=payload.method,
            endpoint=payload.endpoint,
            attack_type=payload.attack_type,
            risk_level=payload.risk_level,
            risk_score=payload.risk_score,
            ml_anomaly_score=payload.ml_anomaly_score,
            matched_rule=payload.matched_rule,
            action_taken=payload.action_taken,
            false_positive_mitigated=payload.false_positive_mitigated,
            headers=payload.headers,
            raw_snippet=payload.snippet,
        )
        rec_id = None
        if payload.risk_score >= 85:
            cfg = db.fetchone(
                "SELECT mode, auto_response_enabled, auto_ban_high_risk_ips FROM firewall_configs WHERE org_id = ?",
                (resolved_org_id,),
            )
            if not cfg or cfg.get("auto_response_enabled", 1):
                rec_id = maybe_create_recommendation(
                    db,
                    org_id=resolved_org_id,
                    source_ip=payload.source_ip,
                    attack_type=payload.attack_type,
                    threat_result={
                        "risk_score": payload.risk_score,
                        "recommendation": {
                            "recommendation_type": "block_ip",
                            "reason": f"Gateway detected high-risk {payload.attack_type} ({payload.matched_rule}).",
                        },
                    },
                    auto_ban=bool(cfg and cfg.get("auto_ban_high_risk_ips", 0))
                    and payload.action_taken in ("blocked", "rate_limited"),
                )
    return {"event_id": event_id, "recommendation_created_id": rec_id}
