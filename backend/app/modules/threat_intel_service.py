"""Enterprise Threat Intelligence, IP/Domain Reputation & Blocklist Governance (Phase 5)."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
import requests

from app.core.rbac import record_audit_log
from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import require_permission


router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence"])


class IpListActionRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=120)
    reason: str = Field(..., min_length=3, max_length=300)
    confirm: bool = Field(default=False)


class ProviderConfigRequest(BaseModel):
    enabled: bool
    api_key: str = Field(default="", max_length=300)


class ThreatIntelProvider:
    """Base interface for pluggable Threat Intelligence providers."""

    key = "base"
    display_name = "Base Provider"

    def lookup_ip(self, ip: str, api_key: str = "") -> dict[str, Any]:
        raise NotImplementedError


class AbuseIPDBProvider(ThreatIntelProvider):
    key = "abuseipdb"
    display_name = "AbuseIPDB External Reputation API"

    def lookup_ip(self, ip: str, api_key: str = "") -> dict[str, Any]:
        key = api_key.strip() or os.getenv("ABUSEIPDB_API_KEY", "").strip()
        if not key:
            return {"configured": False, "provider": self.display_name, "reputation": "Unknown", "confidence": 0.0, "detail": "Not Configured (missing API key)"}
        try:
            res = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                timeout=4,
            )
            if res.status_code != 200:
                return {"configured": True, "provider": self.display_name, "reputation": "Unknown", "confidence": 0.0, "detail": f"HTTP {res.status_code}"}
            data = res.json().get("data") or {}
            score = float(data.get("abuseConfidenceScore") or 0.0) / 100.0
            rep = "Malicious" if score >= 0.75 else "Suspicious" if score >= 0.25 else "Benign"
            return {
                "configured": True,
                "provider": self.display_name,
                "reputation": rep,
                "confidence": round(score, 2),
                "detail": f"Reports: {data.get('totalReports', 0)} · Country: {data.get('countryCode') or 'Unknown'} · ISP: {data.get('isp') or 'Unknown'}",
            }
        except Exception as exc:
            return {"configured": True, "provider": self.display_name, "reputation": "Unknown", "confidence": 0.0, "detail": str(exc)[:140]}


class VirusTotalProvider(ThreatIntelProvider):
    key = "virustotal"
    display_name = "VirusTotal IP/Domain Intelligence"

    def lookup_ip(self, ip: str, api_key: str = "") -> dict[str, Any]:
        key = api_key.strip() or os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        if not key:
            return {"configured": False, "provider": self.display_name, "reputation": "Unknown", "confidence": 0.0, "detail": "Not Configured (missing API key)"}
        try:
            res = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": key},
                timeout=4,
            )
            if res.status_code != 200:
                return {"configured": True, "provider": self.display_name, "reputation": "Unknown", "confidence": 0.0, "detail": f"HTTP {res.status_code}"}
            stats = ((res.json().get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
            mal = int(stats.get("malicious") or 0)
            susp = int(stats.get("suspicious") or 0)
            total = max(1, sum(int(v or 0) for v in stats.values()))
            rep = "Malicious" if mal >= 3 else "Suspicious" if (mal + susp) >= 1 else "Benign"
            return {
                "configured": True,
                "provider": self.display_name,
                "reputation": rep,
                "confidence": round(min(0.99, (mal + susp * 0.5) / min(total, 15)), 2),
                "detail": f"Engines malicious={mal}, suspicious={susp}, harmless={stats.get('harmless', 0)}",
            }
        except Exception as exc:
            return {"configured": True, "provider": self.display_name, "reputation": "Unknown", "confidence": 0.0, "detail": str(exc)[:140]}


EXTERNAL_PROVIDERS: dict[str, ThreatIntelProvider] = {
    "abuseipdb": AbuseIPDBProvider(),
    "virustotal": VirusTotalProvider(),
}


def _is_infrastructure_or_private(ip: str) -> bool:
    clean = ip.strip()
    if clean in ("localhost", "*"):
        return True
    try:
        addr = ipaddress.ip_address(clean)
        return addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast
    except ValueError:
        return False


def _validate_ip(raw_ip: str) -> str:
    clean = raw_ip.strip()
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {raw_ip}") from exc


@router.get("")
def get_threat_intel_overview(
    search: str = Query(default=""),
    reputation: str = Query(default="all"),
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Build evidence-backed IP & Domain Threat Intelligence inventory for the caller's organization."""
    org_id = current_user["org_id"]
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        org_row = db.fetchone("SELECT id, name FROM organizations WHERE id = ?", (org_id,))
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        wc = db.fetchone("SELECT url_blacklist_json FROM web_control_policies WHERE org_id = ?", (org_id,))
        # Note: web_control_policies uses url_blacklist_json
        events = db.fetchall(
            """
            SELECT id, source_ip, destination_ip, website_domain, attack_type,
                   risk_level, risk_score, matched_rule, action_taken,
                   detection_status, enforcement_status, created_at
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 2000
            """,
            (org_id,),
        )
        intel_entries = db.fetchall(
            "SELECT * FROM threat_intel_entries WHERE org_id = ? ORDER BY id DESC",
            (org_id,),
        )
        providers = db.fetchall(
            "SELECT id, provider_key, display_name, enabled, api_configured, last_sync_at, updated_at FROM threat_intel_providers WHERE org_id = ? ORDER BY id ASC",
            (org_id,),
        )

    org_name = str(org_row["name"]) if org_row else f"Org {org_id}"
    allowlist = json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []
    blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []
    allow_set = {ip.strip() for ip in allowlist if ip.strip()}
    block_set = {ip.strip() for ip in blocklist if ip.strip()}
    saved_map = {str(r["indicator"]): r for r in intel_entries}

    ip_stats: dict[str, dict[str, Any]] = {}

    def _ensure_ip(ip: str, ts: str) -> dict[str, Any]:
        return ip_stats.setdefault(
            ip,
            {
                "indicator": ip,
                "indicator_type": "ip",
                "organization_name": org_name,
                "is_private": _is_infrastructure_or_private(ip),
                "total_events": 0,
                "confirmed_attacks": 0,
                "suspicious_events": 0,
                "blocked_events": 0,
                "attack_types": set(),
                "related_event_ids": [],
                "first_seen": ts,
                "last_seen": ts,
            },
        )

    domain_stats: dict[str, dict[str, Any]] = {}
    for ev in events:
        ts = str(ev.get("created_at") or "")
        src = str(ev.get("source_ip") or "").strip()
        dst = str(ev.get("destination_ip") or "").strip()
        dom = str(ev.get("website_domain") or "").strip()
        at = str(ev.get("attack_type") or "None")
        lvl = str(ev.get("risk_level") or "").upper()
        det = str(ev.get("detection_status") or "")
        enf = str(ev.get("enforcement_status") or "")

        for role_ip in [src, dst]:
            if not role_ip:
                continue
            try:
                ipaddress.ip_address(role_ip)
            except ValueError:
                continue
            rec = _ensure_ip(role_ip, ts)
            rec["total_events"] += 1
            if ts < rec["first_seen"]:
                rec["first_seen"] = ts
            if ts > rec["last_seen"]:
                rec["last_seen"] = ts
            if len(rec["related_event_ids"]) < 20:
                rec["related_event_ids"].append(ev["id"])
            if role_ip == src and at != "None":
                rec["attack_types"].add(at)
                if det == "Confirmed Attack" or (ev.get("action_taken") == "blocked" and lvl == "CRITICAL"):
                    rec["confirmed_attacks"] += 1
                elif det in ("Suspicious Activity", "Potential Attack", "Blocked Policy Connection"):
                    rec["suspicious_events"] += 1
            if enf in ("Blocked", "Dropped", "Connection Refused"):
                rec["blocked_events"] += 1

        if dom and not dom.startswith(("system:", "host:")) and (at != "None" or enf in ("Blocked", "Dropped", "Connection Refused")):
            d_rec = domain_stats.setdefault(
                dom,
                {
                    "domain": dom,
                    "reputation": "Suspicious" if at != "None" else "Policy Blocked",
                    "confidence": 0.7 if at != "None" else 0.5,
                    "provider": "WAF & Web Control Telemetry",
                    "event_count": 0,
                    "first_seen": ts,
                    "last_seen": ts,
                },
            )
            d_rec["event_count"] += 1
            if ts < d_rec["first_seen"]:
                d_rec["first_seen"] = ts
            if ts > d_rec["last_seen"]:
                d_rec["last_seen"] = ts

    for ip in block_set | allow_set:
        _ensure_ip(ip, now_iso)

    indicators_out: list[dict[str, Any]] = []
    q = search.strip().lower()
    for ip, st in ip_stats.items():
        saved = saved_map.get(ip)
        is_allow = ip in allow_set
        is_block = ip in block_set

        # Never label an IP malicious solely because it appeared in a connection record!
        if is_allow:
            rep = "Allowlisted"
            conf = 0.95
            reason = (saved or {}).get("reason") or "Explicitly allowlisted by organization administrator."
            prov = "Organization Allowlist Policy"
        elif is_block:
            rep = "Blocklisted"
            conf = max(0.75, float((saved or {}).get("confidence") or 0.8))
            reason = (saved or {}).get("reason") or "Added to organization IP blocklist."
            prov = (saved or {}).get("provider") or "Organization Blocklist Policy"
        elif saved and saved.get("reputation") in ("Malicious", "Suspicious", "Benign"):
            rep = str(saved["reputation"])
            conf = float(saved.get("confidence") or 0.7)
            reason = str(saved.get("reason") or "External provider lookup")
            prov = str(saved.get("provider") or "Threat Intel Provider")
        elif st["confirmed_attacks"] >= 2 or (st["confirmed_attacks"] >= 1 and not st["is_private"]):
            rep = "Malicious"
            conf = round(min(0.95, 0.7 + st["confirmed_attacks"] * 0.08), 2)
            reason = f"Confirmed attack evidence ({', '.join(sorted(st['attack_types'])[:3])})."
            prov = "SentinelWAF Local Evidence"
        elif st["suspicious_events"] >= 1:
            rep = "Suspicious"
            conf = round(min(0.75, 0.45 + st["suspicious_events"] * 0.05), 2)
            reason = f"Observed suspicious/policy activity ({st['suspicious_events']} event(s)); requires verification before blocking."
            prov = "SentinelWAF Local Evidence"
        else:
            rep = "Neutral / Observed"
            conf = 0.1
            reason = "Appeared only in routine network/connection records; no malicious evidence."
            prov = "SentinelWAF Local Evidence"

        if q and q not in ip.lower() and q not in reason.lower():
            continue
        if reputation != "all" and rep.lower() != reputation.lower():
            continue

        indicators_out.append({
            "indicator": ip,
            "organization_name": org_name,
            "reputation": rep,
            "confidence": conf,
            "provider": prov,
            "reason": reason,
            "is_allowlisted": is_allow,
            "is_blocklisted": is_block,
            "is_private": st["is_private"],
            "total_events": st["total_events"],
            "confirmed_attacks": st["confirmed_attacks"],
            "suspicious_events": st["suspicious_events"],
            "blocked_events": st["blocked_events"],
            "attack_types": sorted(st["attack_types"]),
            "related_event_ids": st["related_event_ids"],
            "first_seen": st["first_seen"],
            "last_seen": st["last_seen"],
            "retrieved_at": str((saved or {}).get("retrieved_at") or now_iso),
        })

    indicators_out.sort(key=lambda x: (not x["is_blocklisted"], -x["confirmed_attacks"], -x["suspicious_events"], -x["total_events"]))

    return {
        "organization_name": org_name,
        "indicators": indicators_out[:200],
        "suspicious_domains": sorted(domain_stats.values(), key=lambda d: -d["event_count"])[:50],
        "blocklist": [
            {
                "ip": ip,
                "organization_name": org_name,
                "reason": (saved_map.get(ip) or {}).get("reason") or "Administrator policy blocklist entry",
                "provider": (saved_map.get(ip) or {}).get("provider") or "Organization Policy",
                "added_at": (saved_map.get(ip) or {}).get("retrieved_at") or "",
            }
            for ip in blocklist
        ],
        "allowlist": [
            {
                "ip": ip,
                "organization_name": org_name,
                "reason": (saved_map.get(ip) or {}).get("reason") or "Administrator trusted allowlist entry",
            }
            for ip in allowlist
        ],
        "providers": [
            {
                **p,
                "enabled": bool(p["enabled"]),
                "api_configured": bool(p["api_configured"]),
            }
            for p in providers
        ],
    }


@router.post("/lookup/{indicator}")
def lookup_indicator(
    indicator: str,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Query enabled external Threat Intelligence providers cleanly for an IP."""
    ip = _validate_ip(indicator)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        providers = db.fetchall(
            "SELECT * FROM threat_intel_providers WHERE org_id = ? AND provider_key != 'local_evidence'",
            (org_id,),
        )
        results = []
        for p in providers:
            impl = EXTERNAL_PROVIDERS.get(str(p["provider_key"]))
            if not impl:
                continue
            cfg = json.loads(p.get("config_json") or "{}")
            if not p["enabled"]:
                results.append({"provider": p["display_name"], "configured": bool(p["api_configured"]), "reputation": "Unknown", "confidence": 0.0, "detail": "Provider disabled in settings"})
                continue
            out = impl.lookup_ip(ip, api_key=str(cfg.get("api_key") or ""))
            results.append(out)
            if out.get("configured") and out.get("reputation") in ("Malicious", "Suspicious", "Benign"):
                db.execute(
                    """
                    INSERT INTO threat_intel_entries (org_id, indicator, indicator_type, reputation, confidence, provider, reason, evidence_json)
                    VALUES (?, ?, 'ip', ?, ?, ?, ?, ?)
                    """,
                    (org_id, ip, out["reputation"], out["confidence"], out["provider"], out["detail"], json.dumps(out)),
                )
    return {"ip": ip, "provider_results": results}


@router.post("/providers/{provider_key}")
def configure_provider(
    provider_key: str,
    payload: ProviderConfigRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        row = db.fetchone(
            "SELECT * FROM threat_intel_providers WHERE org_id = ? AND provider_key = ?",
            (org_id, provider_key),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Provider not found")
        existing_cfg = json.loads(row.get("config_json") or "{}")
        new_key = payload.api_key.strip() or existing_cfg.get("api_key", "")
        has_key = bool(new_key) or provider_key == "local_evidence"
        db.execute(
            """
            UPDATE threat_intel_providers
            SET enabled = ?, api_configured = ?, config_json = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (1 if payload.enabled else 0, 1 if has_key else 0, json.dumps({"api_key": new_key}), row["id"]),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="threat_intel_provider_updated",
            resource_type="threat_intel",
            resource_id=provider_key,
            details={"enabled": payload.enabled, "api_configured": has_key},
        )
    return {"provider_key": provider_key, "enabled": payload.enabled, "api_configured": has_key}


@router.post("/blocklist")
def add_ip_to_blocklist(
    payload: IpListActionRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit administrator confirmation (confirm=true) is required before blocking an IP.")
    ip = _validate_ip(payload.ip)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT ip_blocklist_json, ip_allowlist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
        allowlist = json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []
        blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []
        if ip in allowlist:
            raise HTTPException(status_code=400, detail=f"{ip} is currently in the organization allowlist. Remove it from allowlist before blocking.")
        if ip not in blocklist:
            blocklist.append(ip)
            db.execute("UPDATE firewall_configs SET ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?", (json.dumps(blocklist), org_id))
        db.execute(
            """
            INSERT INTO threat_intel_entries (org_id, indicator, indicator_type, reputation, confidence, provider, reason)
            VALUES (?, ?, 'ip', 'Blocklisted', 0.9, 'Administrator Blocklist', ?)
            """,
            (org_id, ip, payload.reason.strip()),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="blocklist_added",
            resource_type="firewall_policy",
            resource_id=ip,
            details={"reason": payload.reason.strip()},
        )
    return {"ip": ip, "blocklist": blocklist}


@router.delete("/blocklist/{ip_addr}")
def remove_ip_from_blocklist(
    ip_addr: str,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    ip = _validate_ip(ip_addr)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT ip_blocklist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
        blocklist = [x for x in (json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []) if x != ip]
        db.execute("UPDATE firewall_configs SET ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?", (json.dumps(blocklist), org_id))
        db.execute("DELETE FROM threat_intel_entries WHERE org_id = ? AND indicator = ? AND reputation = 'Blocklisted'", (org_id, ip))
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="blocklist_removed",
            resource_type="firewall_policy",
            resource_id=ip,
            details={},
        )
    return {"ip": ip, "blocklist": blocklist}


@router.post("/allowlist")
def add_ip_to_allowlist(
    payload: IpListActionRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation is required before modifying the allowlist.")
    ip = _validate_ip(payload.ip)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT ip_allowlist_json, ip_blocklist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
        allowlist = json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []
        blocklist = [x for x in (json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []) if x != ip]
        if ip not in allowlist:
            allowlist.append(ip)
        db.execute(
            "UPDATE firewall_configs SET ip_allowlist_json = ?, ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (json.dumps(allowlist), json.dumps(blocklist), org_id),
        )
        db.execute(
            """
            INSERT INTO threat_intel_entries (org_id, indicator, indicator_type, reputation, confidence, provider, reason)
            VALUES (?, ?, 'ip', 'Allowlisted', 0.95, 'Administrator Allowlist', ?)
            """,
            (org_id, ip, payload.reason.strip()),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="allowlist_added",
            resource_type="firewall_policy",
            resource_id=ip,
            details={"reason": payload.reason.strip()},
        )
    return {"ip": ip, "allowlist": allowlist, "blocklist": blocklist}


@router.delete("/allowlist/{ip_addr}")
def remove_ip_from_allowlist(
    ip_addr: str,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    ip = _validate_ip(ip_addr)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT ip_allowlist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
        allowlist = [x for x in (json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []) if x != ip]
        db.execute("UPDATE firewall_configs SET ip_allowlist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?", (json.dumps(allowlist), org_id))
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="allowlist_removed",
            resource_type="firewall_policy",
            resource_id=ip,
            details={},
        )
    return {"ip": ip, "allowlist": allowlist}
