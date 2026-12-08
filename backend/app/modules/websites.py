"""Module C (Frontend) / G (Backend): Website Management CRUD, Protection Toggles & Per-Site Traffic Details."""

from collections import defaultdict
from datetime import datetime, timezone
import json
import time
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, status
import requests

from app.db.database import get_db
from app.modules.auth import get_current_user, require_permission
from app.modules.logging_service import record_security_event
from app.schemas import WebsiteCreateRequest, WebsiteUpdateRequest


router = APIRouter(prefix="/api/websites", tags=["Website Management"])


@router.get("")
def list_websites(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """List protected websites belonging to the user's organization with live traffic counts."""
    with get_db() as db:
        sites = db.fetchall(
            """
            SELECT w.*,
                   COALESCE((SELECT COUNT(*) FROM security_events e WHERE (e.website_id = w.id OR LOWER(e.website_domain) = LOWER(w.domain)) AND e.org_id = w.org_id AND e.action_taken IN ('blocked','rate_limited')), 0) AS blocked_count,
                   COALESCE((SELECT COUNT(*) FROM security_events e WHERE (e.website_id = w.id OR LOWER(e.website_domain) = LOWER(w.domain)) AND e.org_id = w.org_id AND e.action_taken = 'allowed'), 0) AS allowed_count,
                   COALESCE((SELECT COUNT(*) FROM security_events e WHERE (e.website_id = w.id OR LOWER(e.website_domain) = LOWER(w.domain)) AND e.org_id = w.org_id), 0) AS total_events
            FROM websites w
            WHERE w.org_id = ?
            ORDER BY w.id DESC
            """,
            (current_user["org_id"],),
        )
    for site in sites:
        site["protection_enabled"] = bool(site["protection_enabled"])
        site["last_scan"] = json.loads(site.get("last_scan_json") or "{}")
    return {"websites": sites}


@router.post("/{website_id}/scan")
def scan_website_security(
    website_id: int,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Actively scan the website's origin/URL for HTTPS, security headers, and server exposure."""
    org_id = current_user["org_id"]
    with get_db() as db:
        site = db.fetchone(
            "SELECT * FROM websites WHERE id = ? AND org_id = ?",
            (website_id, org_id),
        )
        if not site:
            raise HTTPException(status_code=404, detail="Website not found")

    target_url = str(site["origin_url"] or "").strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{site['domain']}"

    parsed = urlparse(target_url)
    uses_https = parsed.scheme.lower() == "https"
    findings: list[dict[str, str]] = []
    score = 100
    reachable = False
    status_code: int | None = None
    latency_ms: int | None = None
    headers_checked: dict[str, str] = {}

    if not uses_https:
        score -= 15
        findings.append({
            "severity": "medium",
            "title": "Origin is not using HTTPS",
            "detail": "Origin URL uses plain HTTP. Enable HTTPS/TLS on your origin server for end-to-end encryption.",
        })

    started = time.perf_counter()
    try:
        resp = requests.get(target_url, timeout=5, allow_redirects=True, headers={"User-Agent": "SentinelWAF-Scanner/1.0"})
        latency_ms = int((time.perf_counter() - started) * 1000)
        reachable = True
        status_code = resp.status_code
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}

        required_headers = [
            ("strict-transport-security", "Missing HSTS Header", 12, "Add Strict-Transport-Security to force HTTPS in browsers."),
            ("content-security-policy", "Missing Content-Security-Policy (CSP)", 15, "CSP helps stop Cross-Site Scripting (XSS) attacks."),
            ("x-frame-options", "Missing X-Frame-Options", 10, "Prevents clickjacking attacks in hidden iframes."),
            ("x-content-type-options", "Missing X-Content-Type-Options", 8, "Set 'nosniff' to prevent MIME-type sniffing."),
            ("referrer-policy", "Missing Referrer-Policy", 5, "Limits sensitive URL path leakage in Referer headers."),
        ]
        for hdr, title, penalty, detail in required_headers:
            val = resp_headers.get(hdr)
            headers_checked[hdr] = val or "missing"
            if not val:
                score -= penalty
                findings.append({"severity": "medium" if penalty >= 10 else "low", "title": title, "detail": detail})

        if resp_headers.get("x-powered-by"):
            score -= 5
            findings.append({
                "severity": "low",
                "title": "Technology Fingerprint Exposed (X-Powered-By)",
                "detail": f"Server exposes '{resp_headers['x-powered-by']}'. Hiding it reduces reconnaissance info.",
            })
        if resp_headers.get("server"):
            headers_checked["server"] = resp_headers["server"]
    except requests.RequestException as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        score = max(0, score - 35)
        findings.append({
            "severity": "high",
            "title": "Origin Server Unreachable During Scan",
            "detail": f"Could not connect to {target_url}: {str(exc)[:140]}",
        })

    score = max(0, min(100, score))
    scan_result = {
        "target_url": target_url,
        "reachable": reachable,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "uses_https": uses_https,
        "score": score,
        "grade": "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 50 else "D",
        "headers": headers_checked,
        "findings": findings,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }

    with get_db() as db:
        db.execute(
            """
            UPDATE websites
            SET last_scan_score = ?, last_scan_json = ?, last_scanned_at = CURRENT_TIMESTAMP
            WHERE id = ? AND org_id = ?
            """,
            (score, json.dumps(scan_result), website_id, org_id),
        )
        record_security_event(
            db,
            org_id=org_id,
            website_id=website_id,
            website_domain=str(site["domain"]),
            source_ip="127.0.0.1",
            method="SCAN",
            endpoint=parsed.path or "/",
            attack_type="None" if reachable and score >= 70 else "Security Scan Finding",
            risk_level="low" if score >= 70 else "medium",
            risk_score=float(max(5, 100 - score)),
            ml_anomaly_score=0.05,
            matched_rule="SCAN-POSTURE",
            action_taken="allowed" if reachable else "monitored",
            false_positive_mitigated=False,
            raw_snippet=f"Website posture scan ({score}/100) for {target_url}",
        )

    return {"website_id": website_id, "scan": scan_result}


@router.get("/{website_id}/details")
def get_website_details(
    website_id: int,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Return allowed/blocked counts, top attack types, and recent logs for a single website."""
    org_id = current_user["org_id"]
    with get_db() as db:
        site = db.fetchone(
            "SELECT * FROM websites WHERE id = ? AND org_id = ?",
            (website_id, org_id),
        )
        if not site:
            raise HTTPException(status_code=404, detail="Website not found")

        events = db.fetchall(
            """
            SELECT id, website_id, website_domain, source_ip, method, endpoint,
                   attack_type, risk_level, risk_score, ml_anomaly_score,
                   matched_rule, action_taken, false_positive_mitigated,
                   sanitized_snippet, created_at
            FROM security_events
            WHERE org_id = ? AND (website_id = ? OR LOWER(website_domain) = LOWER(?))
            ORDER BY id DESC
            LIMIT 200
            """,
            (org_id, website_id, site["domain"]),
        )

    site["protection_enabled"] = bool(site["protection_enabled"])
    total_requests = len(events)
    allowed_requests = sum(1 for e in events if e["action_taken"] == "allowed")
    blocked_requests = sum(1 for e in events if e["action_taken"] in ("blocked", "rate_limited"))
    monitored_requests = sum(1 for e in events if e["action_taken"] == "monitored")

    attack_counts: dict[str, int] = defaultdict(int)
    for e in events:
        if e["attack_type"] != "None":
            attack_counts[str(e["attack_type"])] += 1
        elif e["action_taken"] == "rate_limited":
            attack_counts["Rate Limit"] += 1

    return {
        "website": site,
        "summary": {
            "total_requests": total_requests,
            "allowed_requests": allowed_requests,
            "blocked_requests": blocked_requests,
            "monitored_requests": monitored_requests,
            "block_rate_percent": round((blocked_requests / total_requests) * 100, 1) if total_requests else 0.0,
        },
        "top_attack_types": [
            {"attack_type": k, "count": v}
            for k, v in sorted(attack_counts.items(), key=lambda x: -x[1])
        ],
        "recent_events": events[:50],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_website(
    payload: WebsiteCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_websites")),
) -> dict[str, Any]:
    """Add a new website and origin server to SentinelWAF protection."""
    domain = payload.domain.strip().lower()
    if domain.startswith(("http://", "https://")):
        domain = urlparse(domain).netloc or domain
    domain = domain.split("/")[0]
    origin_url = payload.origin_url.strip()
    if not (origin_url.startswith("http://") or origin_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="Origin server URL must start with http:// or https://")

    with get_db() as db:
        existing = db.fetchone(
            "SELECT id FROM websites WHERE org_id = ? AND domain = ?",
            (current_user["org_id"], domain),
        )
        if existing:
            raise HTTPException(status_code=409, detail="Website domain already configured")

        site_id = db.insert_returning_id(
            """
            INSERT INTO websites (org_id, name, domain, origin_url, protection_enabled, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                current_user["org_id"],
                payload.name.strip(),
                domain,
                origin_url,
                1 if payload.protection_enabled else 0,
                "active" if payload.protection_enabled else "paused",
            ),
        )
        site = db.fetchone("SELECT * FROM websites WHERE id = ?", (site_id,))
    site["protection_enabled"] = bool(site["protection_enabled"])  # type: ignore[index]
    return {"website": site}


@router.put("/{website_id}")
def update_website(
    website_id: int,
    payload: WebsiteUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_websites")),
) -> dict[str, Any]:
    """Update origin server, status, or enable/disable WAF protection on a website."""
    with get_db() as db:
        site = db.fetchone(
            "SELECT * FROM websites WHERE id = ? AND org_id = ?",
            (website_id, current_user["org_id"]),
        )
        if not site:
            raise HTTPException(status_code=404, detail="Website not found")

        new_name = payload.name.strip() if payload.name is not None else site["name"]
        new_origin = payload.origin_url.strip() if payload.origin_url is not None else site["origin_url"]
        if not (new_origin.startswith("http://") or new_origin.startswith("https://")):
            raise HTTPException(status_code=400, detail="Origin server URL must start with http:// or https://")

        new_prot = (
            (1 if payload.protection_enabled else 0)
            if payload.protection_enabled is not None
            else int(site["protection_enabled"])
        )
        if payload.status is not None:
            new_status = payload.status
        elif payload.protection_enabled is not None:
            new_status = "active" if payload.protection_enabled else "paused"
        else:
            new_status = site["status"]

        db.execute(
            """
            UPDATE websites
            SET name = ?, origin_url = ?, protection_enabled = ?, status = ?
            WHERE id = ? AND org_id = ?
            """,
            (new_name, new_origin, new_prot, new_status, website_id, current_user["org_id"]),
        )
        updated = db.fetchone("SELECT * FROM websites WHERE id = ?", (website_id,))
    updated["protection_enabled"] = bool(updated["protection_enabled"])  # type: ignore[index]
    return {"website": updated}


@router.delete("/{website_id}")
def delete_website(
    website_id: int,
    current_user: dict[str, Any] = Depends(require_permission("manage_websites")),
) -> dict[str, str]:
    """Remove a protected website from SentinelWAF."""
    with get_db() as db:
        site = db.fetchone(
            "SELECT id FROM websites WHERE id = ? AND org_id = ?",
            (website_id, current_user["org_id"]),
        )
        if not site:
            raise HTTPException(status_code=404, detail="Website not found")
        db.execute("DELETE FROM websites WHERE id = ? AND org_id = ?", (website_id, current_user["org_id"]))
    return {"message": "Website removed"}
