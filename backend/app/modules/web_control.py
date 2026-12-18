"""Web Filtering, Category Filtering, App Control, Access Control, HTTPS/Malware/Phishing Protection, and Bandwidth Management."""

from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends

from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import get_current_user, require_permission
from app.modules.logging_service import record_security_event
from app.schemas import (
    MalwareFileScanRequest,
    WebControlPolicyUpdateRequest,
    WebFilterCheckRequest,
)


router = APIRouter(prefix="/api/webfilter", tags=["Web Filtering & Access Control"])

IST = timezone(timedelta(hours=5, minutes=30))

WEBSITE_CATEGORIES = [
    {"id": "social_media", "label": "Social Media", "domains": ["facebook.com", "fb.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "threads.net", "twitter.com", "x.com", "t.co", "twimg.com", "tiktok.com", "reddit.com", "redd.it", "snapchat.com", "linkedin.com"]},
    {"id": "gaming", "label": "Gaming", "domains": ["crazygames.com", "roblox.com", "steampowered.com", "epicgames.com", "twitch.tv", "poki.com", "miniclip.com", "chess.com", "friv.com", "y8.com", "kongregate.com", "coolmathgames.com"]},
    {"id": "adult", "label": "Adult Content", "domains": ["pornhub.com", "xvideos.com", "xnxx.com", "onlyfans.com", "xxx"]},
    {"id": "gambling", "label": "Gambling", "domains": ["bet365.com", "draftkings.com", "pokerstars.com", "1xbet.com", "stake.com", "casino"]},
    {"id": "streaming", "label": "Streaming Platforms", "domains": ["youtube.com", "youtu.be", "netflix.com", "primevideo.com", "hotstar.com", "spotify.com", "twitch.tv"]},
    {"id": "education", "label": "Educational Websites", "domains": ["wikipedia.org", "khanacademy.org", "coursera.org", "edx.org", "mit.edu", "stackoverflow.com", "docs.python.org"]},
    {"id": "shopping", "label": "Shopping Websites", "domains": ["amazon.com", "amazon.in", "flipkart.com", "ebay.com", "walmart.com", "myntra.com"]},
    {"id": "malware_phishing", "label": "Malware & Phishing Websites", "domains": ["malware-c2.example", "phish-login.test", "evil-download.test", "fake-bank-verify.com"]},
]

WEB_APPLICATIONS = [
    {"id": "youtube", "label": "YouTube", "domains": ["youtube.com", "youtu.be", "googlevideo.com"]},
    {"id": "facebook", "label": "Facebook", "domains": ["facebook.com", "fb.com", "fbcdn.net"]},
    {"id": "instagram", "label": "Instagram", "domains": ["instagram.com", "cdninstagram.com"]},
    {"id": "telegram", "label": "Telegram", "domains": ["telegram.org", "web.telegram.org", "t.me"]},
    {"id": "online_gaming", "label": "Online Gaming", "domains": ["crazygames.com", "poki.com", "roblox.com", "steampowered.com", "epicgames.com", "fortnite.com", "leagueoflegends.com"]},
    {"id": "cloud_storage", "label": "Cloud Storage", "domains": ["drive.google.com", "dropbox.com", "onedrive.live.com", "mega.nz", "box.com"]},
    {"id": "remote_access", "label": "Remote-Access Apps", "domains": ["anydesk.com", "teamviewer.com", "remotedesktop.google.com", "ultraviewer.net"]},
]

PHISHING_LOOKALIKE_RE = re.compile(
    r"(?i)(paypa1|g00gle|micros0ft|faceb00k|amaz0n|app1e|secure-login|verify-account|wallet-restore|update-kyc|signin-confirm|^xn--)"
)
MALWARE_SCRIPT_RE = re.compile(
    r"(?i)(X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*|powershell\s+-enc|eval\(atob\(|document\.write\(unescape\(|wscript\.shell|cmd\.exe\s+/c|wget\s+http.*\|\s*sh)"
)


def _serialize_policy(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "url_mode": row["url_mode"],
        "url_whitelist": json.loads(row.get("url_whitelist_json") or "[]"),
        "url_blacklist": json.loads(row.get("url_blacklist_json") or "[]"),
        "blocked_categories": json.loads(row.get("blocked_categories_json") or "[]"),
        "blocked_apps": json.loads(row.get("blocked_apps_json") or "[]"),
        "https_inspection_enabled": bool(row["https_inspection_enabled"]),
        "https_legal_consent": bool(row["https_legal_consent"]),
        "malware_protection_enabled": bool(row["malware_protection_enabled"]),
        "block_dangerous_downloads": bool(row["block_dangerous_downloads"]),
        "blocked_extensions": json.loads(row.get("blocked_extensions_json") or "[]"),
        "phishing_protection_enabled": bool(row["phishing_protection_enabled"]),
        "access_rules": json.loads(row.get("access_rules_json") or "[]"),
        "bandwidth_limit_mbps": int(row["bandwidth_limit_mbps"]),
        "max_download_mb": int(row["max_download_mb"]),
        "limit_streaming": bool(row["limit_streaming"]),
        "priority_domains": json.loads(row.get("priority_domains_json") or "[]"),
        "updated_at": str(row["updated_at"]),
    }


def _host_matches(host: str, pattern: str) -> bool:
    p = pattern.strip().lower()
    if not p:
        return False
    if p.startswith(("http://", "https://")):
        p = urlparse(p).hostname or ""
    else:
        p = urlparse(f"//{p.split('/', 1)[0]}").hostname or ""
    host = host.strip().lower().rstrip(".")
    p = p.rstrip(".")
    if not p:
        return False
    return host == p or host.endswith(f".{p}")


def _url_pattern_matches(host: str, full_url: str, pattern: str) -> bool:
    entry = pattern.strip()
    if not entry:
        return False
    if not entry.lower().startswith(("http://", "https://")):
        return _host_matches(host, entry)

    pattern_url = urlparse(entry)
    if not pattern_url.hostname or not _host_matches(host, pattern_url.hostname):
        return False

    request_url = urlparse(full_url)
    pattern_path = pattern_url.path or "/"
    request_path = request_url.path or "/"
    return (
        request_path == pattern_path
        or pattern_path.endswith("/") and request_path.startswith(pattern_path)
        or request_path.startswith(pattern_path.rstrip("/") + "/")
    )


def _in_time_window(now_hhmm: str, start: str, end: str) -> bool:
    if start <= end:
        return start <= now_hhmm <= end
    return now_hhmm >= start or now_hhmm <= end


def detect_categories(host: str, full_url: str) -> list[str]:
    matched: list[str] = []
    for cat in WEBSITE_CATEGORIES:
        if any(_host_matches(host, d) for d in cat["domains"]):
            matched.append(cat["id"])
    return matched


def detect_app(host: str) -> str | None:
    for app in WEB_APPLICATIONS:
        if any(_host_matches(host, d) for d in app["domains"]):
            return app["id"]
    return None


def detect_phishing(host: str, full_url: str) -> str | None:
    if PHISHING_LOOKALIKE_RE.search(host) or PHISHING_LOOKALIKE_RE.search(full_url):
        return "Suspicious lookalike / credential-harvesting URL pattern detected"
    if host.count("-") >= 3 and any(k in host for k in ("login", "verify", "secure", "bank", "account")):
        return "High-risk multi-hyphen phishing domain structure"
    return None


def scan_download_payload(
    *,
    filename: str,
    content_sample: str,
    blocked_extensions: list[str],
    block_dangerous_downloads: bool,
) -> dict[str, Any]:
    fname = filename.strip().lower()
    ext_match = next((ext for ext in blocked_extensions if fname.endswith(ext.lower())), None)
    script_match = MALWARE_SCRIPT_RE.search(content_sample or "")

    threats: list[str] = []
    if block_dangerous_downloads and ext_match:
        threats.append(f"Blocked dangerous file extension '{ext_match}' (drive-by download prevention)")
    if script_match:
        threats.append("Detected malicious script or test virus signature inside file content")

    return {
        "filename": filename,
        "safe": len(threats) == 0,
        "action": "blocked" if threats else "allowed",
        "threats": threats,
    }


def evaluate_web_control(
    *,
    policy: dict[str, Any],
    url: str,
    user_role: str = "employee",
    user_email: str = "",
    download_filename: str = "",
    download_size_mb: float = 0.0,
    current_time_ist: str | None = None,
) -> dict[str, Any]:
    """Evaluate a request against all 10 Web Filtering & Control policies."""
    raw_url = url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = f"https://{raw_url}"
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()
    now_hhmm = current_time_ist or datetime.now(IST).strftime("%H:%M")

    # 1. URL Whitelist check
    whitelisted = any(_url_pattern_matches(host, raw_url, w) for w in policy["url_whitelist"])
    blacklisted = any(_url_pattern_matches(host, raw_url, b) for b in policy["url_blacklist"])

    if blacklisted:
        return {"allowed": False, "action": "blocked", "category": "URL Filtering", "reason": f"'{host}' matched your URL Blacklist."}

    if policy["url_mode"] == "whitelist_only" and not whitelisted:
        return {"allowed": False, "action": "blocked", "category": "URL Filtering", "reason": f"'{host}' is not in the approved Whitelist (Whitelist-Only mode active)."}

    # 2. Phishing Protection
    if policy["phishing_protection_enabled"] and not whitelisted:
        phish_reason = detect_phishing(host, raw_url)
        if phish_reason:
            return {"allowed": False, "action": "blocked", "category": "Phishing Protection", "reason": phish_reason}

    # 3. Malware & Download Protection
    if policy["malware_protection_enabled"] and download_filename:
        scan = scan_download_payload(
            filename=download_filename,
            content_sample="",
            blocked_extensions=policy["blocked_extensions"],
            block_dangerous_downloads=policy["block_dangerous_downloads"],
        )
        if not scan["safe"]:
            return {"allowed": False, "action": "blocked", "category": "Malware Protection", "reason": "; ".join(scan["threats"])}

    # 4. Website Category Filtering
    matched_cats = detect_categories(host, raw_url)
    for cat_id in matched_cats:
        if cat_id in policy["blocked_categories"] and not whitelisted:
            label = next((c["label"] for c in WEBSITE_CATEGORIES if c["id"] == cat_id), cat_id)
            return {"allowed": False, "action": "blocked", "category": f"Category: {label}", "reason": f"Blocked by Website Category Filtering ({label})."}

    # 5. Application Control
    matched_app = detect_app(host)
    if matched_app and matched_app in policy["blocked_apps"] and not whitelisted:
        label = next((a["label"] for a in WEB_APPLICATIONS if a["id"] == matched_app), matched_app)
        return {"allowed": False, "action": "blocked", "category": f"App Control: {label}", "reason": f"Application '{label}' is blocked by Application Control."}

    # 6. Role & Time-Based Access Control
    for rule in policy.get("access_rules", []):
        if not rule.get("enabled", True):
            continue
        role_match = rule.get("role") in ("all", user_role)
        email_target = (rule.get("user_email") or "").strip().lower()
        email_match = not email_target or email_target == user_email.strip().lower()
        if not (role_match and email_match):
            continue
        if _in_time_window(now_hhmm, rule.get("start_time", "00:00"), rule.get("end_time", "23:59")):
            rule_cats = rule.get("blocked_categories", [])
            rule_doms = rule.get("blocked_domains", [])
            if any(c in rule_cats for c in matched_cats) or any(_host_matches(host, d) for d in rule_doms):
                return {
                    "allowed": False,
                    "action": "blocked",
                    "category": "Access Control",
                    "reason": f"Restricted for role '{user_role}' between {rule.get('start_time')}–{rule.get('end_time')} IST ({rule.get('name')}).",
                }

    # 7. Bandwidth Management
    if download_size_mb > float(policy["max_download_mb"]):
        return {
            "allowed": False,
            "action": "blocked",
            "category": "Bandwidth Management",
            "reason": f"Download size ({download_size_mb} MB) exceeds max allowed limit ({policy['max_download_mb']} MB).",
        }

    is_priority = any(_host_matches(host, p) for p in policy["priority_domains"])
    streaming_throttled = bool(policy["limit_streaming"] and "streaming" in matched_cats and not is_priority)
    https_inspected = bool(scheme == "https" and policy["https_inspection_enabled"] and policy["https_legal_consent"])

    return {
        "allowed": True,
        "action": "throttled" if streaming_throttled else "allowed",
        "category": "Bandwidth Priority" if is_priority else "Allowed Web Traffic",
        "reason": (
            f"Streaming throttled under {policy['bandwidth_limit_mbps']} Mbps cap."
            if streaming_throttled
            else f"Allowed ({'HTTPS inspected' if https_inspected else 'Standard routing'}{', prioritized traffic' if is_priority else ''})."
        ),
        "https_inspected": https_inspected,
        "bandwidth_priority": "high" if is_priority else "throttled" if streaming_throttled else "normal",
    }


@router.get("/policy")
def get_web_control_policy(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return full web filtering, category, app, access, HTTPS/malware/phishing, and bandwidth settings."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        row = db.fetchone("SELECT * FROM web_control_policies WHERE org_id = ?", (org_id,))
    return {
        "policy": _serialize_policy(row),  # type: ignore[arg-type]
        "catalog": {
            "categories": WEBSITE_CATEGORIES,
            "applications": WEB_APPLICATIONS,
        },
    }


@router.put("/policy")
def update_web_control_policy(
    payload: WebControlPolicyUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Save web filtering, category, app, access control, HTTPS/malware/phishing, and bandwidth policies."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        db.execute(
            """
            UPDATE web_control_policies
            SET url_mode = ?,
                url_whitelist_json = ?,
                url_blacklist_json = ?,
                blocked_categories_json = ?,
                blocked_apps_json = ?,
                https_inspection_enabled = ?,
                https_legal_consent = ?,
                malware_protection_enabled = ?,
                block_dangerous_downloads = ?,
                blocked_extensions_json = ?,
                phishing_protection_enabled = ?,
                access_rules_json = ?,
                bandwidth_limit_mbps = ?,
                max_download_mb = ?,
                limit_streaming = ?,
                priority_domains_json = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE org_id = ?
            """,
            (
                payload.url_mode,
                json.dumps([u.strip().lower() for u in payload.url_whitelist if u.strip()]),
                json.dumps([u.strip().lower() for u in payload.url_blacklist if u.strip()]),
                json.dumps(payload.blocked_categories),
                json.dumps(payload.blocked_apps),
                1 if payload.https_inspection_enabled else 0,
                1 if payload.https_legal_consent else 0,
                1 if payload.malware_protection_enabled else 0,
                1 if payload.block_dangerous_downloads else 0,
                json.dumps([e.strip().lower() for e in payload.blocked_extensions if e.strip()]),
                1 if payload.phishing_protection_enabled else 0,
                json.dumps([r.model_dump() for r in payload.access_rules]),
                payload.bandwidth_limit_mbps,
                payload.max_download_mb,
                1 if payload.limit_streaming else 0,
                json.dumps([p.strip().lower() for p in payload.priority_domains if p.strip()]),
                org_id,
            ),
        )
        row = db.fetchone("SELECT * FROM web_control_policies WHERE org_id = ?", (org_id,))
    return {"policy": _serialize_policy(row)}  # type: ignore[arg-type]


@router.post("/check")
def check_web_access(
    payload: WebFilterCheckRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Simulate/evaluate a URL request against all web control policies and log to Traffic Monitoring."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        row = db.fetchone("SELECT * FROM web_control_policies WHERE org_id = ?", (org_id,))
        policy = _serialize_policy(row)  # type: ignore[arg-type]

        result = evaluate_web_control(
            policy=policy,
            url=payload.url,
            user_role=payload.user_role,
            user_email=payload.user_email,
            download_filename=payload.download_filename,
            download_size_mb=payload.download_size_mb,
            current_time_ist=payload.current_time_ist,
        )

        parsed = urlparse(payload.url if "://" in payload.url else f"https://{payload.url}")
        host = (parsed.hostname or payload.url).lower()
        is_blocked = result["action"] == "blocked"
        event_id = record_security_event(
            db,
            org_id=org_id,
            website_id=None,
            website_domain=host,
            source_ip=payload.source_ip.strip(),
            method="GET",
            endpoint=parsed.path or "/",
            attack_type=result["category"] if is_blocked else "None",
            risk_level="high" if is_blocked else "low",
            risk_score=85.0 if is_blocked else 10.0,
            ml_anomaly_score=0.8 if is_blocked else 0.05,
            matched_rule="WEB-CONTROL" if is_blocked else "",
            action_taken="blocked" if is_blocked else "allowed",
            false_positive_mitigated=False,
            raw_snippet=result["reason"],
        )
    return {**result, "event_id": event_id}


@router.post("/scan-file")
def scan_file_download(
    payload: MalwareFileScanRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Scan a downloaded file name and content sample for drive-by malware and dangerous scripts."""
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        row = db.fetchone("SELECT * FROM web_control_policies WHERE org_id = ?", (org_id,))
        policy = _serialize_policy(row)  # type: ignore[arg-type]

    scan = scan_download_payload(
        filename=payload.filename,
        content_sample=payload.content_sample,
        blocked_extensions=policy["blocked_extensions"],
        block_dangerous_downloads=policy["block_dangerous_downloads"],
    )

    if not scan["safe"]:
        with get_db() as db:
            record_security_event(
                db,
                org_id=org_id,
                website_id=None,
                website_domain=urlparse(payload.source_url).netloc or "download-guard",
                source_ip="127.0.0.1",
                method="DOWNLOAD",
                endpoint=f"/{payload.filename}",
                attack_type="Malware Protection",
                risk_level="critical",
                risk_score=95.0,
                ml_anomaly_score=0.95,
                matched_rule="MALWARE-SCAN",
                action_taken="blocked",
                false_positive_mitigated=False,
                raw_snippet="; ".join(scan["threats"]),
            )
    return scan
