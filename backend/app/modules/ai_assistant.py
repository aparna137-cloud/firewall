"""Offline AI Security Assistant: explains security alerts and answers questions in plain language."""

from typing import Any
import re

from fastapi import APIRouter, Depends, HTTPException

from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import get_current_user
from app.schemas import AiAskRequest, AiExplainRequest


router = APIRouter(prefix="/api/ai", tags=["AI Security Assistant"])


def _mentions(text: str, *terms: str) -> bool:
    """Match whole words and phrases so unrelated words do not trigger an answer."""
    return any(re.search(rf"(?<!\w){re.escape(term)}(?!\w)", text) for term in terms)


ATTACK_KNOWLEDGE: dict[str, dict[str, str]] = {
    "SQL Injection": {
        "summary": "Someone tried to trick your website's database by sneaking database commands into a form or URL.",
        "why_dangerous": "If it reached your server, an attacker could read user passwords, steal customer data, or delete database tables.",
        "advice": "Keep Blocking Mode enabled. If the same IP keeps attacking, approve the IP block recommendation in Firewall Settings.",
    },
    "XSS": {
        "summary": "Someone tried to inject hidden browser code (JavaScript) into your website.",
        "why_dangerous": "If saved or shown to visitors, that script could steal visitor sessions or redirect users to fake pages.",
        "advice": "SentinelWAF stopped the script tag before it reached your app. Also make sure your app escapes user input.",
    },
    "RCE": {
        "summary": "Someone tried to run operating-system commands directly on your server.",
        "why_dangerous": "Remote Code Execution is one of the highest-risk attacks — it can give attackers full control of your server.",
        "advice": "Keep this IP blocked and check your server logs to confirm your app endpoint never passes user input to shell commands.",
    },
    "Path Traversal": {
        "summary": "Someone tried to walk outside your website folder (using '../') to read private server files.",
        "why_dangerous": "Attackers use this to grab configuration files, keys, or system password files like /etc/passwd.",
        "advice": "Leave OWASP CRS rule CRS-930100 enabled so folder-jumping requests are always blocked.",
    },
    "Rate Limit": {
        "summary": "One IP address sent too many requests in a very short time.",
        "why_dangerous": "Sudden bursts can be password-guessing bots, scrapers, or a denial-of-service flood slowing down your site.",
        "advice": "The IP is temporarily slowed down/restricted. You can adjust the request limit in Firewall Settings.",
    },
    "Suspicious HTTP": {
        "summary": "An automated hacking scanner or unusual HTTP method probed your website.",
        "why_dangerous": "Attackers run scanners like sqlmap or nikto first to hunt for weak spots before launching real attacks.",
        "advice": "No manual action is needed — SentinelWAF blocks known scanner signatures automatically.",
    },
    "Coraza OWASP CRS": {
        "summary": "The Coraza WAF engine matched an industry-standard OWASP Core Rule Set attack signature.",
        "why_dangerous": "The incoming request contained patterns strongly linked to web exploits or reconnaissance.",
        "advice": "Review the endpoint and IP. If it is a legitimate developer test, switch temporarily to Monitoring Mode.",
    },
    "Anomalous Traffic": {
        "summary": "SentinelWAF's local Machine Learning model noticed unusual characters or structure compared to normal visitors.",
        "why_dangerous": "New or obfuscated attacks sometimes avoid simple keyword rules, so AI anomaly detection catches them early.",
        "advice": "If this was a valid user request, lower ML Sensitivity slightly in Firewall Settings to reduce false alarms.",
    },
    "Blocked IP": {
        "summary": "A request arrived from an IP address that is already on your organization's blocklist.",
        "why_dangerous": "This IP was previously flagged or manually banned by an administrator due to malicious activity.",
        "advice": "If this IP now belongs to a trusted user, remove it from the IP Blocklist in Firewall Settings.",
    },
    "None": {
        "summary": "This was normal, safe visitor traffic with no attack signatures detected.",
        "why_dangerous": "There is no security threat here — the request matched normal browsing patterns.",
        "advice": "No action needed. SentinelWAF let this legitimate request reach your website.",
    },
    "URL Filtering": {
        "summary": "This website or URL matched your organization's URL Blocklist or was blocked because Whitelist-Only mode is active.",
        "why_dangerous": "Unapproved websites can waste work time or expose users to unsafe downloads and scams.",
        "advice": "If this website is needed for work or study, add it to the URL Whitelist in Web Filtering.",
    },
    "Phishing Protection": {
        "summary": "This domain looks like a fake or lookalike website trying to trick users into entering passwords.",
        "why_dangerous": "Phishing sites imitate trusted brands (like banks or login portals) to steal usernames and passwords.",
        "advice": "Keep this domain blocked and warn users not to enter credentials on unfamiliar links.",
    },
    "Malware Protection": {
        "summary": "A risky file download or malicious script pattern was detected and stopped before reaching the device.",
        "why_dangerous": "Executable downloads (.exe, .bat, .ps1) or hidden scripts from unknown sites can install malware or ransomware.",
        "advice": "Only allow software downloads from trusted official sources.",
    },
    "Bandwidth Management": {
        "summary": "A large download or high-bandwidth request exceeded your configured download/streaming cap.",
        "why_dangerous": "Huge downloads and unthrottled video streaming can slow down business-critical websites and apps.",
        "advice": "Adjust Max Download Size or Priority Domains under Web Filtering → Bandwidth.",
    },
}


def build_plain_explanation(
    *,
    attack_type: str,
    source_ip: str,
    endpoint: str,
    risk_level: str,
    risk_score: float,
    action_taken: str,
    matched_rule: str = "",
) -> dict[str, Any]:
    """Generate a clear, beginner-friendly security explanation completely offline."""
    kb = ATTACK_KNOWLEDGE.get(attack_type, ATTACK_KNOWLEDGE["Anomalous Traffic"])

    action_sentence = {
        "blocked": f"SentinelWAF automatically BLOCKED this request from {source_ip} so it never reached your website.",
        "rate_limited": f"SentinelWAF temporarily RATE-LIMITED {source_ip} to stop the flood.",
        "monitored": f"SentinelWAF LOGGED this in Monitoring Mode without blocking it (risk {risk_score}/100).",
        "allowed": f"SentinelWAF ALLOWED this request from {source_ip} through to {endpoint}.",
    }.get(action_taken, f"SentinelWAF applied action '{action_taken}'.")

    headline = (
        f"Safe traffic to {endpoint}"
        if attack_type == "None"
        else f"{attack_type} attempt stopped ({risk_level.upper()} risk)"
    )

    return {
        "headline": headline,
        "simple_summary": kb["summary"],
        "what_happened": f"Visitor IP {source_ip} sent a request to {endpoint}"
        + (f" triggering rule {matched_rule}." if matched_rule else "."),
        "why_it_matters": kb["why_dangerous"],
        "what_firewall_did": action_sentence,
        "next_step": kb["advice"],
        "offline_generated": True,
    }


@router.get("/explain/{event_id}")
def explain_event_by_id(
    event_id: int,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Explain a recorded security event in plain language."""
    with get_db() as db:
        ev = db.fetchone(
            "SELECT * FROM security_events WHERE id = ? AND org_id = ?",
            (event_id, current_user["org_id"]),
        )
    if not ev:
        raise HTTPException(status_code=404, detail="Security event not found")

    explanation = build_plain_explanation(
        attack_type=str(ev["attack_type"]),
        source_ip=str(ev["source_ip"]),
        endpoint=str(ev["endpoint"]),
        risk_level=str(ev["risk_level"]),
        risk_score=float(ev["risk_score"]),
        action_taken=str(ev["action_taken"]),
        matched_rule=str(ev["matched_rule"] or ""),
    )
    return {"event_id": event_id, "explanation": explanation}


@router.post("/explain")
def explain_custom_alert(
    payload: AiExplainRequest,
    _current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Explain any alert payload in simple language without external AI calls."""
    return {
        "explanation": build_plain_explanation(
            attack_type=payload.attack_type,
            source_ip=payload.source_ip,
            endpoint=payload.endpoint,
            risk_level=payload.risk_level,
            risk_score=payload.risk_score,
            action_taken=payload.action_taken,
            matched_rule=payload.matched_rule,
        )
    }


@router.post("/ask")
def ask_security_assistant(
    payload: AiAskRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Offline AI Security Assistant answering plain-English questions using live firewall status."""
    org_id = current_user["org_id"]
    q = " ".join(payload.question.strip().lower().split())

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
        unified = db.fetchone("SELECT * FROM unified_security_configs WHERE org_id = ?", (org_id,))
        websites = db.fetchall("SELECT domain, protection_enabled FROM websites WHERE org_id = ?", (org_id,))
        blocked_cnt = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = ? AND action_taken IN ('blocked','rate_limited')",
            (org_id,),
        )
        pending_cnt = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM rule_recommendations WHERE org_id = ? AND status = 'pending'",
            (org_id,),
        )
        recent = db.fetchone(
            "SELECT attack_type, source_ip, endpoint, action_taken FROM security_events WHERE org_id = ? AND action_taken != 'allowed' ORDER BY id DESC LIMIT 1",
            (org_id,),
        )
        enabled_rule_count = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM firewall_rules WHERE org_id = ? AND enabled = 1",
            (org_id,),
        )

    mode = cfg["mode"] if cfg else "blocking"
    blocked_total = int(blocked_cnt["cnt"]) if blocked_cnt else 0
    pending_total = int(pending_cnt["cnt"]) if pending_cnt else 0
    protected_sites = sum(1 for w in websites if w["protection_enabled"])
    enabled_rules = int(enabled_rule_count["cnt"]) if enabled_rule_count else 0
    answers: list[str] = []
    attack_aliases = {
        "SQL Injection": ("sql injection", "sqli", "sql"),
        "XSS": ("xss", "cross site scripting"),
        "RCE": ("rce", "remote code execution"),
        "Path Traversal": ("path traversal", "directory traversal"),
    }
    known_attack = next(
        (
            name for name, aliases in attack_aliases.items()
            if _mentions(q, *aliases)
        ),
        next((name for name in ATTACK_KNOWLEDGE if name != "None" and _mentions(q, name.lower())), None),
    )

    asks_offline = _mentions(q, "offline", "internet", "air gap", "air-gapped")
    asks_unified = _mentions(q, "vpn", "dns", "ips", "unified security")
    asks_setup = _mentions(q, "one click", "setup", "configure", "recommend", "recommendation")
    asks_pricing = _mentions(q, "price", "pricing", "cost", "plan", "plans", "free")
    asks_alert = _mentions(q, "latest alert", "recent alert", "last alert", "recent attack", "latest attack", "blocked request", "blocked requests")
    asks_protection = _mentions(
        q,
        "protect", "protection", "protected", "safe", "security status", "firewall mode", "what mode",
        "block", "blocks", "blocked", "stop", "stops", "prevent", "prevents",
    )

    if known_attack:
        answers.append(f"{known_attack}: {ATTACK_KNOWLEDGE[known_attack]['summary']}")
        if _mentions(q, "what should", "how do i", "next step", "how to fix", "what can i do"):
            answers.append(f"Next step: {ATTACK_KNOWLEDGE[known_attack]['advice']}")

    if asks_protection:
        mode_label = "Blocking" if mode == "blocking" else "Monitoring"
        answers.append(
            f"Firewall: {mode_label} Mode. {protected_sites} of {len(websites)} website(s) have protection enabled. "
            f"{enabled_rules} firewall rule(s) are enabled; {blocked_total} request(s) have been blocked or rate-limited."
        )
        if mode == "monitoring":
            answers.append("In Monitoring Mode, detected requests are logged but not blocked.")
        answers.append("This shows your current settings; it cannot guarantee that every attack will be stopped.")

    if asks_offline:
        off = bool(unified["offline_mode_enabled"]) if unified else False
        answers.append(
            f"Offline Mode: {'On' if off else 'Off'} in your settings. "
            "The assistant answers from local firewall data and does not use an external AI service."
        )

    if asks_setup:
        answers.append(
            "To apply the recommended security preset, open the Dashboard and choose One-Click Security. "
            f"There are {pending_total} pending response recommendation(s) for an admin to review."
        )

    if asks_unified:
        ips_on = bool(unified["ips_enabled"]) if unified else True
        vpn_on = bool(unified["vpn_enabled"]) if unified else True
        dns_on = bool(unified["dns_shield_enabled"]) if unified else True
        answers.append(
            f"Unified Security: IPS {'On' if ips_on else 'Off'}, VPN policy {'On' if vpn_on else 'Off'}, "
            f"DNS Shield {'On' if dns_on else 'Off'}. Manage these in the Unified Security tab."
        )

    if asks_pricing:
        tier = unified["pricing_tier"] if unified else "community"
        answers.append(
            f"Your configured plan is {tier}. I don't have verified current prices here; check Plans & Pricing for the latest amounts."
        )

    if asks_alert:
        if recent:
            answers.append(
                f"Latest alert: {recent['attack_type']} from {recent['source_ip']} at {recent['endpoint']}. "
                f"Action: {recent['action_taken']}."
            )
        else:
            answers.append("There are no recorded blocked or monitored alerts for your organization yet.")

    if not answers:
        if recent:
            answers.append(
                f"Latest alert: {recent['attack_type']} from {recent['source_ip']} at {recent['endpoint']}. "
                f"Action: {recent['action_taken']}. Ask about firewall protection, offline mode, alerts, or settings for more detail."
            )
        else:
            answers.append(
                "I can answer about firewall protection, attack types, recent alerts, offline mode, security settings, and pricing. "
                "Try asking one specific question, such as ‘Is Blocking Mode on?’"
            )

    answer = "\n".join(f"• {line}" for line in answers)

    return {"question": payload.question, "answer": answer, "offline_generated": True}
