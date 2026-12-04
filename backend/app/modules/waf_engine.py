"""Module B: WAF Detection Engine (OWASP CRS patterns + Custom Security Rules)."""

from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import unquote_plus


SUSPICIOUS_METHODS = {"TRACE", "TRACK", "CONNECT", "DEBUG"}

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass
class RuleMatch:
    rule_code: str
    rule_name: str
    category: str
    severity: str
    matched_text: str


@dataclass
class WafInspectionResult:
    matched: bool
    attack_type: str
    highest_severity: str
    primary_rule: str
    matches: list[RuleMatch]


def _extract_targets(
    *,
    method: str,
    endpoint: str,
    query: str,
    headers: dict[str, str],
    body: str,
) -> dict[str, str]:
    decoded_endpoint = unquote_plus(endpoint or "")
    decoded_query = unquote_plus(query or "")
    decoded_body = unquote_plus(body or "")
    headers_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items())
    combined = f"{method} {decoded_endpoint} {decoded_query} {headers_blob} {decoded_body}".strip()
    return {
        "uri": decoded_endpoint,
        "query": decoded_query,
        "headers": headers_blob,
        "body": decoded_body,
        "any": combined,
    }


def evaluate_waf_rules(
    *,
    method: str,
    endpoint: str,
    query: str,
    headers: dict[str, str],
    body: str,
    rules: list[dict[str, Any]],
) -> WafInspectionResult:
    """Inspect an HTTP request against enabled OWASP CRS and custom firewall rules."""
    targets = _extract_targets(
        method=method,
        endpoint=endpoint,
        query=query,
        headers=headers,
        body=body,
    )
    matches: list[RuleMatch] = []

    upper_method = (method or "GET").upper()
    if upper_method in SUSPICIOUS_METHODS:
        matches.append(
            RuleMatch(
                rule_code="CRS-911100",
                rule_name="Disallowed HTTP Method",
                category="Suspicious HTTP",
                severity="medium",
                matched_text=upper_method,
            )
        )

    for rule in rules:
        if not rule.get("enabled", 1):
            continue
        target_key = rule.get("target_field", "any")
        haystack = targets.get(target_key, targets["any"])
        pattern = str(rule.get("pattern", ""))
        if not pattern:
            continue
        try:
            compiled = re.compile(pattern)
        except re.error:
            continue
        m = compiled.search(haystack)
        if m:
            matches.append(
                RuleMatch(
                    rule_code=str(rule["rule_code"]),
                    rule_name=str(rule["name"]),
                    category=str(rule["category"]),
                    severity=str(rule.get("severity", "high")).lower(),
                    matched_text=m.group(0)[:120],
                )
            )

    if not matches:
        return WafInspectionResult(
            matched=False,
            attack_type="None",
            highest_severity="low",
            primary_rule="",
            matches=[],
        )

    top_match = max(matches, key=lambda item: SEVERITY_RANK.get(item.severity, 1))
    return WafInspectionResult(
        matched=True,
        attack_type=top_match.category,
        highest_severity=top_match.severity,
        primary_rule=top_match.rule_code,
        matches=matches,
    )
