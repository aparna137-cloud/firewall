import re

# Basic attack patterns (inspired by OWASP Core Rule Set)
RULES = [
    {
        "rule_id": "CRS-942100",
        "attack_type": "SQL Injection",
        "severity": "critical",
        "pattern": r"(?i)(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1|\bdrop\s+table\b)",
    },
    {
        "rule_id": "CRS-941100",
        "attack_type": "XSS",
        "severity": "high",
        "pattern": r"(?i)(<\s*script\b|javascript:|on(error|load|click)\s*=)",
    },
    {
        "rule_id": "CRS-932100",
        "attack_type": "RCE",
        "severity": "critical",
        "pattern": r"(?i)(;\s*(cat|ls|whoami|bash|sh)\b|/etc/passwd)",
    },
]


def inspect_request(endpoint: str, query: str = "", body: str = "") -> dict:
    """Scan request URL, query string, and body against WAF rules."""
    text_to_scan = f"{endpoint} {query} {body}"

    for rule in RULES:
        if re.search(rule["pattern"], text_to_scan):
            return {
                "action": "blocked",
                "attack_type": rule["attack_type"],
                "severity": rule["severity"],
                "matched_rule": rule["rule_id"],
            }

    return {
        "action": "allowed",
        "attack_type": "None",
        "severity": "low",
        "matched_rule": None,
    }