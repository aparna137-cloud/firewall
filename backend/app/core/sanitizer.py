"""Sensitive data redaction helpers so passwords, cookies, and tokens are never stored in raw logs."""

import re
from typing import Any


SENSITIVE_HEADER_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "proxy-authorization",
    "x-csrf-token",
}

SENSITIVE_FIELD_PATTERNS = [
    re.compile(
        r'(["\']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|cookie|session_id|jwt|auth)["\']?\s*[:=]\s*)(["\']?)([^"\'&\s,}]+)(\2)',
        re.IGNORECASE,
    ),
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
]


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Return a copy of headers with sensitive credentials masked."""
    if not headers:
        return {}
    sanitized: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in SENSITIVE_HEADER_KEYS:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = redact_text(str(value))
    return sanitized


def redact_text(text: str | None, max_len: int = 512) -> str:
    """Redact credentials, cookies, and auth tokens from request payloads or query strings."""
    if not text:
        return ""
    cleaned = text
    cleaned = SENSITIVE_FIELD_PATTERNS[0].sub(r"\1\2[REDACTED]\4", cleaned)
    cleaned = SENSITIVE_FIELD_PATTERNS[1].sub(r"\1[REDACTED]", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return cleaned


def sanitize_event_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively sanitize a metadata dictionary before persisting to logs."""
    if not metadata:
        return {}
    output: dict[str, Any] = {}
    for key, value in metadata.items():
        lowered = key.lower()
        if any(s in lowered for s in ("password", "cookie", "token", "secret", "authorization", "api_key")):
            output[key] = "[REDACTED]"
        elif isinstance(value, dict):
            output[key] = sanitize_event_metadata(value)
        elif isinstance(value, str):
            output[key] = redact_text(value)
        else:
            output[key] = value
    return output
