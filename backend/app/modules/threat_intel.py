"""Module C: Intelligent Threat Detection using IsolationForest + Statistical Analysis."""

from collections import Counter
import math
import re
from typing import Any
from urllib.parse import unquote_plus

import numpy as np
from sklearn.ensemble import IsolationForest


SPECIAL_CHARS = set("'\"<>;|$()=`\\")
SUSPICIOUS_TOKENS_RE = re.compile(
    r"(?i)\b(union|select|drop|insert|delete|script|alert|onerror|onload|eval|exec|system|cmd|passwd|etc|bash|curl|wget)\b"
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def extract_feature_vector(
    *,
    method: str,
    endpoint: str,
    query: str,
    headers: dict[str, str],
    body: str,
    request_rate_ratio: float = 0.0,
) -> list[float]:
    """Extract numerical traffic features for ML anomaly detection."""
    decoded = unquote_plus(f"{endpoint} {query} {body}".strip())
    length = max(len(decoded), 1)
    entropy = _shannon_entropy(decoded)
    special_ratio = sum(1 for ch in decoded if ch in SPECIAL_CHARS) / length
    digit_ratio = sum(1 for ch in decoded if ch.isdigit()) / length
    upper_ratio = sum(1 for ch in decoded if ch.isupper()) / length
    token_hits = len(SUSPICIOUS_TOKENS_RE.findall(decoded))
    query_params = len([p for p in (query or "").split("&") if p])
    header_count = len(headers or {})
    method_weight = {"GET": 0.1, "POST": 0.25, "PUT": 0.3, "PATCH": 0.3, "DELETE": 0.4}.get(
        (method or "GET").upper(), 0.75
    )

    return [
        min(length / 500.0, 4.0),
        entropy / 6.0,
        special_ratio * 10.0,
        digit_ratio,
        upper_ratio,
        min(token_hits / 3.0, 3.0),
        min(query_params / 10.0, 2.0),
        min(header_count / 20.0, 1.5),
        method_weight,
        min(request_rate_ratio, 3.0),
    ]


class IntelligentThreatDetector:
    """Combines IsolationForest anomaly scoring with statistical risk assessment."""

    def __init__(self) -> None:
        rng = np.random.default_rng(42)
        normal_samples = np.column_stack(
            [
                rng.uniform(0.02, 0.35, 400),
                rng.uniform(0.35, 0.72, 400),
                rng.uniform(0.0, 0.25, 400),
                rng.uniform(0.0, 0.25, 400),
                rng.uniform(0.0, 0.25, 400),
                np.zeros(400),
                rng.uniform(0.0, 0.4, 400),
                rng.uniform(0.1, 0.6, 400),
                rng.choice([0.1, 0.25], 400),
                rng.uniform(0.0, 0.6, 400),
            ]
        )
        self.model = IsolationForest(contamination=0.05, random_state=42, n_estimators=100)
        self.model.fit(normal_samples)

    def analyze(
        self,
        *,
        method: str,
        endpoint: str,
        query: str,
        headers: dict[str, str],
        body: str,
        matched_rule_severity: str | None = None,
        rule_hit_count: int = 0,
        request_rate_ratio: float = 0.0,
        ml_sensitivity: float = 0.65,
    ) -> dict[str, Any]:
        """Score a request, assess false-positive likelihood, and generate recommendations."""
        vec = extract_feature_vector(
            method=method,
            endpoint=endpoint,
            query=query,
            headers=headers,
            body=body,
            request_rate_ratio=request_rate_ratio,
        )
        raw_decision = float(self.model.decision_function([vec])[0])
        ml_anomaly = 1.0 / (1.0 + math.exp(6.0 * raw_decision))

        stat_score = min(1.0, (vec[2] * 0.22) + (vec[5] * 0.28) + max(0.0, vec[9] - 0.8) * 0.35)
        combined_ml = round(min(1.0, max(ml_anomaly, stat_score)), 4)

        severity_base = {
            None: 0.0,
            "low": 24.0,
            "medium": 48.0,
            "high": 74.0,
            "critical": 90.0,
        }.get(matched_rule_severity, 0.0)

        risk_score = max(severity_base, combined_ml * 85.0)
        if rule_hit_count > 1:
            risk_score = min(100.0, risk_score + (rule_hit_count - 1) * 8.0)
        if request_rate_ratio >= 1.0:
            risk_score = min(100.0, max(risk_score, 68.0 + min(25.0, (request_rate_ratio - 1.0) * 20.0)))

        false_positive_mitigated = False
        if (
            matched_rule_severity in ("low", "medium")
            and rule_hit_count == 1
            and combined_ml < 0.28
            and vec[5] == 0.0
        ):
            false_positive_mitigated = True
            risk_score = round(risk_score * 0.55, 2)
        else:
            risk_score = round(min(100.0, risk_score), 2)

        if risk_score >= 85:
            risk_level = "critical"
        elif risk_score >= 65:
            risk_level = "high"
        elif risk_score >= 38:
            risk_level = "medium"
        else:
            risk_level = "low"

        anomalous_behavior = combined_ml >= ml_sensitivity and matched_rule_severity is None
        reasons: list[str] = []
        if matched_rule_severity:
            reasons.append(f"Matched {matched_rule_severity} WAF signature")
        if combined_ml >= ml_sensitivity:
            reasons.append(f"ML anomaly score {combined_ml:.2f} exceeded sensitivity {ml_sensitivity:.2f}")
        if request_rate_ratio >= 1.0:
            reasons.append("Request frequency exceeded rate-limit threshold")
        if false_positive_mitigated:
            reasons.append("Downgraded by intelligent false-positive filter")
        if not reasons:
            reasons.append("Traffic within baseline statistical and ML profile")

        recommendation: dict[str, Any] | None = None
        if risk_score >= 85 or (anomalous_behavior and risk_score >= 70):
            recommendation = {
                "title": "Review high-risk traffic pattern",
                "recommendation_type": "block_ip",
                "reason": "; ".join(reasons),
            }

        return {
            "ml_anomaly_score": combined_ml,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "anomalous_behavior": anomalous_behavior,
            "false_positive_mitigated": false_positive_mitigated,
            "reasons": reasons,
            "recommendation": recommendation,
        }


_DETECTOR = IntelligentThreatDetector()


def get_threat_detector() -> IntelligentThreatDetector:
    """Return the singleton IntelligentThreatDetector instance."""
    return _DETECTOR
