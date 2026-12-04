"""Tests for Modules D, F, G, H: Rate Limiting, Settings, Recommendations, Websites, Reports, and Gateway."""

from tests.conftest import register_and_login


def test_rate_limiting_monitoring_mode_custom_rules_and_admin_approval(client):
    reg = register_and_login(client)
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    site = client.post(
        "/api/websites",
        json={"name": "API App", "domain": "api.example.com", "origin_url": "https://api-origin.internal"},
        headers=headers,
    ).json()["website"]

    # Configure tight rate limit (5 requests) + custom rule
    cfg = client.put(
        "/api/firewall/settings",
        json={
            "mode": "blocking",
            "rate_limit_requests": 5,
            "rate_limit_window_seconds": 60,
            "ip_block_duration_seconds": 120,
            "ip_allowlist": ["10.0.0.1"],
            "ip_blocklist": [],
            "ml_sensitivity": 0.65,
            "auto_response_enabled": True,
        },
        headers=headers,
    )
    assert cfg.status_code == 200

    custom = client.post(
        "/api/firewall/rules",
        json={
            "rule_code": "CUST-001",
            "name": "Block internal metadata SSRF",
            "category": "SSRF",
            "pattern": r"169\.254\.169\.254",
            "target_field": "any",
            "severity": "critical",
            "description": "Blocks AWS metadata SSRF attempts",
        },
        headers=headers,
    )
    assert custom.status_code == 201
    custom_id = custom.json()["rule"]["id"]

    ssrf = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "api.example.com",
            "source_ip": "198.51.100.77",
            "method": "GET",
            "endpoint": "/fetch",
            "query": "url=http://169.254.169.254/latest/meta-data",
        },
        headers=headers,
    )
    assert ssrf.status_code == 200
    assert ssrf.json()["action_taken"] == "blocked"
    assert ssrf.json()["attack_type"] == "SSRF"

    # Pending recommendation was created and NOT yet enforced in blocklist until admin approves
    recs = client.get("/api/recommendations", headers=headers).json()["recommendations"]
    assert len(recs) >= 1
    rec_id = recs[0]["id"]
    assert recs[0]["status"] == "pending"

    settings_before = client.get("/api/firewall/settings", headers=headers).json()["config"]
    assert "198.51.100.77" not in settings_before["ip_blocklist"]

    # Admin approves recommendation -> IP added to blocklist
    approve = client.post(
        f"/api/recommendations/{rec_id}/decision",
        json={"decision": "approve"},
        headers=headers,
    )
    assert approve.status_code == 200
    assert approve.json()["recommendation"]["status"] == "approved"

    settings_after = client.get("/api/firewall/settings", headers=headers).json()["config"]
    assert "198.51.100.77" in settings_after["ip_blocklist"]

    # Trigger rate limit from another IP on the 6th request
    for i in range(6):
        r = client.post(
            "/api/waf/inspect",
            json={
                "website_domain": "api.example.com",
                "source_ip": "203.0.113.200",
                "method": "GET",
                "endpoint": f"/items/{i}",
            },
            headers=headers,
        )
    assert r.json()["action_taken"] == "rate_limited"

    # Toggle website protection off -> malicious payload allowed while disabled
    client.put(
        f"/api/websites/{site['id']}",
        json={"protection_enabled": False},
        headers=headers,
    )
    bypassed = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "api.example.com",
            "source_ip": "198.51.100.2",
            "method": "GET",
            "endpoint": "/search",
            "query": "q=' OR '1'='1",
        },
        headers=headers,
    )
    assert bypassed.json()["action_taken"] == "allowed"
    assert bypassed.json()["protection_enabled"] is False

    # Toggle custom rule off and delete it
    assert client.patch(f"/api/firewall/rules/{custom_id}", json={"enabled": False}, headers=headers).status_code == 200
    assert client.delete(f"/api/firewall/rules/{custom_id}", headers=headers).status_code == 200

    # Dashboard & Reports
    summary = client.get("/api/dashboard/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["kpis"]["total_websites"] == 1
    assert summary.json()["kpis"]["blocked_requests"] >= 2

    for period in ("daily", "weekly", "monthly"):
        rep = client.get(f"/api/reports?period={period}", headers=headers)
        assert rep.status_code == 200
        assert rep.json()["period"] == period


def test_gateway_internal_endpoints(client):
    register_and_login(client)
    gw_headers = {"X-Gateway-Key": "sentinel-gateway-internal-key"}

    cfg = client.get("/api/gateway/config?org_id=1", headers=gw_headers)
    assert cfg.status_code == 200
    assert cfg.json()["mode"] == "blocking"

    ml = client.post(
        "/api/threat-intel/analyze",
        json={"method": "GET", "endpoint": "/search", "query": "q=' UNION SELECT 1,2--", "matched_rule_severity": "critical"},
        headers=gw_headers,
    )
    assert ml.status_code == 200
    assert ml.json()["risk_score"] >= 85

    ingest = client.post(
        "/api/gateway/events",
        json={
            "org_id": 1,
            "website_domain": "shop.example.com",
            "source_ip": "203.0.113.99",
            "method": "GET",
            "endpoint": "/admin",
            "attack_type": "SQL Injection",
            "risk_level": "critical",
            "risk_score": 93.0,
            "ml_anomaly_score": 0.9,
            "matched_rule": "CRS-942100",
            "action_taken": "blocked",
            "headers": {"Authorization": "Bearer secret"},
            "snippet": "password=abc",
        },
        headers=gw_headers,
    )
    assert ingest.status_code == 200
    assert ingest.json()["event_id"] > 0
