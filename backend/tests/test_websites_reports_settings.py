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
            "ip_blocklist": ["blocked-dest.example"],
            "blocked_ports": [9099],
            "ml_sensitivity": 0.65,
            "auto_response_enabled": True,
        },
        headers=headers,
    )
    assert cfg.status_code == 200
    assert 9099 in cfg.json()["config"]["blocked_ports"]

    port_block = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "api.example.com",
            "source_ip": "198.51.100.12",
            "port": 9099,
            "method": "GET",
            "endpoint": "/",
        },
        headers=headers,
    )
    assert port_block.status_code == 200
    assert port_block.json()["action_taken"] == "blocked"
    assert "9099" in port_block.json()["attack_type"]

    dest_block = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "blocked-dest.example",
            "source_ip": "198.51.100.13",
            "method": "GET",
            "endpoint": "/",
        },
        headers=headers,
    )
    assert dest_block.status_code == 200
    assert dest_block.json()["action_taken"] == "blocked"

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

    # Quick mode exchange preserves other settings
    sw = client.patch("/api/firewall/mode", json={"mode": "monitoring"}, headers=headers)
    assert sw.status_code == 200
    assert sw.json()["mode"] == "monitoring"
    assert sw.json()["config"]["rate_limit_requests"] == 5
    sw_back = client.patch("/api/firewall/mode", json={"mode": "blocking"}, headers=headers)
    assert sw_back.status_code == 200
    assert sw_back.json()["mode"] == "blocking"

    # Toggle custom rule off and delete it
    assert client.patch(f"/api/firewall/rules/{custom_id}", json={"enabled": False}, headers=headers).status_code == 200
    assert client.delete(f"/api/firewall/rules/{custom_id}", headers=headers).status_code == 200

    # Per-website details & traffic breakdown
    other_site = client.post(
        "/api/websites",
        json={"name": "Other App", "domain": "other.example.com", "origin_url": "https://other.internal"},
        headers=headers,
    ).json()["website"]
    details = client.get(f"/api/websites/{site['id']}/details", headers=headers)
    assert details.status_code == 200
    d_body = details.json()
    assert d_body["website"]["domain"] == "api.example.com"
    assert d_body["summary"]["blocked_requests"] >= 2
    assert d_body["summary"]["allowed_requests"] >= 1
    assert any(a["attack_type"] == "SSRF" for a in d_body["top_attack_types"])
    assert len(d_body["recent_events"]) >= 3

    other_details = client.get(f"/api/websites/{other_site['id']}/details", headers=headers)
    assert other_details.status_code == 200
    assert other_details.json()["summary"]["total_requests"] == 0

    # Active website security posture scan (target local live test server)
    scan_site = client.post(
        "/api/websites",
        json={"name": "Local Health", "domain": "localhealth.test", "origin_url": f"{client.base_url}/health"},
        headers=headers,
    ).json()["website"]
    scan_res = client.post(f"/api/websites/{scan_site['id']}/scan", headers=headers)
    assert scan_res.status_code == 200
    assert "score" in scan_res.json()["scan"]
    assert scan_res.json()["scan"]["target_url"].endswith("/health")

    # Dashboard & Reports
    summary = client.get("/api/dashboard/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["kpis"]["total_websites"] == 3
    assert summary.json()["kpis"]["blocked_requests"] >= 2

    for period in ("daily", "weekly", "monthly"):
        rep = client.get(f"/api/reports?period={period}", headers=headers)
        assert rep.status_code == 200
        assert rep.json()["period"] == period

    pdf_res = client.get("/api/reports/pdf?period=daily", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-")


def test_auto_ban_high_risk_ips_without_approval(client):
    reg = register_and_login(client, "autoban@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Enable auto_ban_high_risk_ips
    upd = client.put(
        "/api/firewall/settings",
        json={
            "mode": "blocking",
            "rate_limit_requests": 60,
            "rate_limit_window_seconds": 60,
            "ip_block_duration_seconds": 300,
            "ip_allowlist": [],
            "ip_blocklist": [],
            "blocked_ports": [],
            "ml_sensitivity": 0.65,
            "auto_response_enabled": True,
            "auto_ban_high_risk_ips": True,
        },
        headers=headers,
    )
    assert upd.status_code == 200
    assert upd.json()["config"]["auto_ban_high_risk_ips"] is True

    # Critical SQLi from 198.51.100.222 -> immediately auto-banned into ip_blocklist
    res = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "shop.example.com",
            "source_ip": "198.51.100.222",
            "method": "GET",
            "endpoint": "/login",
            "query": "user=' OR '1'='1",
        },
        headers=headers,
    )
    assert res.status_code == 200
    assert res.json()["action_taken"] == "blocked"

    cfg_after = client.get("/api/firewall/settings", headers=headers).json()["config"]
    assert "198.51.100.222" in cfg_after["ip_blocklist"]

    recs = client.get("/api/recommendations", headers=headers).json()["recommendations"]
    assert any(r["status"] == "auto_enforced" for r in recs)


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
