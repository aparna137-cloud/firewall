"""Tests for Modules B, C, E: WAF Detection, Intelligent Threat Detection, and Log Redaction."""

from tests.conftest import register_and_login


def test_quick_inspect_and_health(client):
    assert client.get("/health").status_code == 200
    res = client.post("/inspect", json={"endpoint": "/login", "query": "u=' OR '1'='1", "body": ""})
    assert res.status_code == 200
    assert res.json()["action"] == "blocked"
    assert res.json()["attack_type"] == "SQL Injection"


def test_full_waf_pipeline_detections_and_sensitive_redaction(client):
    reg = register_and_login(client)
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Add protected website
    site = client.post(
        "/api/websites",
        json={"name": "Portal", "domain": "portal.example.com", "origin_url": "https://origin.example.com"},
        headers=headers,
    )
    assert site.status_code == 201

    # 1. Legitimate request allowed
    ok = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "portal.example.com",
            "source_ip": "198.51.100.5",
            "method": "GET",
            "endpoint": "/catalog",
            "query": "page=2&category=books",
        },
        headers=headers,
    )
    assert ok.status_code == 200
    assert ok.json()["action_taken"] == "allowed"
    assert ok.json()["attack_type"] == "None"

    # 2. SQLi with sensitive cookie/password in headers & body -> blocked AND redacted in logs
    sqli = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "portal.example.com",
            "source_ip": "203.0.113.77",
            "method": "POST",
            "endpoint": "/login",
            "query": "id=1 UNION SELECT username,password FROM users",
            "headers": {"Cookie": "session=supersecretcookie123", "Authorization": "Bearer secretjwt999"},
            "body": "password=MySecretPass123&user=admin",
        },
        headers=headers,
    )
    assert sqli.status_code == 200
    body = sqli.json()
    assert body["action_taken"] == "blocked"
    assert body["attack_type"] == "SQL Injection"
    assert body["threat_intel"]["risk_score"] >= 85
    assert body["recommendation_created_id"] is not None

    # 3. XSS blocked
    xss = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "portal.example.com",
            "source_ip": "192.0.2.50",
            "method": "POST",
            "endpoint": "/comment",
            "body": "<script>alert(document.cookie)</script>",
        },
        headers=headers,
    )
    assert xss.status_code == 200
    assert xss.json()["action_taken"] == "blocked"
    assert xss.json()["attack_type"] == "XSS"

    # 4. RCE blocked
    rce = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "portal.example.com",
            "source_ip": "192.0.2.51",
            "method": "GET",
            "endpoint": "/ping",
            "query": "host=127.0.0.1;cat /etc/passwd",
        },
        headers=headers,
    )
    assert rce.status_code == 200
    assert rce.json()["action_taken"] == "blocked"

    # Verify stored events never contain raw secrets
    events = client.get("/api/events", headers=headers).json()["events"]
    joined = str(events)
    assert "MySecretPass123" not in joined
    assert "supersecretcookie123" not in joined
    assert "secretjwt999" not in joined
    assert "[REDACTED]" in joined
