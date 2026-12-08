"""Tests for AI Security Assistant, One-Click Security, Unified Security, Offline Ops, and Pricing."""

from tests.conftest import register_and_login


def test_ai_assistant_explain_and_ask(client):
    reg = register_and_login(client)
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Create an SQLi event via inspection
    insp = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "shop.example.com",
            "source_ip": "203.0.113.55",
            "method": "GET",
            "endpoint": "/login",
            "query": "user=' OR '1'='1",
        },
        headers=headers,
    )
    assert insp.status_code == 200
    event_id = insp.json()["event_id"]

    # Explain stored event in simple language
    exp = client.get(f"/api/ai/explain/{event_id}", headers=headers)
    assert exp.status_code == 200
    body = exp.json()["explanation"]
    assert "database" in body["simple_summary"].lower()
    assert body["offline_generated"] is True

    # Ask AI security assistant
    ask = client.post(
        "/api/ai/ask",
        json={"question": "Am I protected against SQL injection and offline mode?"},
        headers=headers,
    )
    assert ask.status_code == 200
    assert ask.json()["offline_generated"] is True
    assert "BLOCKING" in ask.json()["answer"]


def test_one_click_unified_offline_and_pricing(client):
    reg = register_and_login(client)
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Add a paused website
    site = client.post(
        "/api/websites",
        json={
            "name": "Blog",
            "domain": "blog.example.com",
            "origin_url": "https://blog-origin.internal",
            "protection_enabled": False,
        },
        headers=headers,
    )
    assert site.status_code == 201

    # 1. One-Click Security -> Strict Lockdown enables protection across websites & rules
    one_click = client.post(
        "/api/firewall/one-click-secure",
        json={"preset": "strict"},
        headers=headers,
    )
    assert one_click.status_code == 200
    data = one_click.json()
    assert data["applied_preset"] == "strict"
    assert data["unified"]["firewall"]["mode"] == "blocking"
    assert data["unified"]["applications"]["protected_apps"] == 1
    assert data["unified"]["ips"]["sensitivity"] == "high"

    # 2. Unified Security (IPS, VPN, DNS Shield, Apps)
    upd = client.put(
        "/api/unified",
        json={
            "ips_enabled": True,
            "ips_sensitivity": "balanced",
            "vpn_enabled": True,
            "vpn_subnet": "10.9.0.0/24",
            "vpn_require_mfa": True,
            "dns_shield_enabled": True,
            "dns_doh_enabled": True,
            "dns_blocked_domains": ["evil-c2.example"],
            "app_protection_enabled": True,
            "offline_mode_enabled": True,
        },
        headers=headers,
    )
    assert upd.status_code == 200
    assert upd.json()["unified"]["vpn"]["subnet"] == "10.9.0.0/24"

    dns_bad = client.post("/api/unified/dns-check", json={"domain": "evil-c2.example"}, headers=headers)
    assert dns_bad.status_code == 200
    assert dns_bad.json()["action"] == "blocked"

    dns_good = client.post("/api/unified/dns-check", json={"domain": "docs.example.com"}, headers=headers)
    assert dns_good.status_code == 200
    assert dns_good.json()["action"] == "allowed"

    # 3. Offline Operations status & toggle
    off_status = client.get("/api/system/offline-status", headers=headers)
    assert off_status.status_code == 200
    assert off_status.json()["external_internet_required"] is False
    assert off_status.json()["effective_mode"] in ("online", "offline")
    assert isinstance(off_status.json()["internet_connected"], bool)
    assert len(off_status.json()["components"]) >= 4

    # 4. Affordable Pricing plans
    plans = client.get("/api/billing/plans", headers=headers)
    assert plans.status_code == 200
    assert plans.json()["active_tier"] == "community"
    assert len(plans.json()["plans"]) == 3

    select = client.post("/api/billing/select-plan", json={"tier": "starter"}, headers=headers)
    assert select.status_code == 200
    assert select.json()["active_tier"] == "starter"
