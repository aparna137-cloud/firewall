"""Phase 18 Enterprise Test Suite covering Overview, Correlation, Incidents, Intel, Discovery, Health, Notifications, Reports, RBAC, and Org Isolation."""

from tests.conftest import register_and_login


def test_enterprise_overview_matrix_saved_searches_and_table_prefs(client, monkeypatch):
    from app.modules.system_monitor import reset_system_monitor_state

    reset_system_monitor_state()
    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    reg = register_and_login(client, "ent-ov@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Generate SQLi, XSS, Path Traversal, and Port Scan events
    for payload in [
        {"endpoint": "/login", "query": "u=admin' OR '1'='1"},
        {"endpoint": "/comments", "body": "<script>alert(1)</script>"},
        {"endpoint": "/files", "query": "p=../../etc/passwd"},
    ]:
        r = client.post(
            "/api/waf/inspect",
            json={"website_domain": "shop.example.com", "source_ip": "198.51.100.44", "method": "POST", **payload},
            headers=headers,
        )
        assert r.status_code == 200

    ov = client.get("/api/attack-monitoring/overview?time_range=24h", headers=headers).json()
    kpis = ov["overview"]["kpis"]
    assert kpis["total_security_events"] >= 3
    assert kpis["confirmed_attacks"] >= 3
    assert kpis["blocked_connections"] >= 3
    assert kpis["active_incidents"] >= 1
    assert ov["overview"]["security_health"] in ("Healthy", "Warning", "Critical", "Monitoring Unavailable")

    # 23-category enterprise matrix separates implemented vs unsupported
    ent_map = {m["attack_type"]: m for m in ov["enterprise_matrix"]}
    assert len(ent_map) == 23
    assert ent_map["SQL Injection"]["implementation_status"] == "Fully Implemented"
    assert ent_map["SYN Flood"]["implementation_status"] == "Not Implemented"
    assert "Not Monitored" in ent_map["SYN Flood"]["coverage_note"]

    # 12 analytics charts present
    for key in (
        "security_events_over_time",
        "confirmed_attacks_over_time",
        "events_by_severity",
        "events_by_protocol",
        "events_by_attack_category",
        "blocked_vs_allowed",
        "top_source_ips",
        "top_targeted_ips",
        "traffic_volume_over_time",
        "confidence_distribution",
        "top_triggered_rules",
        "incident_resolution_trends",
    ):
        assert key in ov["charts"]

    # Saved searches CRUD
    ss = client.post(
        "/api/attack-monitoring/saved-searches",
        json={"name": "Critical SQLi", "filters": {"severity": "CRITICAL"}},
        headers=headers,
    )
    assert ss.status_code == 201
    sid = ss.json()["saved_search"]["id"]
    listed = client.get("/api/attack-monitoring/saved-searches", headers=headers).json()["saved_searches"]
    assert len(listed) == 1
    assert listed[0]["name"] == "Critical SQLi"
    assert client.delete(f"/api/attack-monitoring/saved-searches/{sid}", headers=headers).status_code == 200

    # Custom table preferences save & retrieve
    put_pref = client.put(
        "/api/attack-monitoring/table-prefs",
        json={"table_key": "unified_events", "preferences": {"visible": ["timestamp", "source_ip"], "widths": {"source_ip": 150}}},
        headers=headers,
    )
    assert put_pref.status_code == 200
    get_pref = client.get("/api/attack-monitoring/table-prefs?table_key=unified_events", headers=headers).json()
    assert get_pref["preferences"]["visible"] == ["timestamp", "source_ip"]


def test_incident_correlation_workflow_false_positive_and_org_isolation(client, monkeypatch):
    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    org_a = register_and_login(client, "inc-orga@test.com")
    org_b = register_and_login(client, "inc-orgb@test.com")
    h_a = {"Authorization": f"Bearer {org_a['access_token']}"}
    h_b = {"Authorization": f"Bearer {org_b['access_token']}"}

    # Trigger 2 related attacks from 203.0.113.90 against shop.example.com in Org A
    for q in ["q=1' OR '1'='1", "q=<script>alert(1)</script>"]:
        client.post(
            "/api/waf/inspect",
            json={"website_domain": "shop.example.com", "source_ip": "203.0.113.90", "method": "GET", "endpoint": "/search", "query": q},
            headers=h_a,
        )

    # Normal allowed events must NOT form an incident on their own
    client.post(
        "/api/waf/inspect",
        json={"website_domain": "shop.example.com", "source_ip": "198.51.100.200", "method": "GET", "endpoint": "/home", "query": ""},
        headers=h_a,
    )

    inc_res = client.get("/api/incidents", headers=h_a)
    assert inc_res.status_code == 200
    incs = inc_res.json()["incidents"]
    assert any(i["source_ip"] == "203.0.113.90" for i in incs)
    assert not any(i["source_ip"] == "198.51.100.200" for i in incs)
    target_inc = next(i for i in incs if i["source_ip"] == "203.0.113.90")
    assert target_inc["plain_english"]["what_happened"]

    # Org B MUST NOT see Org A's incident
    assert client.get(f"/api/incidents/{target_inc['id']}", headers=h_b).status_code == 404
    incs_b = client.get("/api/incidents", headers=h_b).json()["incidents"]
    assert not any(i["source_ip"] == "203.0.113.90" for i in incs_b)

    # Mark False Positive requires reason
    no_reason = client.patch(
        f"/api/incidents/{target_inc['id']}",
        json={"status": "False Positive", "false_positive_reason": ""},
        headers=h_a,
    )
    assert no_reason.status_code == 400
    ok_fp = client.patch(
        f"/api/incidents/{target_inc['id']}",
        json={"status": "False Positive", "false_positive_reason": "Authorized penetration test"},
        headers=h_a,
    )
    assert ok_fp.status_code == 200
    assert ok_fp.json()["incident"]["status"] == "False Positive"


def test_rbac_four_roles_and_audit_logs(client):
    super_admin = register_and_login(client, "super@rbac.com")
    h_super = {"Authorization": f"Bearer {super_admin['access_token']}"}

    # Create Security Admin, Security Analyst, and Read-Only Viewer
    for email, role in [
        ("secadmin@rbac.com", "security_admin"),
        ("analyst@rbac.com", "security_analyst"),
        ("viewer@rbac.com", "viewer"),
    ]:
        r = client.post(
            "/api/users",
            json={"full_name": role, "email": email, "password": "StrongPassword!123", "role": role},
            headers=h_super,
        )
        assert r.status_code == 201

    def _login(em):
        res = client.post("/api/auth/login", json={"email": em, "password": "StrongPassword!123"})
        assert res.status_code == 200
        return {"Authorization": f"Bearer {res.json()['access_token']}"}

    h_sec_admin = _login("secadmin@rbac.com")
    h_analyst = _login("analyst@rbac.com")
    h_viewer = _login("viewer@rbac.com")

    # Viewer can read overview & reports, blocked from modifying policy/users
    assert client.get("/api/attack-monitoring/overview", headers=h_viewer).status_code == 200
    assert client.get("/api/reports?period=daily", headers=h_viewer).status_code == 200
    assert client.patch("/api/firewall/mode", json={"mode": "monitoring"}, headers=h_viewer).status_code == 403
    assert client.get("/api/users", headers=h_viewer).status_code == 403

    # Security Analyst cannot change firewall policy or user list, CAN view notifications
    assert client.patch("/api/firewall/mode", json={"mode": "monitoring"}, headers=h_analyst).status_code == 403
    assert client.get("/api/users", headers=h_analyst).status_code == 403
    assert client.get("/api/notifications", headers=h_analyst).status_code == 200

    # Security Admin CAN switch firewall mode, CANNOT list/create users
    assert client.patch("/api/firewall/mode", json={"mode": "monitoring"}, headers=h_sec_admin).status_code == 200
    assert client.get("/api/users", headers=h_sec_admin).status_code == 403

    # Audit logs recorded user creation, logins, and firewall mode switch
    logs = client.get("/api/audit-logs", headers=h_super)
    assert logs.status_code == 200
    actions = {item["action"] for item in logs.json()["audit_logs"]}
    assert {"user_created", "login_success", "firewall_mode_switched"}.issubset(actions)


def test_threat_intel_discovery_health_notifications_and_csv_reports(client):
    reg = register_and_login(client, "intel-disc@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Normal connection IP must remain Neutral / Observed (never Malicious)
    norm_res = client.post(
        "/api/waf/inspect",
        json={"website_domain": "shop.example.com", "source_ip": "198.51.100.12", "method": "GET", "endpoint": "/products", "query": "category=electronics&page=1"},
        headers=headers,
    )
    assert norm_res.status_code == 200
    assert norm_res.json().get("action_taken") == "allowed"
    ti = client.get("/api/threat-intel", headers=headers).json()
    neutral = next(i for i in ti["indicators"] if i["indicator"] == "198.51.100.12")
    assert neutral["reputation"] == "Neutral / Observed"

    # Blocking requires confirm=True and creates audit log
    unconfirmed = client.post(
        "/api/threat-intel/blocklist",
        json={"ip": "203.0.113.250", "reason": "Confirmed scanner", "confirm": False},
        headers=headers,
    )
    assert unconfirmed.status_code == 400
    confirmed = client.post(
        "/api/threat-intel/blocklist",
        json={"ip": "203.0.113.250", "reason": "Confirmed scanner", "confirm": True},
        headers=headers,
    )
    assert confirmed.status_code == 200
    assert "203.0.113.250" in confirmed.json()["blocklist"]

    # Unconfigured external providers report Not Configured rather than fake scores
    lookup = client.post("/api/threat-intel/lookup/203.0.113.250", headers=headers).json()
    assert len(lookup["provider_results"]) >= 1
    assert all(p["configured"] is False for p in lookup["provider_results"])

    # Network Discovery & Host Profile preserve Unknown metadata honestly
    disc = client.get("/api/discovery/hosts", headers=headers).json()
    assert len(disc["hosts"]) >= 1
    prof = client.get(f"/api/discovery/hosts/{disc['hosts'][0]['host_key']}", headers=headers).json()
    assert prof["vulnerability_status"]["status"] == "Unknown"

    # System Health Dashboard returns real operational health
    health = client.get("/api/system/health-dashboard", headers=headers).json()
    assert health["health_status"] in ("Healthy", "Warning", "Critical", "Offline")
    assert health["services"]["packet_capture"]["status"] == "Not Implemented"

    # CSV Report export returns valid text/csv
    csv_resp = client.get("/api/reports/csv?period=daily&report_type=summary", headers=headers)
    assert csv_resp.status_code == 200
    assert "Event ID,Timestamp,Source IP" in csv_resp.text

    # Active connections & suspicious_all filter consistency
    from app.db.database import get_db

    org_id = reg["user"]["org_id"]
    with get_db() as db:
        db.execute(
            "INSERT INTO active_proxy_tunnels (org_id, domain, port, source_ip, source_port, remote_ip, protocol) VALUES (?, 'chatgpt.com', 443, '127.0.0.1', 55112, '104.18.32.47', 'HTTPS')",
            (org_id,),
        )
    ov_conn = client.get("/api/attack-monitoring/overview?search=chatgpt.com", headers=headers).json()
    assert any("chatgpt.com" in c["destination_ip"] for c in ov_conn["active_connections"])

    ov_susp = client.get("/api/attack-monitoring/overview?detection_status=suspicious_all", headers=headers).json()
    assert ov_susp["summary_cards"]["suspicious_events"] == ov_susp["live_traffic"]["total"]
