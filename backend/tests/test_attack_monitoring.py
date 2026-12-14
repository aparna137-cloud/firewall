"""Tests for the unified Attack Monitoring & Threat Analysis API (Phase 5)."""

import sqlite3
from tests.conftest import register_and_login


def test_legacy_security_events_migration_preserves_existing_rows(tmp_path):
    from app.db.database import get_db, init_db

    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE organizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            plan TEXT NOT NULL DEFAULT 'cloud',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL,
            website_id INTEGER,
            website_domain TEXT NOT NULL DEFAULT '',
            source_ip TEXT NOT NULL,
            method TEXT NOT NULL DEFAULT 'GET',
            endpoint TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score REAL NOT NULL DEFAULT 0,
            ml_anomaly_score REAL NOT NULL DEFAULT 0,
            matched_rule TEXT NOT NULL DEFAULT '',
            action_taken TEXT NOT NULL,
            false_positive_mitigated INTEGER NOT NULL DEFAULT 0,
            sanitized_snippet TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute("INSERT INTO organizations (id, name) VALUES (1, 'Legacy Org')")
    conn.execute(
        """
        INSERT INTO security_events (
            org_id, website_domain, source_ip, method, endpoint, attack_type, risk_level, risk_score, matched_rule, action_taken
        ) VALUES (1, 'shop.example.com', '203.0.113.10', 'GET', '/login', 'SQL Injection', 'critical', 92.0, 'CRS-942100', 'blocked')
        """
    )
    conn.commit()
    conn.close()

    url = f"sqlite:///{db_file}"
    init_db(url)

    with get_db(url) as db:
        row = db.fetchone("SELECT * FROM security_events WHERE id = 1")
        assert row is not None
        assert row["source_ip"] == "203.0.113.10"
        for col in (
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "direction",
            "packet_count",
            "detection_status",
            "enforcement_status",
        ):
            assert col in row


def test_attack_monitoring_overview_consistency_protocols_matrix_and_filters(client, monkeypatch):
    from app.modules.system_monitor import reset_system_monitor_state

    reset_system_monitor_state()
    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    reg = register_and_login(client, "atk-mon-p5@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    clean = client.get("/api/attack-monitoring/overview", headers=headers)
    assert clean.status_code == 200
    clean_body = clean.json()
    assert clean_body["summary_cards"]["total_attacks"] == 0
    assert clean_body["plain_english_panel"]["status_level"] == "safe"
    assert len(clean_body["protocols"]) == 10
    proto_map = {p["protocol"]: p for p in clean_body["protocols"]}
    assert proto_map["ICMP"]["default_port"] is None
    assert "N/A" in proto_map["ICMP"]["port_label"]
    assert proto_map["IP"]["default_port"] is None

    # Unsupported detection categories explicitly state Not Monitored
    matrix_map = {m["attack_type"]: m for m in clean_body["detection_matrix"]}
    for unsupported in ("SYN Flood", "UDP Flood", "ICMP Flood", "DNS Tunneling", "Brute Force", "IP Spoofing"):
        assert matrix_map[unsupported]["supported"] is False
        assert "Not Monitored" in matrix_map[unsupported]["coverage_note"]
    for supported in ("SQL Injection", "XSS", "Path Traversal", "HTTP Flood", "Port Scanning"):
        assert matrix_map[supported]["supported"] is True

    # Real WAF Confirmed Attack (Blocked) + Passive System Scan Potential Attack (Alert Generated)
    insp = client.post(
        "/api/waf/inspect",
        json={
            "website_domain": "shop.example.com",
            "source_ip": "203.0.113.88",
            "method": "POST",
            "endpoint": "/login",
            "query": "user=admin' OR '1'='1",
        },
        headers=headers,
    )
    assert insp.status_code == 200

    scan_conns = [
        {
            "protocol": "TCP",
            "local_addr": "10.0.0.10",
            "local_port": p,
            "remote_addr": "192.0.2.99",
            "remote_port": 50000 + p,
            "state": "SYN_RCVD",
            "pid": 4,
            "process_name": "System",
        }
        for p in range(9001, 9007)
    ]
    sys_scan = client.post("/api/system/scan", json={"connections": scan_conns}, headers=headers)
    assert sys_scan.status_code == 200

    live = client.get("/api/attack-monitoring/overview", headers=headers).json()
    cards = live["summary_cards"]
    assert cards["total_attacks"] == 2
    assert cards["blocked_attacks"] == 1  # Only WAF block counts as Blocked; passive scan is Alert Generated
    assert live["plain_english_panel"]["status_level"] == "attention"

    sev_sum = sum(item["count"] for item in live["charts"]["attacks_by_severity"])
    assert sev_sum == cards["total_attacks"]

    port_scan_row = next(m for m in live["detection_matrix"] if m["attack_type"] == "Port Scanning")
    assert port_scan_row["detected_count"] == 1
    assert port_scan_row["suspicious_count"] == 1  # 6 ports -> Potential Attack

    tcp_only = client.get("/api/attack-monitoring/overview?protocol=TCP&search=192.0.2.99", headers=headers).json()
    assert tcp_only["summary_cards"]["total_attacks"] == 1
    assert tcp_only["detected_attacks"][0]["attack_name"] == "Port Scanning"
    assert tcp_only["detected_attacks"][0]["firewall_action"] == "Alert Generated"
    assert tcp_only["detected_attacks"][0]["direction"] == "inbound"

    # available_attack_types must stay populated even when filtering by a single attack type or zero-match severity
    filtered_by_type = client.get(
        "/api/attack-monitoring/overview?attack_type=Port%20Scanning", headers=headers
    ).json()
    assert filtered_by_type["summary_cards"]["total_attacks"] == 1
    assert set(filtered_by_type["available_attack_types"]) == {"SQL Injection", "Port Scanning"}

    # Transport/network rollups & filtering (HTTP SQLi travels over TCP and IP)
    ip_view = client.get("/api/attack-monitoring/overview?protocol=IP", headers=headers).json()
    assert ip_view["summary_cards"]["total_attacks"] == 2
    ip_proto = next(p for p in live["protocols"] if p["protocol"] == "IP")
    tcp_proto = next(p for p in live["protocols"] if p["protocol"] == "TCP")
    assert ip_proto["observed_count"] >= 2
    assert tcp_proto["observed_count"] >= 2

    # blocked_all matches Blocked / Dropped / Connection Refused, and overflowing page clamps cleanly
    stopped_only = client.get("/api/attack-monitoring/overview?action=blocked_all&page=99", headers=headers).json()
    assert stopped_only["summary_cards"]["total_attacks"] == 1
    assert stopped_only["live_traffic"]["page"] == 1
    assert len(stopped_only["live_traffic"]["items"]) == 1

    # source=sockets separates live sockets cleanly from stored events
    monkeypatch.setattr(
        "app.modules.attack_monitoring.collect_system_telemetry",
        lambda: {
            "telemetry_available": True,
            "connections": [
                {
                    "protocol": "TCP",
                    "local_addr": "10.0.0.10",
                    "local_port": 54321,
                    "remote_addr": "93.184.216.34",
                    "remote_port": 443,
                    "state": "ESTABLISHED",
                    "pid": 2000,
                    "process_name": "browser.exe",
                }
            ],
            "process_count": 1,
            "scanned_at": "2026-12-12T00:00:00+00:00",
        },
    )
    sockets_only = client.get("/api/attack-monitoring/overview?source=sockets", headers=headers).json()
    assert sockets_only["live_traffic"]["total"] == 1
    assert sockets_only["live_traffic"]["items"][0]["attack_name"] == "Active System Socket"
