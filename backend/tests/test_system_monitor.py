"""Tests for Whole-System Host, Process, and Network Attack Monitoring (Phase 5 accuracy)."""

from tests.conftest import register_and_login


def test_system_scan_direction_ports_passive_actions_and_port_scan(client, monkeypatch):
    from app.modules.system_monitor import reset_system_monitor_state

    reset_system_monitor_state()
    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    reg = register_and_login(client, "sysmon-p5@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    upd = client.put(
        "/api/firewall/settings",
        json={
            "mode": "blocking",
            "rate_limit_requests": 60,
            "rate_limit_window_seconds": 60,
            "ip_block_duration_seconds": 300,
            "ip_allowlist": [],
            "ip_blocklist": ["198.51.100.77"],
            "blocked_ports": [2222],
            "ml_sensitivity": 0.65,
            "auto_response_enabled": True,
            "auto_ban_high_risk_ips": True,
        },
        headers=headers,
    )
    assert upd.status_code == 200

    connections = [
        # Normal outbound HTTPS connection
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 51001,
            "remote_addr": "93.184.216.34",
            "remote_port": 443,
            "state": "ESTABLISHED",
            "pid": 1200,
            "process_name": "chrome.exe",
        },
        # PID 0 / TIME_WAIT to blocklisted IP MUST be ignored
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 57673,
            "remote_addr": "198.51.100.77",
            "remote_port": 443,
            "state": "TIME_WAIT",
            "pid": 0,
            "process_name": "[System Process]",
        },
        # Active outbound connection from real PID to blocklisted IP -> outbound direction, Alert Generated, low severity
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 51004,
            "remote_addr": "198.51.100.77",
            "remote_port": 8443,
            "state": "ESTABLISHED",
            "pid": 3400,
            "process_name": "curl.exe",
        },
        # High-risk C2 port (4444)
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 51002,
            "remote_addr": "203.0.113.44",
            "remote_port": 4444,
            "state": "ESTABLISHED",
            "pid": 3100,
            "process_name": "unknown.exe",
        },
        # Shell binary outbound connection
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 51003,
            "remote_addr": "203.0.113.55",
            "remote_port": 80,
            "state": "ESTABLISHED",
            "pid": 3200,
            "process_name": "powershell.exe",
        },
        # Blocked port listener
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 2222,
            "remote_addr": "0.0.0.0",
            "remote_port": 0,
            "state": "LISTEN",
            "pid": 3300,
            "process_name": "backdoor.exe",
        },
    ]

    # Outbound browser connections to 1.1.1.1:443 across 7 ephemeral ports must NOT trigger SYS-PORT-SCAN
    for p in range(52001, 52008):
        connections.append(
            {
                "protocol": "TCP",
                "local_addr": "10.142.167.11",
                "local_port": p,
                "remote_addr": "1.1.1.1",
                "remote_port": 443,
                "state": "ESTABLISHED",
                "pid": 1200,
                "process_name": "brave.exe",
            }
        )

    # Inbound port-scan SYN_RCVD probes from 192.0.2.200 across 6 local ports
    for p in range(8001, 8007):
        connections.append(
            {
                "protocol": "TCP",
                "local_addr": "10.142.167.11",
                "local_port": p,
                "remote_addr": "192.0.2.200",
                "remote_port": 49000 + p,
                "state": "SYN_RCVD",
                "pid": 4,
                "process_name": "System",
            }
        )

    scan = client.post("/api/system/scan", json={"connections": connections}, headers=headers)
    assert scan.status_code == 200
    body = scan.json()
    findings_by_rule = {f["rule_code"]: f for f in body["findings"]}
    assert set(findings_by_rule.keys()) == {
        "SYS-C2-PORT",
        "SYS-LOLBIN-NET",
        "SYS-PORT-BLOCK",
        "SYS-IP-BLOCK",
        "SYS-PORT-SCAN",
    }

    # Verify outbound direction & passive reporting on SYS-IP-BLOCK
    ip_block = findings_by_rule["SYS-IP-BLOCK"]
    assert ip_block["direction"] == "outbound"
    assert ip_block["source_ip"] == "10.142.167.11"
    assert ip_block["source_port"] == 51004
    assert ip_block["destination_ip"] == "198.51.100.77"
    assert ip_block["destination_port"] == 8443
    assert ip_block["detection_status"] == "Blocked Policy Connection"
    assert ip_block["enforcement_status"] == "Alert Generated"
    assert ip_block["risk_level"] == "low"

    # Verify inbound direction on SYS-PORT-SCAN
    pscan = findings_by_rule["SYS-PORT-SCAN"]
    assert pscan["direction"] == "inbound"
    assert pscan["source_ip"] == "192.0.2.200"
    assert pscan["destination_ip"] == "127.0.0.1"
    assert pscan["enforcement_status"] == "Alert Generated"

    # Verify passive monitor did NOT auto-ban public IPs into ip_blocklist
    cfg_after = client.get("/api/firewall/settings", headers=headers).json()["config"]
    assert "1.1.1.1" not in cfg_after["ip_blocklist"]
    assert "192.0.2.200" not in cfg_after["ip_blocklist"]

    # Verify Attack Monitoring overview reports passive socket events as Alert Generated (not Blocked)
    ov = client.get("/api/attack-monitoring/overview", headers=headers).json()
    assert ov["summary_cards"]["blocked_attacks"] == 0
    assert ov["summary_cards"]["critical"] == 0


def test_system_scan_deduplicates_persistent_sockets_and_accumulates_window(client, monkeypatch):
    from app.modules.system_monitor import reset_system_monitor_state, run_system_scan

    reset_system_monitor_state()
    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    reg = register_and_login(client, "sysmon-dedup@test.com")
    org_id = reg["user"]["org_id"]

    persistent_conn = [
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": 55001,
            "remote_addr": "203.0.113.44",
            "remote_port": 4444,
            "state": "ESTABLISHED",
            "pid": 4100,
            "process_name": "nc.exe",
        }
    ]
    first = run_system_scan(org_id=org_id, override_connections=persistent_conn, deduplicate=True)
    second = run_system_scan(org_id=org_id, override_connections=persistent_conn, deduplicate=True)
    assert first["logged_events"] == 1
    assert second["logged_events"] == 0

    # Time-windowed multi-port scan across two snapshots (3 ports + 2 ports = 5 distinct ports within 60s)
    snap1 = [
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": p,
            "remote_addr": "198.51.100.250",
            "remote_port": 41000 + p,
            "state": "SYN_RCVD",
            "pid": 4,
            "process_name": "System",
        }
        for p in (21, 22, 23)
    ]
    snap2 = [
        {
            "protocol": "TCP",
            "local_addr": "10.142.167.11",
            "local_port": p,
            "remote_addr": "198.51.100.250",
            "remote_port": 41000 + p,
            "state": "SYN_RCVD",
            "pid": 4,
            "process_name": "System",
        }
        for p in (80, 443)
    ]
    r1 = run_system_scan(org_id=org_id, override_connections=snap1, deduplicate=True)
    assert not any(f["rule_code"] == "SYS-PORT-SCAN" for f in r1["findings"])
    r2 = run_system_scan(org_id=org_id, override_connections=snap2, deduplicate=True)
    assert any(f["rule_code"] == "SYS-PORT-SCAN" for f in r2["findings"])
