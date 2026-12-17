"""Tests for Real LAN Device Discovery, OUI Lookup, Duplicate IP Alerts, Port Inspection & Windows Firewall Integration."""

from __future__ import annotations

from conftest import register_and_login

from app.modules.lan_scanner import infer_device_type, lookup_mac_vendor, normalize_mac
from app.modules.windows_firewall import parse_netsh_profiles, parse_pfirewall_log


_TEST_INTERFACES = [
    {
        "name": "Wireless LAN adapter Wi-Fi",
        "ip_address": "192.168.10.25",
        "subnet_mask": "255.255.255.0",
        "cidr": "192.168.10.0/24",
        "gateway": "192.168.10.1",
        "is_virtual": False,
        "is_primary": True,
    }
]


def test_oui_vendor_and_device_type_inference():
    assert normalize_mac("28-cd-c1-11-22-33") == "28:CD:C1:11:22:33"
    assert lookup_mac_vendor("28:CD:C1:11:22:33") == "Raspberry Pi"
    assert lookup_mac_vendor("50:C7:BF:AA:BB:CC") == "TP-Link"
    assert "Randomized MAC" in lookup_mac_vendor("02:11:22:33:44:55")

    assert infer_device_type(is_gateway=True, hostname="Unknown", manufacturer="TP-Link") == "Router"
    assert infer_device_type(is_gateway=False, hostname="esp-sensor", manufacturer="Espressif (IoT)") == "IoT"
    assert infer_device_type(is_gateway=False, hostname="DESKTOP-LAB", manufacturer="Dell") == "PC"
    assert infer_device_type(is_gateway=False, hostname="Unknown", manufacturer="Unknown") == "Unknown"


def test_windows_firewall_parsers():
    sample_netsh = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
LogAllowedConnections                 Disable
LogDroppedPackets                     Enable
FileName                              C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
"""
    profiles = parse_netsh_profiles(sample_netsh)
    assert len(profiles) == 2
    assert profiles[0]["profile"] == "Domain"
    assert profiles[0]["state"] == "ON"
    assert profiles[0]["log_dropped_packets"] == "Enable"

    sample_log = """
#Version: 1.5
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path
2026-12-14 07:00:01 DROP TCP 192.168.10.99 192.168.10.25 55412 445 52 S 1 0 64240 - - - RECEIVE
2026-12-14 07:00:05 ALLOW TCP 192.168.10.25 1.1.1.1 55420 443 60 S 1 0 64240 - - - SEND
"""
    parsed = parse_pfirewall_log(override_log_text=sample_log)
    assert parsed["log_available"] is True
    assert parsed["dropped_count"] == 1
    assert len(parsed["entries"]) == 2
    assert parsed["entries"][1]["action"] == "Blocked"
    assert parsed["entries"][1]["destination_port"] == 445


def test_lan_discovery_lifecycle_duplicate_ip_and_device_management(client):
    auth = register_and_login(client, "soc@lan.test")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    # 1. Ownership authorization must be enforced before scanning
    unauth = client.post("/api/discovery/scan-lan", json={"authorized": False}, headers=headers)
    assert unauth.status_code == 400

    # 2. Initial authorized LAN scan
    scan1_neighbors = [
        {"ip_address": "192.168.10.1", "mac_address": "50:C7:BF:01:02:03", "observed_macs": ["50:C7:BF:01:02:03"], "hostname": "router.lan"},
        {"ip_address": "192.168.10.25", "mac_address": "00:26:B9:AA:BB:CC", "observed_macs": ["00:26:B9:AA:BB:CC"], "hostname": "WORKSTATION"},
        {"ip_address": "192.168.10.44", "mac_address": "99:88:77:66:55:44", "observed_macs": ["99:88:77:66:55:44"], "hostname": "Unknown"},
    ]
    r1 = client.post(
        "/api/discovery/scan-lan",
        json={"authorized": True, "override_interfaces": _TEST_INTERFACES, "override_neighbors": scan1_neighbors},
        headers=headers,
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["scan_completed"] is True
    assert len(d1["devices"]) == 3
    assert len(d1["newly_connected"]) == 3

    by_ip = {item["ip_address"]: item for item in d1["devices"]}
    assert by_ip["192.168.10.1"]["device_type"] == "Router"
    assert by_ip["192.168.10.1"]["manufacturer"] == "TP-Link"
    assert by_ip["192.168.10.44"]["is_unknown"] is True

    # 3. Second scan: .44 disconnects, and .1 reports duplicate MAC conflict
    scan2_neighbors = [
        {"ip_address": "192.168.10.1", "mac_address": "50:C7:BF:01:02:03", "observed_macs": ["50:C7:BF:01:02:03", "AA:BB:CC:DD:EE:FF"], "hostname": "router.lan"},
        {"ip_address": "192.168.10.25", "mac_address": "00:26:B9:AA:BB:CC", "observed_macs": ["00:26:B9:AA:BB:CC"], "hostname": "WORKSTATION"},
    ]
    r2 = client.post(
        "/api/discovery/scan-lan",
        json={"authorized": True, "override_interfaces": _TEST_INTERFACES, "override_neighbors": scan2_neighbors},
        headers=headers,
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert len(d2["disconnected"]) == 1
    assert d2["disconnected"][0]["ip_address"] == "192.168.10.44"
    assert len(d2["duplicate_ips"]) == 1
    assert d2["duplicate_ips"][0]["ip_address"] == "192.168.10.1"

    # 4. Authorized port inspection flags suspicious ports (Telnet 23, SMB 445)
    assert client.post("/api/discovery/devices/192.168.10.44/scan-ports", json={"authorized": False}, headers=headers).status_code == 400
    port_res = client.post(
        "/api/discovery/devices/192.168.10.44/scan-ports",
        json={"authorized": True, "override_open_ports": [23, 80, 445]},
        headers=headers,
    )
    assert port_res.status_code == 200
    pdata = port_res.json()
    assert pdata["open_ports"] == [23, 80, 445]
    assert {s["port"] for s in pdata["suspicious_ports"]} == {23, 445}

    # 5. Allowlist / Remove Allowlist / Confirmation-gated Block
    assert client.post("/api/discovery/devices/192.168.10.44/allowlist", headers=headers).status_code == 200
    assert client.delete("/api/discovery/devices/192.168.10.44/allowlist", headers=headers).status_code == 200

    # Never auto-block without explicit confirmation
    assert client.post("/api/discovery/devices/192.168.10.44/block", json={"confirm": False}, headers=headers).status_code == 400
    blk = client.post(
        "/api/discovery/devices/192.168.10.44/block",
        json={"confirm": True, "reason": "Unauthorized Telnet/SMB host"},
        headers=headers,
    )
    assert blk.status_code == 200
    assert blk.json()["status"] == "blocklisted"

    dash = client.get("/api/discovery/lan-dashboard", headers=headers)
    assert dash.status_code == 200
    dash_data = dash.json()
    assert dash_data["kpis"]["total_devices"] == 3
    assert dash_data["kpis"]["online_devices"] == 2
    assert dash_data["kpis"]["offline_devices"] == 1
    assert "firewall_monitoring" in dash_data

    # 6. Multi-tenant org isolation: second org must not see Org 1's LAN devices
    auth_other = register_and_login(client, "other@org2.test")
    other_headers = {"Authorization": f"Bearer {auth_other['access_token']}"}
    other_dash = client.get("/api/discovery/lan-dashboard", headers=other_headers)
    assert other_dash.status_code == 200
    assert other_dash.json()["kpis"]["total_devices"] == 0
