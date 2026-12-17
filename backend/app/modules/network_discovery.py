"""Enterprise Network Discovery, Host Profiles & Host-Event Relationship Map (Phase 6)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import os
import platform
import socket
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.core.rbac import record_audit_log
from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import require_permission
from app.modules.lan_scanner import (
    detect_local_interfaces,
    inspect_device_ports,
    list_lan_devices,
    scan_lan_network,
)
from app.modules.logging_service import record_security_event
from app.modules.system_monitor import collect_system_telemetry
from app.modules.windows_firewall import (
    apply_os_block_rule,
    get_combined_firewall_logs,
    get_live_connections_breakdown,
    remove_os_block_rule,
)


router = APIRouter(prefix="/api/discovery", tags=["Network Discovery & Host Profiles"])

_PORT_SERVICE_HINT = {
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS/TLS",
    3306: "MySQL",
    5173: "Vite Dev UI",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "SentinelWAF API",
    8080: "SentinelWAF Proxy",
}
_SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _build_discovered_hosts(org_id: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Assemble real host inventory and relationship map from DB events + live OS sockets."""
    with get_db() as db:
        events = db.fetchall(
            """
            SELECT id, source_ip, destination_ip, website_domain, source_port, destination_port,
                   protocol, direction, attack_type, risk_level, detection_status,
                   enforcement_status, endpoint, created_at
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 2000
            """,
            (org_id,),
        )
        incidents = db.fetchall(
            "SELECT id, incident_code, title, severity, status, source_ip, target_host FROM security_events WHERE 0",  # dummy replaced below
        ) if False else db.fetchall(
            "SELECT id, incident_code, title, severity, status, source_ip, target_host, last_seen FROM security_incidents WHERE org_id = ? ORDER BY id DESC",
            (org_id,),
        )

    telemetry = collect_system_telemetry()
    conns = telemetry.get("connections") or []
    local_hostname = socket.gethostname() or "Unknown"
    local_os = f"{platform.system()} {platform.release()}".strip() if os.name in ("nt", "posix") else "Unknown"
    now_iso = telemetry.get("scanned_at") or datetime.now(timezone.utc).isoformat()

    hosts: dict[str, dict[str, Any]] = {}

    def _get_host(key: str, ts: str) -> dict[str, Any]:
        is_local = key in ("127.0.0.1", "::1", "0.0.0.0")
        return hosts.setdefault(
            key,
            {
                "host_key": key,
                "ip_address": key if any(ch.isdigit() for ch in key) or ":" in key else "Unknown",
                "hostname": local_hostname if is_local else (key if "." in key and not key.replace(".", "").isdigit() else "Unknown"),
                "mac_address": "Unknown",
                "os_name": local_os if is_local else "Unknown",
                "device_type": "Local Firewall Host" if is_local else "Unknown",
                "open_ports": set(),
                "services": set(),
                "applications": set(),
                "event_count": 0,
                "attack_count": 0,
                "blocked_count": 0,
                "max_severity": "INFO",
                "first_seen": ts,
                "last_seen": ts,
                "related_incident_ids": set(),
            },
        )

    edge_counts: dict[tuple[str, str], dict[str, Any]] = {}

    for ev in events:
        ts = str(ev.get("created_at") or now_iso)
        src = str(ev.get("source_ip") or "").strip() or "127.0.0.1"
        dst = str(ev.get("destination_ip") or ev.get("website_domain") or "").strip()
        at = str(ev.get("attack_type") or "None")
        lvl = str(ev.get("risk_level") or "info").upper()
        enf = str(ev.get("enforcement_status") or "")

        h_src = _get_host(src, ts)
        h_src["event_count"] += 1
        if ts < h_src["first_seen"]:
            h_src["first_seen"] = ts
        if ts > h_src["last_seen"]:
            h_src["last_seen"] = ts
        if at != "None":
            h_src["attack_count"] += 1
            if _SEV_RANK.get(lvl, 0) > _SEV_RANK.get(h_src["max_severity"], 0):
                h_src["max_severity"] = lvl
        if enf in ("Blocked", "Dropped", "Connection Refused"):
            h_src["blocked_count"] += 1

        if dst and not dst.startswith(("system:", "host:")):
            h_dst = _get_host(dst, ts)
            h_dst["event_count"] += 1
            if ts < h_dst["first_seen"]:
                h_dst["first_seen"] = ts
            if ts > h_dst["last_seen"]:
                h_dst["last_seen"] = ts
            if at != "None":
                h_dst["attack_count"] += 1
                if _SEV_RANK.get(lvl, 0) > _SEV_RANK.get(h_dst["max_severity"], 0):
                    h_dst["max_severity"] = lvl
            edge = edge_counts.setdefault(
                (src, dst),
                {"source": src, "target": dst, "events": 0, "attacks": 0, "blocked": 0, "protocols": set()},
            )
            edge["events"] += 1
            if at != "None":
                edge["attacks"] += 1
            if enf in ("Blocked", "Dropped", "Connection Refused"):
                edge["blocked"] += 1
            if ev.get("protocol"):
                edge["protocols"].add(str(ev["protocol"]))

    # Attach strictly observed live LISTEN ports and running process names from OS sockets
    for c in conns:
        l_addr = str(c.get("local_addr") or "127.0.0.1")
        r_addr = str(c.get("remote_addr") or "").strip()
        l_port = int(c.get("local_port") or 0)
        state = str(c.get("state") or "").upper()
        proc = str(c.get("process_name") or "").strip()

        h_local = _get_host("127.0.0.1" if l_addr in ("0.0.0.0", "::") else l_addr, now_iso)
        if state == "LISTEN" and l_port > 0:
            h_local["open_ports"].add(l_port)
            if l_port in _PORT_SERVICE_HINT:
                h_local["services"].add(_PORT_SERVICE_HINT[l_port])
        if proc and not proc.startswith("pid-"):
            h_local["applications"].add(proc)
        if r_addr and r_addr not in ("*", "0.0.0.0", "::"):
            _get_host(r_addr, now_iso)

    for inc in incidents:
        for key in (inc.get("source_ip"), inc.get("target_host")):
            if key and key in hosts:
                hosts[key]["related_incident_ids"].add(inc["id"])

    hosts_out = []
    for key, h in hosts.items():
        if h["max_severity"] in ("CRITICAL", "HIGH"):
            sec_status = "At Risk / Threats Observed"
        elif h["attack_count"] > 0:
            sec_status = "Watch / Suspicious Activity"
        else:
            sec_status = "Healthy / Monitored"
        hosts_out.append({
            "host_key": h["host_key"],
            "ip_address": h["ip_address"],
            "hostname": h["hostname"],
            "mac_address": h["mac_address"],
            "os_name": h["os_name"],
            "device_type": h["device_type"],
            "open_ports": sorted(h["open_ports"]),
            "services": sorted(h["services"]),
            "applications": sorted(h["applications"]),
            "event_count": h["event_count"],
            "attack_count": h["attack_count"],
            "blocked_count": h["blocked_count"],
            "risk_level": h["max_severity"],
            "security_status": sec_status,
            "incident_count": len(h["related_incident_ids"]),
            "first_seen": h["first_seen"],
            "last_seen": h["last_seen"],
        })

    hosts_out.sort(key=lambda x: (-_SEV_RANK.get(x["risk_level"], 0), -x["attack_count"], -x["event_count"]))

    map_edges = [
        {
            "source": e["source"],
            "target": e["target"],
            "events": e["events"],
            "attacks": e["attacks"],
            "blocked": e["blocked"],
            "protocols": sorted(e["protocols"]),
        }
        for e in sorted(edge_counts.values(), key=lambda x: (-x["attacks"], -x["events"]))[:40]
    ]
    return hosts_out, map_edges, conns


@router.get("/hosts")
def list_discovered_hosts(
    search: str = Query(default=""),
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return discovered hosts and Host-Event relationship graph without fabricated metadata."""
    hosts, edges, _ = _build_discovered_hosts(current_user["org_id"])
    q = search.strip().lower()
    if q:
        hosts = [
            h
            for h in hosts
            if q in h["host_key"].lower()
            or q in h["ip_address"].lower()
            or q in h["hostname"].lower()
            or any(q in app.lower() for app in h["applications"])
        ]
    return {
        "hosts": hosts[:200],
        "network_map": {
            "nodes": hosts[:24],
            "edges": edges[:40],
        },
        "discovery_note": (
            "Host inventory reflects observed network traffic and local OS socket tables. "
            "OS, MAC address, and vulnerabilities are reported as 'Unknown' when unavailable rather than inferred."
        ),
    }


@router.get("/hosts/{host_key}")
def get_host_profile(
    host_key: str,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return full Cisco FMC-style Host Profile for a selected host IP or domain."""
    org_id = current_user["org_id"]
    hosts, _, conns = _build_discovered_hosts(org_id)
    host = next((h for h in hosts if h["host_key"] == host_key or h["ip_address"] == host_key), None)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found in organization telemetry")

    with get_db() as db:
        events = db.fetchall(
            """
            SELECT * FROM security_events
            WHERE org_id = ? AND (source_ip = ? OR destination_ip = ? OR website_domain = ?)
            ORDER BY id DESC
            LIMIT 150
            """,
            (org_id, host_key, host_key, host_key),
        )
        incidents = db.fetchall(
            """
            SELECT * FROM security_incidents
            WHERE org_id = ? AND (source_ip = ? OR target_host = ?)
            ORDER BY id DESC
            LIMIT 50
            """,
            (org_id, host_key, host_key),
        )

    attacks = [e for e in events if e.get("attack_type") != "None"]
    matching_conns = [
        c
        for c in conns
        if str(c.get("local_addr")) == host_key
        or str(c.get("remote_addr")) == host_key
        or (host_key == "127.0.0.1" and str(c.get("local_addr")) in ("127.0.0.1", "0.0.0.0", "::1"))
    ][:80]

    return {
        "host": host,
        "network_connections": matching_conns,
        "associated_events": events,
        "detected_attacks": attacks,
        "related_incidents": incidents,
        "observed_applications": host["applications"],
        "vulnerability_status": {
            "status": "Unknown",
            "detail": "No authenticated CVE/vulnerability scanner is integrated; vulnerabilities are not fabricated.",
        },
    }


class LanScanRequest(BaseModel):
    authorized: bool = False
    interface_name: str | None = None
    override_interfaces: list[dict[str, Any]] | None = None
    override_neighbors: list[dict[str, Any]] | None = None


class PortCheckRequest(BaseModel):
    authorized: bool = False
    override_open_ports: list[int] | None = None


class DeviceBlockRequest(BaseModel):
    confirm: bool = False
    reason: str = Field(default="Administrator-authorized LAN device isolation", max_length=240)


def _validate_ipv4(ip_str: str) -> str:
    try:
        return str(ipaddress.IPv4Address(ip_str.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IPv4 address: {ip_str}") from exc


@router.get("/lan-dashboard")
def get_lan_discovery_dashboard(
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return full real-time LAN Device Discovery & OS Firewall Monitoring snapshot."""
    org_id = current_user["org_id"]
    iface_info = detect_local_interfaces()
    fw_connections = get_live_connections_breakdown()

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        devices = list_lan_devices(db, org_id=org_id)
        fw_logs = get_combined_firewall_logs(db, org_id=org_id, limit=80)
        activity_rows = db.fetchall(
            """
            SELECT substr(created_at, 1, 13) || ':00' AS bucket,
                   COUNT(*) AS total_events,
                   SUM(CASE WHEN LOWER(COALESCE(enforcement_status, action_taken)) IN ('blocked', 'dropped', 'blocked policy connection') THEN 1 ELSE 0 END) AS blocked_events
            FROM security_events
            WHERE org_id = ?
            GROUP BY bucket
            ORDER BY bucket DESC
            LIMIT 12
            """,
            (org_id,),
        )

    activity_rows.reverse()
    total_devices = len(devices)
    online_devices = sum(1 for d in devices if str(d.get("status")) == "Online")
    offline_devices = sum(1 for d in devices if str(d.get("status")) == "Offline")
    unknown_devices = sum(1 for d in devices if bool(d.get("is_unknown")))
    newly_joined = [d for d in devices if bool(d.get("is_newly_joined"))]
    duplicate_ips = [d for d in devices if bool(d.get("duplicate_ip_detected"))]
    suspicious_port_devices = [d for d in devices if d.get("suspicious_ports")]

    active_conns = int(fw_connections.get("total_active_connections") or 0)
    blocked_conns = int(fw_logs.get("blocked_attempts_count") or 0)
    suspicious_alerts = fw_connections.get("suspicious_alerts") or []

    fw_active = bool((fw_logs.get("firewall_status") or {}).get("active"))
    fw_available = bool((fw_logs.get("firewall_status") or {}).get("firewall_available"))
    if duplicate_ips or suspicious_alerts or suspicious_port_devices:
        security_status = "Attention Required"
    elif unknown_devices > 0:
        security_status = "Unknown Devices Present"
    elif fw_available and not fw_active:
        security_status = "Firewall Inactive"
    else:
        security_status = "Protected"

    return {
        "os_info": {
            "os_name": iface_info["os_name"],
            "os_release": iface_info["os_release"],
            "local_hostname": iface_info["local_hostname"],
            "errors": iface_info["errors"],
        },
        "interfaces": iface_info["interfaces"],
        "kpis": {
            "total_devices": total_devices,
            "online_devices": online_devices,
            "offline_devices": offline_devices,
            "unknown_devices": unknown_devices,
            "newly_joined_count": len(newly_joined),
            "duplicate_ip_count": len(duplicate_ips),
            "active_connections": active_conns,
            "blocked_connections": blocked_conns,
            "security_status": security_status,
        },
        "devices": devices,
        "newly_joined_devices": newly_joined,
        "offline_devices": [d for d in devices if str(d.get("status")) == "Offline"],
        "duplicate_ip_alerts": [
            {"ip_address": d["ip_address"], "macs": d["previous_macs"], "hostname": d["hostname"]}
            for d in duplicate_ips
        ],
        "firewall_monitoring": {
            "status": fw_logs["firewall_status"],
            "pfirewall_log": fw_logs["pfirewall_log"],
            "telemetry_available": fw_connections["telemetry_available"],
            "telemetry_error": fw_connections.get("error"),
            "scanned_at": fw_connections.get("scanned_at"),
            "incoming_connections": fw_connections["incoming_connections"],
            "outgoing_connections": fw_connections["outgoing_connections"],
            "listening_ports": fw_connections["listening_ports"],
            "suspicious_alerts": suspicious_alerts,
            "logs": fw_logs["entries"],
        },
        "activity_series": [
            {
                "bucket": r["bucket"],
                "total_events": int(r["total_events"] or 0),
                "blocked_events": int(r["blocked_events"] or 0),
            }
            for r in activity_rows
        ],
    }


@router.post("/scan-lan")
def run_lan_scan(
    payload: LanScanRequest,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Scan an authorized owned local LAN subnet and persist device inventory."""
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorization confirmation ('I own or am authorized to monitor this network') is required before scanning.",
        )
    org_id = current_user["org_id"]
    with get_db() as db:
        result = scan_lan_network(
            db,
            org_id=org_id,
            authorized=payload.authorized,
            interface_name=payload.interface_name,
            override_interfaces=payload.override_interfaces,
            override_neighbors=payload.override_neighbors,
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="lan_scan",
            resource_type="lan_network",
            resource_id=str((result.get("selected_interface") or {}).get("cidr") or ""),
            details={
                "scan_method": result.get("scan_method"),
                "device_count": len(result.get("devices") or []),
                "newly_connected": len(result.get("newly_connected") or []),
                "disconnected": len(result.get("disconnected") or []),
            },
        )
    return result


@router.post("/devices/{ip_address}/scan-ports")
def scan_lan_device_ports(
    ip_address: str,
    payload: PortCheckRequest,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Perform an authorized TCP port check on a single discovered LAN host."""
    ip_clean = _validate_ipv4(ip_address)
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorization confirmation is required before checking open ports on a host.",
        )
    org_id = current_user["org_id"]
    with get_db() as db:
        result = inspect_device_ports(
            db,
            org_id=org_id,
            ip_address=ip_clean,
            authorized=payload.authorized,
            override_open_ports=payload.override_open_ports,
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="lan_device_port_scan",
            resource_type="lan_device",
            resource_id=ip_clean,
            details=result,
        )
    return result


@router.post("/devices/{ip_address}/allowlist")
def allowlist_lan_device(
    ip_address: str,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Allowlist a discovered LAN device IP across LAN inventory and firewall config."""
    ip_clean = _validate_ipv4(ip_address)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone(
            "SELECT ip_allowlist_json, ip_blocklist_json FROM firewall_configs WHERE org_id = ?",
            (org_id,),
        )
        allowlist = json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []
        blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []
        if ip_clean not in allowlist:
            allowlist.append(ip_clean)
        blocklist = [x for x in blocklist if x != ip_clean]
        db.execute(
            "UPDATE firewall_configs SET ip_allowlist_json = ?, ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (json.dumps(allowlist), json.dumps(blocklist), org_id),
        )
        db.execute(
            "UPDATE lan_devices SET allowlisted = 1, blocklisted = 0 WHERE org_id = ? AND ip_address = ?",
            (org_id, ip_clean),
        )
        os_res = remove_os_block_rule(ip_clean)
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="allowlist_lan_device",
            resource_type="lan_device",
            resource_id=ip_clean,
            details=os_res,
        )
    return {"status": "allowlisted", "ip_address": ip_clean, **os_res}


@router.delete("/devices/{ip_address}/allowlist")
def remove_allowlist_lan_device(
    ip_address: str,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Remove a LAN device IP from the allowlist."""
    ip_clean = _validate_ipv4(ip_address)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT ip_allowlist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
        allowlist = [x for x in (json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []) if x != ip_clean]
        db.execute(
            "UPDATE firewall_configs SET ip_allowlist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (json.dumps(allowlist), org_id),
        )
        db.execute(
            "UPDATE lan_devices SET allowlisted = 0 WHERE org_id = ? AND ip_address = ?",
            (org_id, ip_clean),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="remove_allowlist_lan_device",
            resource_type="lan_device",
            resource_id=ip_clean,
        )
    return {"status": "removed_from_allowlist", "ip_address": ip_clean}


@router.post("/devices/{ip_address}/block")
def block_lan_device(
    ip_address: str,
    payload: DeviceBlockRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Administrator-confirmed block of a discovered LAN device (never automatic)."""
    if not payload.confirm:
        raise HTTPException(
            status_code=400,
            detail="Explicit administrator confirmation is required before blocking any device.",
        )
    ip_clean = _validate_ipv4(ip_address)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone(
            "SELECT ip_allowlist_json, ip_blocklist_json FROM firewall_configs WHERE org_id = ?",
            (org_id,),
        )
        allowlist = [x for x in (json.loads(cfg.get("ip_allowlist_json") or "[]") if cfg else []) if x != ip_clean]
        blocklist = json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []
        if ip_clean not in blocklist:
            blocklist.append(ip_clean)
        db.execute(
            "UPDATE firewall_configs SET ip_allowlist_json = ?, ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (json.dumps(allowlist), json.dumps(blocklist), org_id),
        )
        db.execute(
            "UPDATE lan_devices SET blocklisted = 1, allowlisted = 0 WHERE org_id = ? AND ip_address = ?",
            (org_id, ip_clean),
        )
        os_result = apply_os_block_rule(ip_clean)
        record_security_event(
            db,
            org_id=org_id,
            website_id=None,
            website_domain="lan-discovery",
            source_ip=ip_clean,
            destination_ip="local-firewall",
            protocol="IP",
            direction="local",
            method="FW-BLOCK",
            endpoint=f"lan://{ip_clean}",
            attack_type="Administrator Blocked LAN Device",
            risk_level="LOW",
            risk_score=15.0,
            ml_anomaly_score=0.0,
            matched_rule="ADMIN-LAN-BLOCK",
            action_taken="Blocked",
            false_positive_mitigated=False,
            detection_status="Blocked Policy Connection",
            enforcement_status="Blocked" if os_result.get("os_enforced") else "Alert Generated",
            event_category="Firewall Policy",
            source_component="LAN Device Management",
            raw_snippet=f"{payload.reason} | {os_result.get('message', '')}",
            evidence={"ip_address": ip_clean, **os_result},
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="block_lan_device",
            resource_type="lan_device",
            resource_id=ip_clean,
            details={"reason": payload.reason, **os_result},
        )
    return {"status": "blocklisted", "ip_address": ip_clean, **os_result}


@router.delete("/devices/{ip_address}/block")
def unblock_lan_device(
    ip_address: str,
    current_user: dict[str, Any] = Depends(require_permission("manage_firewall")),
) -> dict[str, Any]:
    """Remove an administrator block on a LAN device."""
    ip_clean = _validate_ipv4(ip_address)
    org_id = current_user["org_id"]
    with get_db() as db:
        ensure_org_defaults(db, org_id)
        cfg = db.fetchone("SELECT ip_blocklist_json FROM firewall_configs WHERE org_id = ?", (org_id,))
        blocklist = [x for x in (json.loads(cfg.get("ip_blocklist_json") or "[]") if cfg else []) if x != ip_clean]
        db.execute(
            "UPDATE firewall_configs SET ip_blocklist_json = ?, updated_at = CURRENT_TIMESTAMP WHERE org_id = ?",
            (json.dumps(blocklist), org_id),
        )
        db.execute(
            "UPDATE lan_devices SET blocklisted = 0 WHERE org_id = ? AND ip_address = ?",
            (org_id, ip_clean),
        )
        os_res = remove_os_block_rule(ip_clean)
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="unblock_lan_device",
            resource_type="lan_device",
            resource_id=ip_clean,
            details=os_res,
        )
    return {"status": "unblocked", "ip_address": ip_clean, **os_res}
