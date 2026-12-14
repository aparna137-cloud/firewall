"""Enterprise Network Discovery, Host Profiles & Host-Event Relationship Map (Phase 6)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import ipaddress
import os
import platform
import socket
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.db.database import get_db
from app.modules.auth import require_permission
from app.modules.system_monitor import collect_system_telemetry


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
