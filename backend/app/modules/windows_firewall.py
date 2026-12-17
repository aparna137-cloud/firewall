"""Windows Defender Firewall Inspection, Log Parsing, Connection Breakdown, and Authorized Enforcement."""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import os
import platform
import re
import subprocess
from typing import Any

from app.db.database import DBWrapper
from app.modules.system_monitor import collect_system_telemetry

logger = logging.getLogger("sentinelwaf.windows_firewall")

DEFAULT_PFIREWALL_PATH = os.path.join(
    os.environ.get("SystemRoot", r"C:\Windows"),
    "System32",
    "LogFiles",
    "Firewall",
    "pfirewall.log",
)


def is_process_admin() -> bool:
    """Return True if the current backend process holds Administrator / root privileges."""
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except Exception:
        return False


def parse_netsh_profiles(raw_text: str) -> list[dict[str, Any]]:
    """Parse `netsh advfirewall show allprofiles` text into structured profile dictionaries."""
    profiles: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for raw_line in (raw_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_hdr = re.match(r"^(Domain|Private|Public)\s+Profile\s+Settings:", line, re.IGNORECASE)
        if m_hdr:
            if current:
                profiles.append(current)
            current = {
                "profile": m_hdr.group(1).title(),
                "state": "Unknown",
                "firewall_policy": "Unknown",
                "log_file": "",
                "log_dropped_packets": "Unknown",
                "log_allowed_connections": "Unknown",
            }
            continue
        if current is None:
            continue
        if line.startswith("State"):
            parts = line.split()
            current["state"] = parts[-1].upper() if parts else "Unknown"
        elif line.startswith("Firewall Policy"):
            current["firewall_policy"] = line.replace("Firewall Policy", "", 1).strip()
        elif line.startswith("FileName"):
            current["log_file"] = line.replace("FileName", "", 1).strip()
        elif line.startswith("LogDroppedPackets"):
            current["log_dropped_packets"] = line.replace("LogDroppedPackets", "", 1).strip()
        elif line.startswith("LogAllowedConnections"):
            current["log_allowed_connections"] = line.replace("LogAllowedConnections", "", 1).strip()

    if current:
        profiles.append(current)
    return profiles


def get_firewall_status(override_profile_output: str | None = None) -> dict[str, Any]:
    """Read real OS firewall status (Windows Defender Firewall or Linux UFW)."""
    sys_name = platform.system()
    admin_ok = is_process_admin()

    if override_profile_output is not None:
        profiles = parse_netsh_profiles(override_profile_output)
        any_on = any(p["state"] == "ON" for p in profiles)
        return {
            "os": "Windows",
            "firewall_name": "Windows Defender Firewall",
            "firewall_available": bool(profiles),
            "active": any_on,
            "is_admin": admin_ok,
            "profiles": profiles,
            "error": None if profiles else "No profiles parsed.",
        }

    if sys_name == "Windows":
        try:
            proc = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles"],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout or f"netsh exit code {proc.returncode}").strip()
                return {
                    "os": "Windows",
                    "firewall_name": "Windows Defender Firewall",
                    "firewall_available": False,
                    "active": False,
                    "is_admin": admin_ok,
                    "profiles": [],
                    "error": err_msg,
                }
            profiles = parse_netsh_profiles(proc.stdout)
            any_on = any(p["state"] == "ON" for p in profiles)
            return {
                "os": "Windows",
                "firewall_name": "Windows Defender Firewall",
                "firewall_available": bool(profiles),
                "active": any_on,
                "is_admin": admin_ok,
                "profiles": profiles,
                "error": None if profiles else "Unable to parse netsh profile output.",
            }
        except Exception as exc:
            return {
                "os": "Windows",
                "firewall_name": "Windows Defender Firewall",
                "firewall_available": False,
                "active": False,
                "is_admin": admin_ok,
                "profiles": [],
                "error": str(exc),
            }

    # POSIX / Linux UFW fallback
    try:
        proc = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            active = "status: active" in proc.stdout.lower()
            return {
                "os": sys_name,
                "firewall_name": "UFW",
                "firewall_available": True,
                "active": active,
                "is_admin": admin_ok,
                "profiles": [{"profile": "Default", "state": "ON" if active else "OFF", "firewall_policy": "UFW"}],
                "error": None,
            }
        return {
            "os": sys_name,
            "firewall_name": "UFW / nftables",
            "firewall_available": False,
            "active": False,
            "is_admin": admin_ok,
            "profiles": [],
            "error": (proc.stderr or proc.stdout or "UFW unavailable").strip(),
        }
    except Exception as exc:
        return {
            "os": sys_name,
            "firewall_name": "UFW / nftables",
            "firewall_available": False,
            "active": False,
            "is_admin": admin_ok,
            "profiles": [],
            "error": str(exc),
        }


def parse_pfirewall_log(
    *,
    log_path: str | None = None,
    max_entries: int = 120,
    override_log_text: str | None = None,
) -> dict[str, Any]:
    """Parse Windows Defender Firewall log (`pfirewall.log`) for genuine DROP / ALLOW records."""
    resolved_path = os.path.expandvars(log_path or DEFAULT_PFIREWALL_PATH)
    raw_lines: list[str] = []

    if override_log_text is not None:
        raw_lines = override_log_text.splitlines()
    else:
        if not os.path.exists(resolved_path):
            return {
                "log_available": False,
                "log_path": resolved_path,
                "entries": [],
                "dropped_count": 0,
                "error": f"Log file not found at {resolved_path}. Dropped packet logging may be disabled in Windows Defender Firewall.",
            }
        try:
            with open(resolved_path, "r", encoding="utf-8", errors="replace") as fh:
                raw_lines = fh.readlines()[-1000:]
        except PermissionError:
            return {
                "log_available": False,
                "log_path": resolved_path,
                "entries": [],
                "dropped_count": 0,
                "error": f"Permission denied reading {resolved_path}. Run SentinelWAF backend as Administrator or grant read access to Firewall logs.",
            }
        except Exception as exc:
            return {
                "log_available": False,
                "log_path": resolved_path,
                "entries": [],
                "dropped_count": 0,
                "error": str(exc),
            }

    fields = [
        "date", "time", "action", "protocol", "src-ip", "dst-ip",
        "src-port", "dst-port", "size", "tcpflags", "tcpsyn",
        "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path",
    ]
    entries: list[dict[str, Any]] = []
    dropped_count = 0

    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#Fields:"):
            fields = stripped.replace("#Fields:", "", 1).strip().split()
            continue
        if stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 6:
            continue
        rec = {fields[i]: parts[i] if i < len(parts) else "-" for i in range(len(fields))}
        action = str(rec.get("action") or "").upper()
        if action == "DROP":
            dropped_count += 1
        src_port_raw = str(rec.get("src-port") or "-")
        dst_port_raw = str(rec.get("dst-port") or "-")
        entries.append(
            {
                "timestamp": f"{rec.get('date', '')} {rec.get('time', '')}".strip(),
                "action": "Blocked" if action == "DROP" else action,
                "protocol": str(rec.get("protocol") or "UNKNOWN").upper(),
                "source_ip": rec.get("src-ip", "-"),
                "destination_ip": rec.get("dst-ip", "-"),
                "source_port": int(src_port_raw) if src_port_raw.isdigit() else None,
                "destination_port": int(dst_port_raw) if dst_port_raw.isdigit() else None,
                "direction": str(rec.get("path") or "-"),
                "source": "Windows Firewall Log",
            }
        )

    entries.reverse()
    return {
        "log_available": True,
        "log_path": resolved_path,
        "entries": entries[:max_entries],
        "dropped_count": dropped_count,
        "error": None,
    }


def get_live_connections_breakdown() -> dict[str, Any]:
    """Return real OS incoming, outgoing, listening ports, and suspicious active connections."""
    telemetry = collect_system_telemetry()
    conns = list(telemetry.get("connections") or [])

    incoming: list[dict[str, Any]] = []
    outgoing: list[dict[str, Any]] = []
    listening_ports: list[dict[str, Any]] = []
    suspicious_alerts: list[dict[str, Any]] = []
    seen_listeners: set[tuple[str, str, int | None]] = set()

    for c in conns:
        state = str(c.get("state") or "").upper()
        direction = str(c.get("direction") or "").lower()
        proto = str(c.get("protocol") or "TCP").upper()
        local_ip = str(c.get("local_ip") or "")
        local_port = c.get("local_port")

        if state == "LISTEN":
            lkey = (proto, local_ip, local_port)
            if lkey not in seen_listeners:
                seen_listeners.add(lkey)
                listening_ports.append(
                    {
                        "protocol": proto,
                        "local_ip": local_ip,
                        "port": local_port,
                        "pid": c.get("pid"),
                        "process_name": c.get("process_name", "Unknown"),
                        "suspicious": bool(c.get("is_suspicious_port") or c.get("is_suspicious_process")),
                    }
                )
        elif direction == "inbound":
            incoming.append(c)
        elif direction == "outbound":
            outgoing.append(c)

        if c.get("is_suspicious_port") or c.get("is_suspicious_process"):
            suspicious_alerts.append(
                {
                    "timestamp": telemetry.get("scanned_at"),
                    "protocol": proto,
                    "source_ip": c.get("source_ip"),
                    "destination_ip": c.get("destination_ip"),
                    "source_port": c.get("source_port"),
                    "destination_port": c.get("destination_port"),
                    "process_name": c.get("process_name"),
                    "direction": direction,
                    "reason": "Suspicious process or uncommon service port observed in active socket table.",
                }
            )

    listening_ports.sort(key=lambda item: (item["port"] or 0, item["protocol"]))
    return {
        "telemetry_available": bool(telemetry.get("telemetry_available")),
        "error": telemetry.get("error"),
        "scanned_at": telemetry.get("scanned_at"),
        "total_active_connections": len(incoming) + len(outgoing),
        "incoming_connections": incoming[:100],
        "outgoing_connections": outgoing[:100],
        "listening_ports": listening_ports[:100],
        "suspicious_alerts": suspicious_alerts[:50],
    }


def apply_os_block_rule(ip_address: str) -> dict[str, Any]:
    """Attempt administrator-authorized Windows Defender Firewall rule creation for one IP."""
    ip_obj = ipaddress.IPv4Address(ip_address)
    ip_clean = str(ip_obj)
    rule_in = f"SentinelWAF Block {ip_clean} (In)"
    rule_out = f"SentinelWAF Block {ip_clean} (Out)"
    cmd_in = f'netsh advfirewall firewall add rule name="{rule_in}" dir=in action=block remoteip={ip_clean}'
    cmd_out = f'netsh advfirewall firewall add rule name="{rule_out}" dir=out action=block remoteip={ip_clean}'

    if platform.system() != "Windows":
        return {
            "os_enforced": False,
            "requires_admin": True,
            "message": "Added to SentinelWAF policy blocklist; OS firewall CLI integration on this host is informational.",
            "manual_commands": [f"sudo ufw deny from {ip_clean}", f"sudo ufw deny out to {ip_clean}"],
        }

    if not is_process_admin():
        return {
            "os_enforced": False,
            "requires_admin": True,
            "message": "Added to SentinelWAF software blocklist. Windows Defender Firewall OS rule creation requires running the backend as Administrator.",
            "manual_commands": [cmd_in, cmd_out],
        }

    try:
        r_in = subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_in}", "dir=in", "action=block", f"remoteip={ip_clean}"],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        r_out = subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_out}", "dir=out", "action=block", f"remoteip={ip_clean}"],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        ok = r_in.returncode == 0 and r_out.returncode == 0
        return {
            "os_enforced": ok,
            "requires_admin": False,
            "message": (
                f"Windows Defender Firewall inbound/outbound block rules active for {ip_clean}."
                if ok
                else f"netsh failed: {(r_in.stderr or r_out.stderr or r_in.stdout).strip()}"
            ),
            "manual_commands": [cmd_in, cmd_out],
        }
    except Exception as exc:
        return {
            "os_enforced": False,
            "requires_admin": False,
            "message": f"OS firewall command failed: {exc}",
            "manual_commands": [cmd_in, cmd_out],
        }


def remove_os_block_rule(ip_address: str) -> dict[str, Any]:
    """Attempt administrator-authorized removal of SentinelWAF Windows Defender Firewall rules."""
    ip_clean = str(ipaddress.IPv4Address(ip_address))
    if platform.system() != "Windows" or not is_process_admin():
        return {"os_removed": False, "requires_admin": not is_process_admin()}

    rule_in = f"SentinelWAF Block {ip_clean} (In)"
    rule_out = f"SentinelWAF Block {ip_clean} (Out)"
    ok = True
    for rname in (rule_in, rule_out):
        try:
            res = subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rname}"],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode != 0:
                ok = False
        except Exception:
            ok = False
    return {"os_removed": ok, "requires_admin": False}


def get_combined_firewall_logs(db: DBWrapper, *, org_id: int, limit: int = 80) -> dict[str, Any]:
    """Merge genuine Windows Defender Firewall logs (if available) with SentinelWAF security events."""
    fw_status = get_firewall_status()
    log_path = None
    for prof in fw_status.get("profiles") or []:
        if prof.get("log_file"):
            log_path = prof["log_file"]
            break

    pfirewall = parse_pfirewall_log(log_path=log_path, max_entries=limit)

    event_rows = db.fetchall(
        """
        SELECT created_at AS timestamp, attack_type, source_ip, destination_ip, source_port, destination_port,
               protocol, direction, risk_level, action_taken, enforcement_status, source_component
        FROM security_events
        WHERE org_id = ?
        ORDER BY id DESC LIMIT ?
        """,
        (org_id, limit),
    )

    waf_logs = [
        {
            "timestamp": r["timestamp"],
            "action": r.get("enforcement_status") or r.get("action_taken") or "Logged",
            "protocol": r.get("protocol") or "TCP",
            "source_ip": r.get("source_ip") or "-",
            "destination_ip": r.get("destination_ip") or "-",
            "source_port": r.get("source_port"),
            "destination_port": r.get("destination_port"),
            "direction": r.get("direction") or "-",
            "reason": r.get("attack_type") or "Security Event",
            "severity": r.get("risk_level") or "LOW",
            "source": r.get("source_component") or "SentinelWAF",
        }
        for r in event_rows
    ]

    blocked_rows = [
        r for r in waf_logs
        if str(r["action"]).lower() in {"blocked", "dropped", "blocked policy connection"}
    ]
    pfirewall_drops = [e for e in (pfirewall.get("entries") or []) if str(e.get("action")).lower() == "blocked"]

    combined = [*pfirewall.get("entries", []), *waf_logs]
    combined.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)

    return {
        "firewall_status": fw_status,
        "pfirewall_log": {
            "log_available": pfirewall["log_available"],
            "log_path": pfirewall["log_path"],
            "dropped_count": pfirewall["dropped_count"],
            "error": pfirewall["error"],
        },
        "blocked_attempts_count": len(pfirewall_drops) + len(blocked_rows),
        "entries": combined[:limit],
    }
