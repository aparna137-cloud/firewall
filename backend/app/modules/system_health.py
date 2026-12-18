"""Enterprise Firewall Health & Real Host Resource Telemetry (Phase 12)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import shutil
import socket
import time
from typing import Any

from fastapi import APIRouter, Depends

from app.config import get_settings
from app.db.database import get_db
from app.modules.auth import require_permission
from app.modules.system_monitor import collect_system_telemetry


router = APIRouter(prefix="/api/system", tags=["Firewall Health & Monitoring"])


def _win32_cpu_and_memory() -> tuple[float | None, dict[str, Any]]:
    """Measure host CPU (%) and physical memory usage natively via Win32 kernel32."""
    if os.name != "nt":
        return None, {}

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("sullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    cpu_pct: float | None = None
    mem_info: dict[str, Any] = {}

    def _ft_int(ft: _FILETIME) -> int:
        return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

    try:
        idle1, kern1, user1 = _FILETIME(), _FILETIME(), _FILETIME()
        idle2, kern2, user2 = _FILETIME(), _FILETIME(), _FILETIME()
        if kernel32.GetSystemTimes(ctypes.byref(idle1), ctypes.byref(kern1), ctypes.byref(user1)):
            time.sleep(0.08)
            if kernel32.GetSystemTimes(ctypes.byref(idle2), ctypes.byref(kern2), ctypes.byref(user2)):
                d_idle = _ft_int(idle2) - _ft_int(idle1)
                d_sys = (_ft_int(kern2) - _ft_int(kern1)) + (_ft_int(user2) - _ft_int(user1))
                if d_sys > 0:
                    cpu_pct = round(max(0.0, min(100.0, (1.0 - (d_idle / d_sys)) * 100.0)), 1)
    except Exception:
        cpu_pct = None

    try:
        ms = _MEMORYSTATUSEX()
        ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            used = ms.ullTotalPhys - ms.ullAvailPhys
            mem_info = {
                "used_percent": float(ms.dwMemoryLoad),
                "total_gb": round(ms.ullTotalPhys / (1024**3), 2),
                "used_gb": round(used / (1024**3), 2),
            }
    except Exception:
        mem_info = {}

    return cpu_pct, mem_info


def _linux_cpu_and_memory() -> tuple[float | None, dict[str, Any]]:
    mem_info: dict[str, Any] = {}
    try:
        if os.path.exists("/proc/meminfo"):
            kv = {}
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2:
                        kv[parts[0].rstrip(":")] = int(parts[1])
            tot = kv.get("MemTotal", 0)
            avail = kv.get("MemAvailable", kv.get("MemFree", 0))
            if tot > 0:
                mem_info = {
                    "used_percent": round(((tot - avail) / tot) * 100.0, 1),
                    "total_gb": round(tot / (1024**2), 2),
                    "used_gb": round((tot - avail) / (1024**2), 2),
                }
    except Exception:
        pass
    return None, mem_info


def _probe_port(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return True
    except Exception:
        return False


def _windows_system_proxy_status() -> dict[str, Any]:
    """Read Windows WinINET Manual Proxy status without modifying registry."""
    if os.name != "nt":
        return {"supported": False, "enabled": None, "server": ""}
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            enabled_val, _ = winreg.QueryValueEx(key, "ProxyEnable")
            try:
                server_val, _ = winreg.QueryValueEx(key, "ProxyServer")
            except OSError:
                server_val = ""
            return {
                "supported": True,
                "enabled": bool(int(enabled_val)),
                "server": str(server_val or ""),
            }
    except Exception:
        return {"supported": False, "enabled": None, "server": ""}


def compute_system_scorecard(
    org_id: int,
    health_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a real, evidence-backed 0-100 System Security Scorecard for the dashboard."""
    snap = health_snapshot or compute_system_health(org_id)
    services = snap.get("services") or {}
    resources = snap.get("resources") or {}

    fw_mode = "blocking"
    enabled_rules = 0
    phishing_on = False
    malware_on = False
    blocked_cats: list[str] = []
    open_crit_inc = 0
    open_high_inc = 0
    unack_crit_notif = 0

    try:
        with get_db() as db:
            fw = db.fetchone("SELECT mode FROM firewall_configs WHERE org_id = ?", (org_id,))
            if fw:
                fw_mode = str(fw.get("mode") or "blocking").lower()
            rc = db.fetchone(
                "SELECT COUNT(*) AS cnt FROM firewall_rules WHERE org_id = ? AND enabled = 1",
                (org_id,),
            )
            enabled_rules = int(rc["cnt"]) if rc else 0

            wc = db.fetchone(
                "SELECT phishing_protection_enabled, malware_protection_enabled, blocked_categories_json FROM web_control_policies WHERE org_id = ?",
                (org_id,),
            )
            if wc:
                phishing_on = bool(wc.get("phishing_protection_enabled"))
                malware_on = bool(wc.get("malware_protection_enabled"))
                import json

                blocked_cats = json.loads(wc.get("blocked_categories_json") or "[]")

            ci = db.fetchone(
                """
                SELECT
                    SUM(CASE WHEN UPPER(severity) = 'CRITICAL' THEN 1 ELSE 0 END) AS crit_cnt,
                    SUM(CASE WHEN UPPER(severity) = 'HIGH' THEN 1 ELSE 0 END) AS high_cnt
                FROM security_incidents
                WHERE org_id = ? AND status IN ('New', 'Under Investigation', 'Escalated')
                """,
                (org_id,),
            )
            if ci:
                open_crit_inc = int(ci.get("crit_cnt") or 0)
                open_high_inc = int(ci.get("high_cnt") or 0)

            cn = db.fetchone(
                "SELECT COUNT(*) AS cnt FROM notifications WHERE org_id = ? AND acknowledged = 0 AND UPPER(severity) = 'CRITICAL'",
                (org_id,),
            )
            unack_crit_notif = int(cn["cnt"]) if cn else 0
    except Exception:
        pass

    # 1. Firewall Mode & WAF Rules (25 pts)
    waf_score = 0
    if fw_mode == "blocking" and enabled_rules > 0:
        waf_score = 25
        waf_status = "Good"
        waf_detail = f"Blocking mode active with {enabled_rules} enabled WAF rule(s)."
        waf_hint = ""
    elif fw_mode == "monitoring" and enabled_rules > 0:
        waf_score = 15
        waf_status = "Fair"
        waf_detail = f"Monitoring-only mode ({enabled_rules} rule(s) logging without blocking)."
        waf_hint = "Switch Firewall Mode to Blocking in the top bar for active protection."
    else:
        waf_score = 5 if enabled_rules == 0 and fw_mode == "blocking" else 0
        waf_status = "Needs Attention"
        waf_detail = "No active WAF rules enabled."
        waf_hint = "Enable OWASP CRS rules in Firewall Management."

    # 2. Web Filtering & Proxy Enforcement (20 pts)
    proxy_up = (services.get("waf_proxy") or {}).get("status") == "Running"
    win_proxy = _windows_system_proxy_status()
    proxy_score = 0
    if proxy_up:
        proxy_score += 8
    if phishing_on and malware_on:
        proxy_score += 6
    elif phishing_on or malware_on or blocked_cats:
        proxy_score += 3
    if win_proxy.get("supported"):
        if win_proxy.get("enabled"):
            proxy_score += 6
            proxy_hint = "" if (proxy_up and phishing_on and malware_on) else "Enable Phishing & Malware protection in URL Scanner."
        else:
            proxy_hint = "Windows System Proxy is OFF — turn on Manual Proxy (127.0.0.1:8080) to filter browser traffic."
    else:
        proxy_score += 6 if proxy_up else 0
        proxy_hint = "" if proxy_up else "Start SentinelWAF proxy (127.0.0.1:8080)."
    proxy_status = "Good" if proxy_score >= 17 else ("Fair" if proxy_score >= 10 else "Needs Attention")
    proxy_detail = (
        f"Proxy {'Running' if proxy_up else 'Stopped'}"
        + (f" · Windows Proxy {'ON' if win_proxy.get('enabled') else 'OFF'}" if win_proxy.get("supported") else "")
        + f" · {len(blocked_cats)} blocked categor{'y' if len(blocked_cats) == 1 else 'ies'}"
    )

    # 3. Host OS Socket & Firewall Visibility (20 pts)
    sock_active = (services.get("socket_monitor") or {}).get("status") == "Active"
    host_score = 20 if sock_active else 8
    host_status = "Good" if sock_active else "Fair"
    host_detail = (services.get("socket_monitor") or {}).get("detail") or "Host socket monitor"
    host_hint = "" if sock_active else "Run SentinelWAF locally on host OS for full socket visibility."

    # 4. Threat & Incident Posture (20 pts)
    deductions = (open_crit_inc * 7) + (open_high_inc * 4) + (unack_crit_notif * 2)
    threat_score = max(0, 20 - deductions)
    threat_status = "Good" if threat_score >= 16 else ("Fair" if threat_score >= 10 else "Needs Attention")
    threat_detail = f"{open_crit_inc} critical & {open_high_inc} high open incident(s) · {unack_crit_notif} unacked critical alert(s)."
    threat_hint = (
        "Review and resolve open Critical/High incidents in Incident Management."
        if (open_crit_inc + open_high_inc) > 0
        else ""
    )

    # 5. System Resources & Sidecar Health (15 pts)
    db_healthy = (services.get("database") or {}).get("status") == "Healthy"
    cpu_pct = resources.get("cpu_percent")
    mem_pct = (resources.get("memory") or {}).get("used_percent")
    disk_pct = (resources.get("disk") or {}).get("used_percent")
    res_score = 15
    if not db_healthy:
        res_score -= 10
    if cpu_pct is not None and cpu_pct >= 85:
        res_score -= 4
    if mem_pct is not None and mem_pct >= 85:
        res_score -= 4
    if disk_pct is not None and disk_pct >= 90:
        res_score -= 3
    res_score = max(0, res_score)
    res_status = "Good" if res_score >= 12 else ("Fair" if res_score >= 8 else "Needs Attention")
    res_detail = (
        f"DB: {(services.get('database') or {}).get('status', 'Unknown')}"
        + (f" · CPU {cpu_pct}%" if cpu_pct is not None else "")
        + (f" · RAM {mem_pct}%" if mem_pct is not None else "")
        + (f" · Disk {disk_pct}%" if disk_pct is not None else "")
    )
    res_hint = "" if res_score >= 12 else "Check System Health for high CPU, RAM, or disk usage."

    total_score = max(0, min(100, waf_score + proxy_score + host_score + threat_score + res_score))
    if total_score >= 90:
        grade, rating = "A", "Excellent"
    elif total_score >= 75:
        grade, rating = "B", "Good"
    elif total_score >= 60:
        grade, rating = "C", "Fair"
    elif total_score >= 40:
        grade, rating = "D", "Needs Attention"
    else:
        grade, rating = "F", "Critical"

    categories = [
        {"key": "waf", "name": "Firewall & WAF Rules", "score": waf_score, "max_score": 25, "status": waf_status, "detail": waf_detail, "action_hint": waf_hint, "target_page": "policies"},
        {"key": "proxy", "name": "Web Filtering & Proxy", "score": proxy_score, "max_score": 20, "status": proxy_status, "detail": proxy_detail, "action_hint": proxy_hint, "target_page": "webcontrol"},
        {"key": "host", "name": "Host & Socket Visibility", "score": host_score, "max_score": 20, "status": host_status, "detail": host_detail, "action_hint": host_hint, "target_page": "connections"},
        {"key": "threats", "name": "Incident & Threat Posture", "score": threat_score, "max_score": 20, "status": threat_status, "detail": threat_detail, "action_hint": threat_hint, "target_page": "incidents"},
        {"key": "resources", "name": "System Resources & DB", "score": res_score, "max_score": 15, "status": res_status, "detail": res_detail, "action_hint": res_hint, "target_page": "system-health"},
    ]
    recommendations = [c["action_hint"] for c in categories if c["action_hint"]]

    return {
        "score": total_score,
        "max_score": 100,
        "grade": grade,
        "rating": rating,
        "windows_proxy": win_proxy,
        "categories": categories,
        "recommendations": recommendations,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


def compute_system_health(org_id: int) -> dict[str, Any]:
    """Build real firewall health metrics separate from threat severity."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    since_15m = (now - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    since_1h = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")

    db_ok = True
    events_15m = 0
    events_1h = 0
    failed_notifications = 0
    try:
        with get_db() as db:
            db.fetchone("SELECT 1 AS ok")
            c15 = db.fetchone(
                "SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = ? AND created_at >= ?",
                (org_id, since_15m),
            )
            c1h = db.fetchone(
                "SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = ? AND created_at >= ?",
                (org_id, since_1h),
            )
            fn = db.fetchone(
                "SELECT COUNT(*) AS cnt FROM notifications WHERE org_id = ? AND delivery_status = 'failed'",
                (org_id,),
            )
            events_15m = int(c15["cnt"]) if c15 else 0
            events_1h = int(c1h["cnt"]) if c1h else 0
            failed_notifications = int(fn["cnt"]) if fn else 0
    except Exception:
        db_ok = False

    telemetry = collect_system_telemetry()
    socket_available = bool(telemetry.get("telemetry_available"))

    cpu_pct, mem_info = _win32_cpu_and_memory() if os.name == "nt" else _linux_cpu_and_memory()
    disk_usage = shutil.disk_usage(Path(__file__).resolve().parents[2])
    disk_info = {
        "used_percent": round((disk_usage.used / disk_usage.total) * 100.0, 1) if disk_usage.total else None,
        "total_gb": round(disk_usage.total / (1024**3), 2),
        "free_gb": round(disk_usage.free / (1024**3), 2),
    }

    proxy_port = int(os.getenv("SENTINEL_PROXY_PORT", "8080"))
    proxy_up = _probe_port("127.0.0.1", proxy_port)

    # Distinct from attack severity: a Healthy firewall can still be actively blocking attacks!
    issues: list[str] = []
    if not db_ok:
        health_status = "Critical"
        issues.append("Database connectivity check failed.")
    elif (cpu_pct is not None and cpu_pct >= 92.0) or (mem_info.get("used_percent", 0) >= 94.0):
        health_status = "Critical"
        issues.append("Host CPU or memory utilization exceeded critical threshold.")
    elif not socket_available or failed_notifications > 0 or (disk_info.get("used_percent") or 0) >= 90.0:
        health_status = "Warning"
        if not socket_available:
            issues.append("Host OS socket table monitoring is restricted or unavailable in this runtime.")
        if failed_notifications > 0:
            issues.append(f"{failed_notifications} notification delivery failure(s) recorded.")
    else:
        health_status = "Healthy"

    return {
        "health_status": health_status,
        "status_note": (
            "All core inspection, storage, and monitoring services are healthy."
            if health_status == "Healthy"
            else " ".join(issues)
        ),
        "services": {
            "backend_api": {"status": "Online", "detail": f"Mode: {settings.deployment_mode}"},
            "database": {"status": "Healthy" if db_ok else "Critical", "detail": "PostgreSQL" if settings.database_url.startswith("postgres") else "SQLite"},
            "waf_proxy": {"status": "Running" if proxy_up else "Standby / Not Listening", "detail": f"127.0.0.1:{proxy_port}"},
            "socket_monitor": {
                "status": "Active" if socket_available else "Restricted / Unavailable",
                "detail": f"{len(telemetry.get('connections') or [])} live sockets" if socket_available else "OS socket enumeration unavailable",
            },
            "packet_capture": {
                "status": "Not Implemented",
                "detail": "Raw Layer-2/3 packet capture requires Npcap/scapy driver (not installed).",
            },
        },
        "resources": {
            "cpu_percent": cpu_pct,
            "memory": mem_info or {"used_percent": None, "total_gb": None, "used_gb": None},
            "disk": disk_info,
        },
        "telemetry": {
            "events_last_15m": events_15m,
            "events_last_1h": events_1h,
            "ingestion_rate_per_min": round(events_15m / 15.0, 2),
            "processing_errors": failed_notifications,
            "last_successful_update": telemetry.get("scanned_at") or now.isoformat(),
        },
    }


@router.get("/health-dashboard")
def get_system_health_dashboard(
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return real Firewall Health & System Resource monitoring telemetry."""
    return compute_system_health(current_user["org_id"])
