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
