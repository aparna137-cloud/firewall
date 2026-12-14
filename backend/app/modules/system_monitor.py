"""System-Wide Host, Process, and Network Attack Monitoring."""

from __future__ import annotations

from collections import defaultdict, deque
import csv
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import io
import json
import os
import socket
import struct
import subprocess
import threading
import time
from typing import Any

from fastapi import APIRouter, Body, Depends
from pydantic import BaseModel

from app.db.database import ensure_org_defaults, get_db
from app.modules.auth import get_current_user
from app.modules.automated_response import maybe_create_recommendation
from app.modules.gateway_api import resolve_gateway_org_id
from app.modules.logging_service import record_security_event

router = APIRouter(prefix="/api/system", tags=["System-Wide Attack Monitor"])

SUSPICIOUS_BACKDOOR_PORTS = frozenset({23, 1337, 4444, 5555, 6666, 6667, 9001, 12345, 31337})
SUSPICIOUS_NET_PROCESSES = frozenset({
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "nc.exe",
    "ncat.exe",
})

_TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

_IGNORED_SOCKET_STATES = frozenset({
    "TIME_WAIT",
    "CLOSED",
    "DELETE_TCB",
    "CLOSING",
    "LAST_ACK",
    "FIN_WAIT1",
    "FIN_WAIT2",
})

_DEDUP_LOCK = threading.Lock()
_SEEN_FINDINGS: dict[tuple[Any, ...], float] = {}
_ACTIVE_PERSISTENT_KEYS: set[tuple[Any, ...]] = set()
_FINDING_COOLDOWN_SECONDS = 300.0
_PORT_PROBE_HISTORY: dict[tuple[int, str], deque[tuple[float, int]]] = defaultdict(deque)
_PORT_SCAN_WINDOW_SECONDS = 60.0

_TELEMETRY_LOCK = threading.Lock()
_TELEMETRY_CACHE: dict[str, Any] | None = None
_TELEMETRY_CACHE_TS: float = 0.0
_TELEMETRY_TTL_AVAILABLE = 2.5
_TELEMETRY_TTL_UNAVAILABLE = 15.0

_BG_STOP = threading.Event()
_BG_THREAD: threading.Thread | None = None


def reset_system_monitor_state() -> None:
    """Clear in-memory deduplication, telemetry cache, and sliding-window state."""
    global _TELEMETRY_CACHE, _TELEMETRY_CACHE_TS
    with _DEDUP_LOCK:
        _SEEN_FINDINGS.clear()
        _ACTIVE_PERSISTENT_KEYS.clear()
        _PORT_PROBE_HISTORY.clear()
    with _TELEMETRY_LOCK:
        _TELEMETRY_CACHE = None
        _TELEMETRY_CACHE_TS = 0.0


class SystemScanRequest(BaseModel):
    connections: list[dict[str, Any]] | None = None


def _is_local_ip(addr: str) -> bool:
    clean = (addr or "").strip().lower()
    return clean in ("", "0.0.0.0", "::", "127.0.0.1", "::1", "*")


def _win32_process_map() -> dict[int, str]:
    """Enumerate PID -> process name using CreateToolhelp32Snapshot."""
    if os.name != "nt":
        return {}

    class _ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    invalid_handle = ctypes.c_void_p(-1).value
    if not snap or snap == invalid_handle:
        return {}

    mapping: dict[int, str] = {}
    try:
        entry = _ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                mapping[int(entry.th32ProcessID)] = entry.szExeFile
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return mapping


def _win32_iphlpapi_connections(proc_map: dict[int, str]) -> tuple[list[dict[str, Any]], bool]:
    """Query active TCP/UDP sockets directly via Win32 iphlpapi without spawning subprocesses."""
    if os.name != "nt":
        return [], False

    iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
    connections: list[dict[str, Any]] = []

    # TCP IPv4: AF_INET=2, TCP_TABLE_OWNER_PID_ALL=5
    size = wintypes.DWORD(0)
    rc = iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)
    if rc == 5 or size.value == 0:  # ERROR_ACCESS_DENIED
        return [], False

    buf = (ctypes.c_ubyte * size.value)()
    if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) == 0:
        raw = bytes(buf)
        count = struct.unpack_from("<I", raw, 0)[0]
        offset = 4
        row_size = 24  # 6 DWORDs: state, localAddr, localPort, remoteAddr, remotePort, pid
        for _ in range(count):
            if offset + row_size > len(raw):
                break
            state_id, l_addr, l_port_n, r_addr, r_port_n, pid = struct.unpack_from("<6I", raw, offset)
            offset += row_size
            local_ip = socket.inet_ntoa(struct.pack("<I", l_addr))
            remote_ip = socket.inet_ntoa(struct.pack("<I", r_addr))
            local_port = socket.ntohs(l_port_n & 0xFFFF)
            remote_port = socket.ntohs(r_port_n & 0xFFFF) if state_id != 2 else 0
            connections.append({
                "network_protocol": "IPv4",
                "protocol": "TCP",
                "local_addr": local_ip,
                "local_port": local_port,
                "remote_addr": remote_ip,
                "remote_port": remote_port,
                "state": _TCP_STATES.get(state_id, str(state_id)),
                "pid": pid,
                "process_name": proc_map.get(pid, f"pid-{pid}"),
            })

    # TCP IPv6: AF_INET6=23, TCP_TABLE_OWNER_PID_ALL=5
    size6 = wintypes.DWORD(0)
    rc6 = iphlp.GetExtendedTcpTable(None, ctypes.byref(size6), False, 23, 5, 0)
    if rc6 != 5 and size6.value > 4:
        buf6 = (ctypes.c_ubyte * size6.value)()
        if iphlp.GetExtendedTcpTable(buf6, ctypes.byref(size6), False, 23, 5, 0) == 0:
            raw6 = bytes(buf6)
            count6 = struct.unpack_from("<I", raw6, 0)[0]
            offset6 = 4
            row_size6 = 56  # MIB_TCP6ROW_OWNER_PID: 16B localAddr, 4B localScope, 4B localPort, 16B remoteAddr, 4B remoteScope, 4B remotePort, 4B state, 4B pid
            for _ in range(count6):
                if offset6 + row_size6 > len(raw6):
                    break
                l_bytes, _l_sc, l_port_n, r_bytes, _r_sc, r_port_n, state_id, pid = struct.unpack_from(
                    "<16sII16sIIII", raw6, offset6
                )
                offset6 += row_size6
                local_ip = socket.inet_ntop(socket.AF_INET6, l_bytes)
                remote_ip = socket.inet_ntop(socket.AF_INET6, r_bytes)
                local_port = socket.ntohs(l_port_n & 0xFFFF)
                remote_port = socket.ntohs(r_port_n & 0xFFFF) if state_id != 2 else 0
                connections.append({
                    "network_protocol": "IPv6",
                    "protocol": "TCP",
                    "local_addr": local_ip,
                    "local_port": local_port,
                    "remote_addr": remote_ip,
                    "remote_port": remote_port,
                    "state": _TCP_STATES.get(state_id, str(state_id)),
                    "pid": pid,
                    "process_name": proc_map.get(pid, f"pid-{pid}"),
                })

    # UDP IPv4: AF_INET=2, UDP_TABLE_OWNER_PID=1
    udp_size = wintypes.DWORD(0)
    rc_u = iphlp.GetExtendedUdpTable(None, ctypes.byref(udp_size), False, 2, 1, 0)
    if rc_u != 5 and udp_size.value > 0:
        ubuf = (ctypes.c_ubyte * udp_size.value)()
        if iphlp.GetExtendedUdpTable(ubuf, ctypes.byref(udp_size), False, 2, 1, 0) == 0:
            uraw = bytes(ubuf)
            ucount = struct.unpack_from("<I", uraw, 0)[0]
            offset = 4
            row_size = 12  # 3 DWORDs: localAddr, localPort, pid
            for _ in range(ucount):
                if offset + row_size > len(uraw):
                    break
                l_addr, l_port_n, pid = struct.unpack_from("<3I", uraw, offset)
                offset += row_size
                connections.append({
                    "network_protocol": "IPv4",
                    "protocol": "UDP",
                    "local_addr": socket.inet_ntoa(struct.pack("<I", l_addr)),
                    "local_port": socket.ntohs(l_port_n & 0xFFFF),
                    "remote_addr": "*",
                    "remote_port": 0,
                    "state": "LISTEN",
                    "pid": pid,
                    "process_name": proc_map.get(pid, f"pid-{pid}"),
                })

    # UDP IPv6: AF_INET6=23, UDP_TABLE_OWNER_PID=1
    udp6_size = wintypes.DWORD(0)
    rc_u6 = iphlp.GetExtendedUdpTable(None, ctypes.byref(udp6_size), False, 23, 1, 0)
    if rc_u6 != 5 and udp6_size.value > 4:
        ubuf6 = (ctypes.c_ubyte * udp6_size.value)()
        if iphlp.GetExtendedUdpTable(ubuf6, ctypes.byref(udp6_size), False, 23, 1, 0) == 0:
            uraw6 = bytes(ubuf6)
            ucount6 = struct.unpack_from("<I", uraw6, 0)[0]
            offset6 = 4
            row_size6 = 28  # 16B localAddr, 4B scope, 4B port, 4B pid
            for _ in range(ucount6):
                if offset6 + row_size6 > len(uraw6):
                    break
                l_bytes, _l_sc, l_port_n, pid = struct.unpack_from("<16sIII", uraw6, offset6)
                offset6 += row_size6
                connections.append({
                    "network_protocol": "IPv6",
                    "protocol": "UDP",
                    "local_addr": socket.inet_ntop(socket.AF_INET6, l_bytes),
                    "local_port": socket.ntohs(l_port_n & 0xFFFF),
                    "remote_addr": "*",
                    "remote_port": 0,
                    "state": "LISTEN",
                    "pid": pid,
                    "process_name": proc_map.get(pid, f"pid-{pid}"),
                })

    return connections, True


def _linux_proc_connections() -> tuple[list[dict[str, Any]], bool]:
    """Read /proc/net/tcp on Linux hosts when running in containers."""
    tcp_path = "/proc/net/tcp"
    if not os.path.exists(tcp_path):
        return [], False
    connections: list[dict[str, Any]] = []
    try:
        with open(tcp_path, encoding="utf-8") as fh:
            lines = fh.readlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            l_hex, r_hex = parts[1].split(":"), parts[2].split(":")
            state_id = int(parts[3], 16)
            l_ip = socket.inet_ntoa(struct.pack("<I", int(l_hex[0], 16)))
            r_ip = socket.inet_ntoa(struct.pack("<I", int(r_hex[0], 16)))
            l_port = int(l_hex[1], 16)
            r_port = int(r_hex[1], 16)
            connections.append({
                "protocol": "TCP",
                "local_addr": l_ip,
                "local_port": l_port,
                "remote_addr": r_ip,
                "remote_port": r_port,
                "state": "LISTEN" if state_id == 10 else "ESTABLISHED" if state_id == 1 else str(state_id),
                "pid": 0,
                "process_name": "system",
            })
        return connections, True
    except Exception:
        return [], False


def collect_system_telemetry(force_refresh: bool = False) -> dict[str, Any]:
    """Collect active host TCP/UDP connections and process names safely with a short cache."""
    global _TELEMETRY_CACHE, _TELEMETRY_CACHE_TS
    now_mono = time.monotonic()
    if not force_refresh:
        with _TELEMETRY_LOCK:
            if _TELEMETRY_CACHE is not None:
                ttl = (
                    _TELEMETRY_TTL_AVAILABLE
                    if _TELEMETRY_CACHE.get("telemetry_available")
                    else _TELEMETRY_TTL_UNAVAILABLE
                )
                if now_mono - _TELEMETRY_CACHE_TS < ttl:
                    return dict(_TELEMETRY_CACHE)

    if os.name == "nt":
        proc_map = _win32_process_map()
        conns, available = _win32_iphlpapi_connections(proc_map)
        if not available:
            # Fallback to quick netstat/tasklist only if Win32 table failed outside sandbox
            try:
                out = subprocess.check_output(
                    ["netstat", "-ano"],
                    text=True,
                    timeout=2,
                    stderr=subprocess.DEVNULL,
                )
                t_out = subprocess.check_output(
                    ["tasklist", "/FO", "CSV", "/NH"],
                    text=True,
                    timeout=2,
                    stderr=subprocess.DEVNULL,
                )
                for row in csv.reader(io.StringIO(t_out)):
                    if len(row) >= 2 and row[1].isdigit():
                        proc_map[int(row[1])] = row[0]
                for line in out.splitlines():
                    cols = line.split()
                    if len(cols) >= 4 and cols[0] in ("TCP", "UDP"):
                        proto = cols[0]
                        l_host, _, l_port = cols[1].rpartition(":")
                        r_host, _, r_port = cols[2].rpartition(":")
                        pid = int(cols[-1]) if cols[-1].isdigit() else 0
                        raw_state = cols[3].upper() if proto == "TCP" and len(cols) >= 5 else "LISTEN"
                        state = "LISTEN" if raw_state == "LISTENING" else raw_state
                        conns.append({
                            "protocol": proto,
                            "local_addr": l_host.strip("[]"),
                            "local_port": int(l_port) if l_port.isdigit() else 0,
                            "remote_addr": r_host.strip("[]"),
                            "remote_port": int(r_port) if r_port.isdigit() else 0,
                            "state": state,
                            "pid": pid,
                            "process_name": proc_map.get(pid, f"pid-{pid}"),
                        })
                available = True
            except Exception:
                available = False
    else:
        proc_map = {}
        conns, available = _linux_proc_connections()

    _STATE_PRIORITY = {"ESTABLISHED": 0, "SYN_RCVD": 1, "SYN_SENT": 2, "CLOSE_WAIT": 3, "LISTEN": 4}
    conns.sort(
        key=lambda c: (
            _STATE_PRIORITY.get(str(c.get("state") or "").upper(), 5),
            1 if _is_local_ip(str(c.get("remote_addr") or "")) else 0,
            int(c.get("local_port") or 0),
        )
    )

    snapshot = {
        "telemetry_available": available,
        "connections": conns,
        "process_count": len({c["pid"] for c in conns if c.get("pid")}),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    with _TELEMETRY_LOCK:
        _TELEMETRY_CACHE = dict(snapshot)
        _TELEMETRY_CACHE_TS = time.monotonic()
    return snapshot


def _infer_socket_protocol(proto: str, local_port: int, remote_port: int) -> str:
    for port in (remote_port, local_port):
        if port == 443:
            return "HTTPS"
        if port in (80, 8080, 8000, 5173):
            return "HTTP"
        if port == 53:
            return "DNS"
        if port == 22:
            return "SSH"
        if port in (20, 21):
            return "FTP"
        if port in (25, 465, 587):
            return "SMTP"
    return proto.upper() or "TCP"


def analyze_system_threats(
    *,
    connections: list[dict[str, Any]],
    blocked_ports: list[int],
    ip_blocklist: list[str],
    ip_allowlist: list[str],
    mode: str = "blocking",
    org_id: int = 1,
    now_monotonic: float | None = None,
) -> list[dict[str, Any]]:
    """Detect system-wide network/process policy events and threats from active host telemetry."""
    findings: list[dict[str, Any]] = []
    blocked_port_set = {int(p) for p in blocked_ports}
    allow_set = {ip.strip().lower() for ip in ip_allowlist}
    block_set = {ip.strip().lower() for ip in ip_blocklist}

    now_ts = now_monotonic if now_monotonic is not None else time.monotonic()
    ports_by_remote: dict[str, set[int]] = defaultdict(set)
    conns_by_remote: dict[str, int] = defaultdict(int)
    listening_ports_set = {
        int(c.get("local_port") or 0)
        for c in connections
        if str(c.get("state", "")).upper() == "LISTEN" and int(c.get("local_port") or 0) > 0
    }

    for conn in connections:
        proto = str(conn.get("protocol", "TCP")).upper()
        local_addr = str(conn.get("local_addr", "0.0.0.0"))
        local_port = int(conn.get("local_port") or 0)
        remote_addr = str(conn.get("remote_addr", "*")).strip()
        remote_port = int(conn.get("remote_port") or 0)
        state = str(conn.get("state", "")).upper()
        pid = int(conn.get("pid") or 0)
        proc = str(conn.get("process_name") or f"pid-{pid}")
        proc_lower = proc.lower()
        remote_lower = remote_addr.lower()

        if state in _IGNORED_SOCKET_STATES:
            continue

        is_external = not _is_local_ip(remote_addr)
        is_inbound = state == "SYN_RCVD" or (local_port in listening_ports_set and is_external)

        if is_inbound:
            direction = "inbound"
            src_ip, src_port = remote_addr, (remote_port or None)
            dst_ip, dst_port = local_addr, (local_port or None)
        elif state == "LISTEN":
            direction = "inbound"
            src_ip, src_port = local_addr, (local_port or None)
            dst_ip, dst_port = local_addr, (local_port or None)
        else:
            direction = "outbound"
            src_ip, src_port = local_addr, (local_port or None)
            dst_ip, dst_port = remote_addr, (remote_port or None)

        inferred_proto = _infer_socket_protocol(proto, local_port, remote_port)

        if is_external and is_inbound and remote_lower not in allow_set and local_port > 0:
            conns_by_remote[remote_addr] += 1
            ports_by_remote[remote_addr].add(local_port)

        # Do not classify PID 0 / System Idle pseudo-processes as attacks.
        if pid == 0 or proc_lower in ("[system process]", "system idle process"):
            continue

        # 1. Blocklisted IP connection (policy observation — passive socket monitor does not drop kernel sockets)
        if is_external and remote_lower in block_set and remote_lower not in allow_set:
            risk_level = "medium" if is_inbound else "low"
            risk_score = 55.0 if is_inbound else 35.0
            findings.append({
                "rule_code": "SYS-IP-BLOCK",
                "attack_type": "System: Blocked IP Connection",
                "detection_status": "Blocked Policy Connection",
                "enforcement_status": "Alert Generated",
                "risk_level": risk_level,
                "risk_score": risk_score,
                "website_domain": remote_addr,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": inferred_proto,
                "direction": direction,
                "packet_count": 1,
                "method": proto,
                "endpoint": f"{proc} (PID {pid})",
                "action_taken": "monitored",
                "reason": (
                    f"Passive socket monitor observed {direction} connection by '{proc}' (PID {pid}) "
                    f"between {src_ip}:{src_port or '*'} and blocklisted IP {remote_addr}:{remote_port or '*'} ({state})."
                ),
                "pid": pid,
                "process_name": proc,
                "remote_addr": remote_addr,
                "remote_port": remote_port,
            })
            continue

        # 2. Blocked Port violation
        violated_port = None
        if local_port in blocked_port_set:
            violated_port = local_port
        elif is_external and remote_port in blocked_port_set:
            violated_port = remote_port
        if violated_port is not None:
            risk_level = "medium" if state == "LISTEN" or is_inbound else "low"
            risk_score = 55.0 if risk_level == "medium" else 35.0
            findings.append({
                "rule_code": "SYS-PORT-BLOCK",
                "attack_type": "System: Blocked Port Activity",
                "detection_status": "Blocked Policy Connection",
                "enforcement_status": "Alert Generated",
                "risk_level": risk_level,
                "risk_score": risk_score,
                "website_domain": remote_addr if is_external else local_addr,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": inferred_proto,
                "direction": direction,
                "packet_count": 1,
                "method": proto,
                "endpoint": f"{proc} (PID {pid}, port {violated_port})",
                "action_taken": "monitored",
                "reason": (
                    f"Passive socket monitor observed '{proc}' (PID {pid}) using policy-blocked port "
                    f"{violated_port} ({state})."
                ),
                "pid": pid,
                "process_name": proc,
                "remote_addr": remote_addr,
                "remote_port": violated_port,
            })
            continue

        # 3. Suspicious backdoor / reverse-shell C2 port
        if is_external and remote_port in SUSPICIOUS_BACKDOOR_PORTS and remote_lower not in allow_set:
            findings.append({
                "rule_code": "SYS-C2-PORT",
                "attack_type": "System: Suspicious C2 / Backdoor Port",
                "detection_status": "Potential Attack",
                "enforcement_status": "Alert Generated",
                "risk_level": "high",
                "risk_score": 78.0,
                "website_domain": remote_addr,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": inferred_proto,
                "direction": direction,
                "packet_count": 1,
                "method": proto,
                "endpoint": f"{proc} (PID {pid})",
                "action_taken": "monitored",
                "reason": (
                    f"Process '{proc}' (PID {pid}) opened {direction} connection to high-risk port "
                    f"{remote_addr}:{remote_port} ({state})."
                ),
                "pid": pid,
                "process_name": proc,
                "remote_addr": remote_addr,
                "remote_port": remote_port,
            })
            continue

        # 4. Living-off-the-land / shell binary making outbound external network connection
        if is_external and proc_lower in SUSPICIOUS_NET_PROCESSES and remote_lower not in allow_set:
            findings.append({
                "rule_code": "SYS-LOLBIN-NET",
                "attack_type": "System: Suspicious Shell Network Activity",
                "detection_status": "Suspicious Activity",
                "enforcement_status": "Alert Generated",
                "risk_level": "medium",
                "risk_score": 58.0,
                "website_domain": remote_addr,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "protocol": inferred_proto,
                "direction": direction,
                "packet_count": 1,
                "method": proto,
                "endpoint": f"{proc} (PID {pid})",
                "action_taken": "monitored",
                "reason": (
                    f"Shell/scripting binary '{proc}' (PID {pid}) opened {direction} connection "
                    f"from {src_ip}:{src_port or '*'} to {dst_ip}:{dst_port or '*'} ({state})."
                ),
                "pid": pid,
                "process_name": proc,
                "remote_addr": remote_addr,
                "remote_port": remote_port,
            })

    # 5. Time-windowed multi-port scan analysis (inbound SYN_RCVD / LISTEN probes across distinct ports)
    with _DEDUP_LOCK:
        for remote_addr, touched_ports in ports_by_remote.items():
            dq = _PORT_PROBE_HISTORY[(org_id, remote_addr)]
            for p_num in touched_ports:
                dq.append((now_ts, p_num))
        cutoff = now_ts - _PORT_SCAN_WINDOW_SECONDS
        stale_keys = []
        for key, dq in _PORT_PROBE_HISTORY.items():
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(key)
        for key in stale_keys:
            del _PORT_PROBE_HISTORY[key]

        window_summary = {
            r_addr: (
                len({p for _, p in _PORT_PROBE_HISTORY[(org_id, r_addr)]}),
                len(_PORT_PROBE_HISTORY[(org_id, r_addr)]),
                sorted({p for _, p in _PORT_PROBE_HISTORY[(org_id, r_addr)]}),
            )
            for r_addr in ports_by_remote
            if (org_id, r_addr) in _PORT_PROBE_HISTORY
        }

    for remote_addr, (distinct_ports, probe_count, port_list) in window_summary.items():
        if distinct_ports >= 5:
            is_confirmed = distinct_ports >= 10 or probe_count >= 20
            findings.append({
                "rule_code": "SYS-PORT-SCAN",
                "attack_type": "Port Scanning",
                "detection_status": "Confirmed Attack" if is_confirmed else "Potential Attack",
                "enforcement_status": "Alert Generated",
                "risk_level": "high" if is_confirmed or distinct_ports >= 6 else "medium",
                "risk_score": 84.0 if is_confirmed else 72.0,
                "website_domain": "host:network-interface",
                "source_ip": remote_addr,
                "destination_ip": "127.0.0.1",
                "source_port": None,
                "destination_port": port_list[0] if port_list else None,
                "protocol": "TCP",
                "direction": "inbound",
                "packet_count": max(probe_count, conns_by_remote.get(remote_addr, distinct_ports)),
                "method": "TCP",
                "endpoint": f"Probed {distinct_ports} distinct local port(s) in {int(_PORT_SCAN_WINDOW_SECONDS)}s",
                "action_taken": "monitored",
                "reason": (
                    f"External host {remote_addr} probed {distinct_ports} distinct local port(s) "
                    f"({', '.join(map(str, port_list[:8]))}) within {int(_PORT_SCAN_WINDOW_SECONDS)}s."
                ),
                "pid": 0,
                "process_name": "network-interface",
                "remote_addr": remote_addr,
                "remote_port": port_list[0] if port_list else 0,
            })

    return findings


def run_system_scan(
    *,
    org_id: int | None = None,
    override_connections: list[dict[str, Any]] | None = None,
    deduplicate: bool = True,
) -> dict[str, Any]:
    """Scan host connections, detect system-wide threats, and log new alerts to Attack Monitoring."""
    telemetry = (
        {
            "telemetry_available": True,
            "connections": override_connections,
            "process_count": len({c.get("pid") for c in override_connections if c.get("pid")}),
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }
        if override_connections is not None
        else collect_system_telemetry(force_refresh=True)
    )

    with get_db() as db:
        resolved_org_id = org_id if org_id is not None else resolve_gateway_org_id(db, 1)
        if resolved_org_id is None:
            return {
                **telemetry,
                "findings": [],
                "logged_events": 0,
                "listening_ports": [],
            }
        ensure_org_defaults(db, resolved_org_id)
        fw_row = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (resolved_org_id,))
        mode = str(fw_row["mode"]) if fw_row else "blocking"
        allowlist = json.loads(fw_row.get("ip_allowlist_json") or "[]") if fw_row else []
        blocklist = json.loads(fw_row.get("ip_blocklist_json") or "[]") if fw_row else []
        blocked_ports = [int(p) for p in json.loads(fw_row.get("blocked_ports_json") or "[]")] if fw_row else []
        auto_response = bool(fw_row.get("auto_response_enabled", 1)) if fw_row else True

        findings = analyze_system_threats(
            connections=telemetry["connections"],
            blocked_ports=blocked_ports,
            ip_blocklist=blocklist,
            ip_allowlist=allowlist,
            mode=mode,
            org_id=resolved_org_id,
        )

        now = time.monotonic()
        current_persistent_keys: set[tuple[Any, ...]] = set()
        for f in findings:
            current_persistent_keys.add((
                resolved_org_id,
                f["rule_code"],
                f["process_name"],
                f["source_ip"],
                f["destination_ip"],
                f["destination_port"],
            ))

        logged_events = 0
        for f in findings:
            dedup_key = (
                resolved_org_id,
                f["rule_code"],
                f["process_name"],
                f["source_ip"],
                f["destination_ip"],
                f["destination_port"],
            )
            if deduplicate:
                with _DEDUP_LOCK:
                    last = _SEEN_FINDINGS.get(dedup_key, 0.0)
                    still_active = dedup_key in _ACTIVE_PERSISTENT_KEYS
                    if still_active or (now - last < _FINDING_COOLDOWN_SECONDS):
                        _ACTIVE_PERSISTENT_KEYS.add(dedup_key)
                        continue
                    _SEEN_FINDINGS[dedup_key] = now
                    _ACTIVE_PERSISTENT_KEYS.add(dedup_key)

            record_security_event(
                db,
                org_id=resolved_org_id,
                website_id=None,
                website_domain=f["website_domain"],
                source_ip=f["source_ip"],
                destination_ip=f["destination_ip"],
                source_port=f["source_port"],
                destination_port=f["destination_port"],
                protocol=f["protocol"],
                direction=f["direction"],
                packet_count=f["packet_count"],
                method=f["method"],
                endpoint=f["endpoint"],
                attack_type=f["attack_type"],
                risk_level=f["risk_level"],
                risk_score=f["risk_score"],
                ml_anomaly_score=round(f["risk_score"] / 100.0, 2),
                matched_rule=f["rule_code"],
                action_taken=f["action_taken"],
                detection_status=f["detection_status"],
                enforcement_status=f["enforcement_status"],
                false_positive_mitigated=False,
                raw_snippet=f["reason"],
            )
            logged_events += 1

            # Passive OS telemetry never auto-bans; only queue recommendations for Potential/Confirmed Attacks.
            if auto_response and f["detection_status"] in ("Potential Attack", "Confirmed Attack") and not _is_local_ip(f["source_ip"]):
                maybe_create_recommendation(
                    db,
                    org_id=resolved_org_id,
                    source_ip=f["source_ip"],
                    attack_type=f["attack_type"],
                    threat_result={
                        "risk_score": f["risk_score"],
                        "recommendation": {
                            "title": f"Investigate {f['attack_type']} from {f['source_ip']}",
                            "recommendation_type": "block_ip",
                            "reason": f["reason"],
                        },
                    },
                    auto_ban=False,
                )

        if deduplicate:
            with _DEDUP_LOCK:
                org_stale = [k for k in _ACTIVE_PERSISTENT_KEYS if k[0] == resolved_org_id and k not in current_persistent_keys]
                for k in org_stale:
                    _ACTIVE_PERSISTENT_KEYS.discard(k)

    listening_ports = sorted(
        {
            (c["protocol"], c["local_addr"], c["local_port"], c["process_name"], c["pid"])
            for c in telemetry["connections"]
            if str(c.get("state", "")).upper() == "LISTEN"
        },
        key=lambda item: (item[2], item[0]),
    )

    return {
        "telemetry_available": telemetry["telemetry_available"],
        "scanned_at": telemetry["scanned_at"],
        "process_count": telemetry["process_count"],
        "connection_count": len(telemetry["connections"]),
        "connections": telemetry["connections"][:120],
        "listening_ports": [
            {
                "protocol": p[0],
                "local_addr": p[1],
                "local_port": p[2],
                "process_name": p[3],
                "pid": p[4],
            }
            for p in listening_ports[:60]
        ],
        "findings": findings,
        "logged_events": logged_events,
    }


def start_background_monitor(interval_seconds: float = 10.0) -> None:
    """Start periodic system-wide attack monitoring when SENTINEL_SYSTEM_MONITOR=1."""
    global _BG_THREAD
    if os.getenv("SENTINEL_SYSTEM_MONITOR", "0") != "1":
        return
    if _BG_THREAD is not None and _BG_THREAD.is_alive():
        return

    _BG_STOP.clear()

    def _loop() -> None:
        while not _BG_STOP.is_set():
            try:
                run_system_scan(deduplicate=True)
            except Exception:
                pass
            _BG_STOP.wait(interval_seconds)

    _BG_THREAD = threading.Thread(target=_loop, daemon=True, name="sentinel-system-monitor")
    _BG_THREAD.start()


def stop_background_monitor() -> None:
    """Stop periodic system-wide attack monitoring."""
    _BG_STOP.set()


@router.get("/monitor")
def get_system_monitor(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return live host network/process telemetry and detect any system-wide attacks."""
    return run_system_scan(org_id=current_user["org_id"], deduplicate=True)


@router.post("/scan")
def trigger_system_scan(
    payload: SystemScanRequest | None = Body(default=None),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Run an immediate system-wide security scan and log any detected attacks."""
    override = payload.connections if payload else None
    return run_system_scan(
        org_id=current_user["org_id"],
        override_connections=override,
        deduplicate=override is None,
    )
