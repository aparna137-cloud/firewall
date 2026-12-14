"""Enterprise Attack Detection Matrix, Protocol Separation, Connections, and 12-Chart Analytics Helpers."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import re
from typing import Any


CONNECTION_PROTOCOL_CATALOG: list[dict[str, Any]] = [
    {"protocol": "IPv4", "layer": "Network Layer", "port_label": "N/A (Network Layer)", "live_capable": True, "note": "IPv4 packet routing observed via sockets and proxy."},
    {"protocol": "IPv6", "layer": "Network Layer", "port_label": "N/A (Network Layer)", "live_capable": True, "note": "IPv6 addresses observed via Win32 dual-stack sockets / proxy."},
    {"protocol": "ICMP", "layer": "Network Layer", "port_label": "N/A (No TCP/UDP Port)", "live_capable": False, "note": "Requires raw packet capture (Npcap/scapy)."},
    {"protocol": "TCP", "layer": "Transport Layer", "port_label": "Service / Ephemeral Ports", "live_capable": True, "note": "Reliable stateful transport observed in OS socket tables & proxy."},
    {"protocol": "UDP", "layer": "Transport Layer", "port_label": "Service / Ephemeral Ports", "live_capable": True, "note": "Connectionless datagram endpoints observed in OS socket tables."},
    {"protocol": "HTTP", "layer": "Application Layer", "port_label": "80 / 8080", "live_capable": True, "note": "Full HTTP header, URI, method, and payload inspection in WAF & Proxy."},
    {"protocol": "HTTPS", "layer": "Application Layer", "port_label": "443", "live_capable": True, "note": "HTTPS CONNECT hostname/policy enforcement in Proxy; port 443 sockets alone are treated as uninspected TLS/TCP."},
    {"protocol": "TLS", "layer": "Application Layer", "port_label": "443 / TLS", "live_capable": False, "note": "Deep TLS handshake/JA3/SNI inspection requires packet capture or TLS MITM termination."},
    {"protocol": "DNS", "layer": "Application Layer", "port_label": "53 (TCP/UDP)", "live_capable": False, "note": "DNS payload queries require raw UDP/53 inspection (port 53 socket activity only if observed)."},
    {"protocol": "SMTP", "layer": "Application Layer", "port_label": "25 / 465 / 587", "live_capable": False, "note": "Application payload not inspected; socket port exposure only."},
    {"protocol": "FTP", "layer": "Application Layer", "port_label": "20 / 21", "live_capable": False, "note": "Application command inspection not implemented; socket port exposure only."},
    {"protocol": "SSH", "layer": "Application Layer", "port_label": "22", "live_capable": False, "note": "SSH auth logs are not ingested; socket port exposure only."},
    {"protocol": "DHCP", "layer": "Application Layer", "port_label": "67 / 68 (UDP)", "live_capable": False, "note": "Requires raw Layer-2 broadcast capture."},
]


ENTERPRISE_MATRIX_DEFINITIONS: list[dict[str, Any]] = [
    # WEB APPLICATION ATTACKS (10)
    {
        "category_group": "Web Application Attacks",
        "attack_type": "SQL Injection",
        "match_names": ["SQL Injection"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "OWASP CRS Regex + IsolationForest ML Anomaly",
        "required_capability": "HTTP/Proxy payload inspection",
        "threshold": "Rule CRS-942100 match in URI, query, or body",
        "implementation_status": "Fully Implemented",
        "default_severity": "CRITICAL",
        "description": "Injecting SQL operators into application inputs to read or manipulate backend databases.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Cross-Site Scripting",
        "match_names": ["XSS", "Cross-Site Scripting"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "OWASP CRS Regex + IsolationForest ML Anomaly",
        "required_capability": "HTTP/Proxy payload inspection",
        "threshold": "Rule CRS-941100 match (<script>, javascript:, DOM events)",
        "implementation_status": "Fully Implemented",
        "default_severity": "HIGH",
        "description": "Injecting malicious client-side scripts into web parameters or form submissions.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Path Traversal",
        "match_names": ["Path Traversal"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "OWASP CRS Regex",
        "required_capability": "HTTP/Proxy URI & body inspection",
        "threshold": "Rule CRS-930100 directory climbing (../) match",
        "implementation_status": "Fully Implemented",
        "default_severity": "HIGH",
        "description": "Navigating outside the web root directory to access protected host files.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Command Injection",
        "match_names": ["RCE", "Command Injection"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "OWASP CRS Regex + ML Anomaly",
        "required_capability": "HTTP/Proxy payload inspection",
        "threshold": "Rule CRS-932100 shell metacharacter & command match",
        "implementation_status": "Fully Implemented",
        "default_severity": "CRITICAL",
        "description": "Attempting to execute unauthorized OS shell commands via web inputs.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Local File Inclusion",
        "match_names": ["Local File Inclusion", "Path Traversal"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "OWASP CRS LFI/Traversal Signature (CRS-930100)",
        "required_capability": "HTTP URI/query inspection",
        "threshold": "Sensitive local file path reference (/etc/passwd, win.ini)",
        "implementation_status": "Partially Implemented",
        "default_severity": "HIGH",
        "description": "Forcing a web application to include and expose local server files.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Remote File Inclusion",
        "match_names": ["Remote File Inclusion"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "Not Implemented",
        "required_capability": "Remote URL include parameter parser & SSRF/RFI signature set",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "HIGH",
        "description": "Tricking an application into fetching and executing scripts from an external URL.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "HTTP Request Flood",
        "match_names": ["HTTP Flood", "Rate Limit"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "Sliding-Window Rate Limiter",
        "required_capability": "Proxy & WAF request counter per IP",
        "threshold": "Exceeds configured rate_limit_requests within rate_limit_window_seconds",
        "implementation_status": "Fully Implemented",
        "default_severity": "HIGH",
        "description": "High-volume bursts of HTTP requests capable of overwhelming endpoints.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Suspicious HTTP Methods",
        "match_names": ["Suspicious HTTP"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "WAF Engine HTTP Verb Allow/Deny Check (CRS-911100)",
        "required_capability": "HTTP method inspection",
        "threshold": "TRACE, TRACK, DEBUG methods (or unauthorized CONNECT)",
        "implementation_status": "Fully Implemented",
        "default_severity": "MEDIUM",
        "description": "Use of diagnostic or potentially dangerous HTTP verbs against web endpoints.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Malicious User-Agent",
        "match_names": ["Suspicious HTTP", "Malicious User-Agent"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "OWASP CRS Scanner User-Agent Signature (CRS-920100)",
        "required_capability": "HTTP header inspection",
        "threshold": "Known offensive scanner UAs (sqlmap, nikto, gobuster, nmap, etc.)",
        "implementation_status": "Fully Implemented",
        "default_severity": "MEDIUM",
        "description": "Traffic identifying itself with known automated attack or enumeration tools.",
    },
    {
        "category_group": "Web Application Attacks",
        "attack_type": "Directory Enumeration",
        "match_names": ["Directory Enumeration"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "Partial (Scanner UA only; upstream 404 burst tracking not implemented)",
        "required_capability": "Response HTTP 404 tracking per client IP",
        "threshold": "Not Monitored – Required upstream 404 response correlation not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "MEDIUM",
        "description": "Systematic brute-forcing of hidden paths and admin directories.",
    },
    # NETWORK ATTACKS (8)
    {
        "category_group": "Network Attacks",
        "attack_type": "SYN Flood",
        "match_names": ["SYN Flood"],
        "protocol": "TCP",
        "osi_layer": "Transport (Layer 4)",
        "detection_method": "None (No Raw Packet Capture)",
        "required_capability": "Raw TCP flag & SYN/ACK packet counter (Npcap/scapy)",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "CRITICAL",
        "description": "Exhausting connection tables with incomplete half-open TCP SYN handshakes.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "UDP Flood",
        "match_names": ["UDP Flood"],
        "protocol": "UDP",
        "osi_layer": "Transport (Layer 4)",
        "detection_method": "None (No Raw Packet Capture)",
        "required_capability": "Raw UDP datagram rate & byte telemetry (Npcap/scapy)",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "HIGH",
        "description": "Sending excessive UDP datagrams to saturate bandwidth or random host ports.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "ICMP Flood",
        "match_names": ["ICMP Flood"],
        "protocol": "ICMP",
        "osi_layer": "Network (Layer 3)",
        "detection_method": "None (No Raw Packet Capture)",
        "required_capability": "Raw ICMP echo-request packet capture (Npcap/scapy)",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "HIGH",
        "description": "Overwhelming a host or link with ICMP ping echo requests.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "Port Scanning",
        "match_names": ["Port Scanning", "System: Port Scan / Connection Burst"],
        "protocol": "TCP / UDP",
        "osi_layer": "Transport (Layer 4)",
        "detection_method": "Windows Socket Monitor Sliding-Window Multi-Port Heuristic",
        "required_capability": "OS active socket table access (Win32 iphlpapi)",
        "threshold": ">= 5 distinct local ports probed by external IP in 60s (>=10 Confirmed)",
        "implementation_status": "Partially Implemented",
        "default_severity": "MEDIUM",
        "description": "Probing multiple destination ports sequentially to enumerate listening services.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "TCP Anomalies",
        "match_names": ["TCP Anomalies"],
        "protocol": "TCP",
        "osi_layer": "Transport (Layer 4)",
        "detection_method": "None (No Raw TCP Header Visibility)",
        "required_capability": "Raw TCP header flag inspection (Xmas, NULL, FIN scans)",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "MEDIUM",
        "description": "Malformed TCP flags, out-of-window packets, or stealth scan combinations.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "Suspicious Connection Attempts",
        "match_names": ["System: Suspicious C2 / Backdoor Port", "System: Suspicious Shell Network Activity"],
        "protocol": "TCP / UDP",
        "osi_layer": "Transport / Process",
        "detection_method": "Windows Socket + Process Telemetry (Backdoor Ports & LOLBin Network)",
        "required_capability": "OS socket & process table access",
        "threshold": "Outbound shell binary connection or known backdoor/C2 port (e.g. 4444, 1337)",
        "implementation_status": "Partially Implemented",
        "default_severity": "HIGH",
        "description": "High-risk reverse-shell ports or scripting binaries opening unexpected network sockets.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "Unusual Traffic Spikes",
        "match_names": ["Anomalous Traffic", "HTTP Flood"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "IsolationForest ML Anomaly + Rate Ratio Telemetry",
        "required_capability": "HTTP Proxy & WAF inspection pipeline",
        "threshold": "Combined anomaly score above sensitivity threshold",
        "implementation_status": "Partially Implemented",
        "default_severity": "MEDIUM",
        "description": "Traffic statistically deviating from baseline HTTP feature distributions.",
    },
    {
        "category_group": "Network Attacks",
        "attack_type": "IP-Based Threats",
        "match_names": ["System: Blocked IP Connection", "Blocked IP"],
        "protocol": "IPv4 / IPv6",
        "osi_layer": "Network (Layer 3)",
        "detection_method": "Blocklist Policy Check (Proxy & Socket Monitor)",
        "required_capability": "Organization IP blocklist + proxy/socket monitoring",
        "threshold": "Exact match against administrator-configured blocklist",
        "implementation_status": "Partially Implemented",
        "default_severity": "LOW",
        "description": "Connections involving IP addresses explicitly placed on the organization blocklist.",
    },
    # APPLICATION AND AUTHENTICATION ATTACKS (5)
    {
        "category_group": "Application & Authentication Attacks",
        "attack_type": "SSH Brute Force",
        "match_names": ["SSH Brute Force"],
        "protocol": "SSH",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "None (No SSH Auth Log Ingestion)",
        "required_capability": "SSH daemon authentication failure log collector",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "HIGH",
        "description": "Repeated failed SSH login attempts attempting credential guessing.",
    },
    {
        "category_group": "Application & Authentication Attacks",
        "attack_type": "FTP Brute Force",
        "match_names": ["FTP Brute Force"],
        "protocol": "FTP",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "None (No FTP Auth Log Ingestion)",
        "required_capability": "FTP server failed-login telemetry or DPI",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "MEDIUM",
        "description": "Automated password guessing against FTP login services.",
    },
    {
        "category_group": "Application & Authentication Attacks",
        "attack_type": "HTTP Authentication Brute Force",
        "match_names": ["Brute Force", "HTTP Authentication Brute Force"],
        "protocol": "HTTP / HTTPS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "None (No Upstream 401/Login-Failure Telemetry)",
        "required_capability": "Upstream HTTP 401/403 login-failure tracking",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "HIGH",
        "description": "Repeated failed web login attempts targeting application authentication endpoints.",
    },
    {
        "category_group": "Application & Authentication Attacks",
        "attack_type": "DNS Tunneling",
        "match_names": ["DNS Tunneling"],
        "protocol": "DNS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "None (No Raw DNS Packet Inspection)",
        "required_capability": "DNS query payload length & subdomain entropy inspection",
        "threshold": "Not Monitored – Required inspection capability is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "HIGH",
        "description": "Exfiltrating data encoded inside long or high-entropy DNS hostname queries.",
    },
    {
        "category_group": "Application & Authentication Attacks",
        "attack_type": "Suspicious DNS Queries",
        "match_names": ["Suspicious DNS Queries"],
        "protocol": "DNS",
        "osi_layer": "Application (Layer 7)",
        "detection_method": "None (Port 53 packet capture not active; Proxy checks HTTP hostnames against DNS Shield list only)",
        "required_capability": "System DNS resolver / UDP-53 packet capture",
        "threshold": "Not Monitored – Required raw DNS resolver inspection is not implemented.",
        "implementation_status": "Not Implemented",
        "default_severity": "MEDIUM",
        "description": "Malicious DGA domains, C2 DNS lookups, or anomalous TXT queries.",
    },
]


def _parse_utc(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if not raw:
        return datetime.now(timezone.utc)
    s = str(raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
        s = s.replace(" ", "T") + "Z"
    elif re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$", s):
        s += "Z"
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def build_enterprise_matrix(
    *,
    attack_records: list[dict[str, Any]],
    telemetry_available: bool,
) -> list[dict[str, Any]]:
    """Build all 23 Phase 4 detection matrix categories with honest implementation status."""
    out: list[dict[str, Any]] = []
    for item in ENTERPRISE_MATRIX_DEFINITIONS:
        names = {n.lower() for n in item["match_names"]}
        matching = [
            r
            for r in attack_records
            if r["attack_name"].lower() in names or r["raw_attack_type"].lower() in names
        ]
        impl_status = item["implementation_status"]
        # Reflect live OS socket unavailability honestly for host-socket-dependent rules
        if item["attack_type"] in ("Port Scanning", "Suspicious Connection Attempts") and not telemetry_available:
            eff_status = "Monitoring Unavailable" if not matching else impl_status
        else:
            eff_status = impl_status

        supported = impl_status in ("Fully Implemented", "Partially Implemented")
        last_ts = matching[0]["timestamp"] if matching else None
        top_conf = max((float(r.get("confidence") or 0.0) for r in matching), default=0.0)
        out.append({
            **item,
            "implementation_status": eff_status,
            "supported": supported,
            "detected_count": len(matching),
            "last_detected": last_ts,
            "severity": matching[0]["severity"] if matching else item["default_severity"],
            "confidence": round(top_conf, 2),
            "coverage_note": (
                "Not Monitored – Required inspection capability is not implemented."
                if not supported
                else "Monitoring Unavailable – Host socket table access is restricted."
                if eff_status == "Monitoring Unavailable"
                else f"{eff_status} – {item['detection_method']}"
            ),
            "latest_event": matching[0] if matching else None,
        })
    return out


def build_12_analytics_charts(
    *,
    filtered: list[dict[str, Any]],
    attack_records: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    severity_counts: Counter[str],
) -> dict[str, Any]:
    """Generate all 12 Phase 9 visual analytics datasets strictly from collected data."""
    all_time_buckets: dict[str, int] = defaultdict(int)
    confirmed_time_buckets: dict[str, int] = defaultdict(int)
    volume_time_buckets: dict[str, int] = defaultdict(int)

    for r in filtered:
        dt_lbl = _parse_utc(r["timestamp"]).strftime("%m-%d %H:00")
        all_time_buckets[dt_lbl] += 1
        volume_time_buckets[dt_lbl] += int(r.get("traffic_volume_bytes") or 0)
        if r.get("detection_status") == "Confirmed Attack":
            confirmed_time_buckets[dt_lbl] += 1

    sorted_hours = sorted(all_time_buckets.keys())[-16:]

    attacks_by_severity = [
        {"label": lvl, "count": severity_counts.get(lvl, 0)}
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    ]

    proto_counts = Counter(r["protocol"] for r in filtered)
    events_by_protocol = [
        {"label": k, "count": v}
        for k, v in proto_counts.most_common(10)
    ]

    cat_counts = Counter(r["attack_name"] for r in attack_records)
    events_by_attack_category = [
        {"label": k, "count": v}
        for k, v in cat_counts.most_common(10)
    ]

    allowed_cnt = sum(1 for r in filtered if r["firewall_action"] == "Allowed")
    blocked_cnt = sum(1 for r in filtered if r["firewall_action"] in ("Blocked", "Dropped", "Connection Refused"))
    alerted_cnt = sum(1 for r in filtered if r["firewall_action"] in ("Alert Generated", "Under Investigation", "Logged"))
    blocked_vs_allowed = [
        {"label": "Blocked / Dropped", "count": blocked_cnt},
        {"label": "Allowed", "count": allowed_cnt},
        {"label": "Alerted / Logged", "count": alerted_cnt},
    ]

    src_ip_counts = Counter(r["source_ip"] for r in attack_records or filtered)
    top_source_ips = [{"target": k, "count": v} for k, v in src_ip_counts.most_common(8)]

    tgt_counts = Counter(r["destination_ip"] for r in attack_records or filtered)
    top_targeted_ips = [{"target": k, "count": v} for k, v in tgt_counts.most_common(8)]

    conf_buckets = Counter()
    for r in attack_records:
        c = float(r.get("confidence") or 0.0)
        if c >= 0.85:
            conf_buckets["High (>=85%)"] += 1
        elif c >= 0.60:
            conf_buckets["Moderate (60-84%)"] += 1
        elif c >= 0.35:
            conf_buckets["Low (35-59%)"] += 1
        else:
            conf_buckets["Informational (<35%)"] += 1

    rule_counts = Counter(r["matched_rule"] for r in filtered if r.get("matched_rule"))
    top_triggered_rules = [{"label": k, "count": v} for k, v in rule_counts.most_common(8)]

    inc_status_counts = Counter(str(i.get("status") or "New") for i in incidents)
    incident_resolution_trends = [
        {"label": st, "count": inc_status_counts.get(st, 0)}
        for st in ("New", "Under Investigation", "Escalated", "Contained", "Resolved", "Closed", "False Positive")
        if inc_status_counts.get(st, 0) > 0
    ]

    # Legacy chart aliases + full 12 Phase 9 charts
    return {
        "security_events_over_time": [{"label": h, "count": all_time_buckets[h]} for h in sorted_hours],
        "confirmed_attacks_over_time": [{"label": h, "count": confirmed_time_buckets[h]} for h in sorted_hours if confirmed_time_buckets[h] > 0 or all_time_buckets[h] > 0],
        "attacks_over_time": [{"label": h, "count": sum(1 for r in attack_records if _parse_utc(r["timestamp"]).strftime("%m-%d %H:00") == h)} for h in sorted_hours][-12:],
        "attacks_by_severity": attacks_by_severity,
        "events_by_severity": attacks_by_severity,
        "attacks_by_protocol": [{"label": p, "count": v} for p, v in Counter(r["protocol"] for r in attack_records).most_common(8)],
        "events_by_protocol": events_by_protocol,
        "events_by_attack_category": events_by_attack_category,
        "top_attack_types": events_by_attack_category[:6],
        "blocked_vs_allowed": blocked_vs_allowed,
        "top_source_ips": top_source_ips,
        "top_targeted_ips": top_targeted_ips,
        "traffic_volume_over_time": [{"label": h, "count": volume_time_buckets[h]} for h in sorted_hours],
        "confidence_distribution": [{"label": k, "count": v} for k, v in conf_buckets.items()],
        "top_triggered_rules": top_triggered_rules,
        "incident_resolution_trends": incident_resolution_trends,
    }
