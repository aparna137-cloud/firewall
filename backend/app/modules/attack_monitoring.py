"""Complete Attack Monitoring & Threat Analysis API using Real Firewall & System Telemetry."""

from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
import requests

from app.db.database import ensure_org_defaults, get_db
from app.modules.ai_assistant import ATTACK_KNOWLEDGE
from app.modules.auth import get_current_user, require_permission
from app.modules.enterprise_telemetry import (
    CONNECTION_PROTOCOL_CATALOG,
    build_12_analytics_charts,
    build_enterprise_matrix,
)
from app.modules.incidents import correlate_events_for_org
from app.modules.system_health import compute_system_health, compute_system_scorecard
from app.modules.system_monitor import collect_system_telemetry

router = APIRouter(prefix="/api/attack-monitoring", tags=["Attack Monitoring Dashboard"])


class SavedSearchCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    filters: dict[str, Any] = Field(default_factory=dict)


class TablePrefsUpdateRequest(BaseModel):
    table_key: str = Field(default="unified_events", max_length=60)
    preferences: dict[str, Any] = Field(default_factory=dict)

PROTOCOL_CATALOG: list[dict[str, Any]] = [
    {
        "protocol": "IP",
        "layer": "Network Layer",
        "default_port": None,
        "port_label": "N/A (Network Layer)",
        "simple_explanation": "Routes data packets between devices using numerical IP addresses.",
        "live_capable": True,
    },
    {
        "protocol": "ICMP",
        "layer": "Network Layer",
        "default_port": None,
        "port_label": "N/A (No TCP/UDP Port)",
        "simple_explanation": "Used for network diagnostics and reachability checks (such as ping). ICMP does not use ports.",
        "live_capable": False,
    },
    {
        "protocol": "TCP",
        "layer": "Transport Layer",
        "default_port": "Multiple",
        "port_label": "Dynamic / Service Ports",
        "simple_explanation": "Establishes reliable, ordered connections between devices before sending data.",
        "live_capable": True,
    },
    {
        "protocol": "UDP",
        "layer": "Transport Layer",
        "default_port": "Multiple",
        "port_label": "Dynamic / Service Ports",
        "simple_explanation": "Transfers data quickly without establishing a connection handshake first.",
        "live_capable": True,
    },
    {
        "protocol": "HTTP",
        "layer": "Application Layer",
        "default_port": 80,
        "port_label": "80 (or Proxy 8080)",
        "simple_explanation": "Used for standard unencrypted website communication and web requests.",
        "live_capable": True,
    },
    {
        "protocol": "HTTPS",
        "layer": "Application Layer",
        "default_port": 443,
        "port_label": "443",
        "simple_explanation": "Used for encrypted, secure website communication.",
        "live_capable": True,
    },
    {
        "protocol": "DNS",
        "layer": "Application Layer",
        "default_port": 53,
        "port_label": "53 (TCP/UDP)",
        "simple_explanation": "Converts human-readable website names (like example.com) into IP addresses.",
        "live_capable": True,
    },
    {
        "protocol": "SMTP",
        "layer": "Application Layer",
        "default_port": 25,
        "port_label": "25 / 465 / 587",
        "simple_explanation": "Used for sending and relaying emails between mail servers.",
        "live_capable": True,
    },
    {
        "protocol": "FTP",
        "layer": "Application Layer",
        "default_port": 21,
        "port_label": "20 / 21",
        "simple_explanation": "Used for transferring files between a computer and a remote server.",
        "live_capable": True,
    },
    {
        "protocol": "SSH",
        "layer": "Application Layer",
        "default_port": 22,
        "port_label": "22",
        "simple_explanation": "Used for encrypted remote command-line login and server administration.",
        "live_capable": True,
    },
]

DETECTION_MATRIX_DEFINITIONS: list[dict[str, Any]] = [
    {
        "attack_type": "SQL Injection",
        "protocol": "HTTP/HTTPS",
        "supported": True,
        "coverage_note": "Supported – Monitored via OWASP CRS rule CRS-942100 in Proxy & WAF API.",
        "indicator": "SQL keywords, boolean tautologies, or union queries in URI/query/body",
        "simple_explanation": "Someone tried to trick a web database by sneaking database commands into a form or URL.",
    },
    {
        "attack_type": "XSS",
        "protocol": "HTTP/HTTPS",
        "supported": True,
        "coverage_note": "Supported – Monitored via OWASP CRS rule CRS-941100 in Proxy & WAF API.",
        "indicator": "Script tags, inline JavaScript URIs, or DOM event handlers",
        "simple_explanation": "Someone tried to inject hidden browser script code into a web request.",
    },
    {
        "attack_type": "Path Traversal",
        "protocol": "HTTP/HTTPS",
        "supported": True,
        "coverage_note": "Supported – Monitored via OWASP CRS rule CRS-930100 in Proxy & WAF API.",
        "indicator": "Directory-climbing sequences (../) or sensitive OS file paths",
        "simple_explanation": "Someone tried to walk outside the web folder to read private system files.",
    },
    {
        "attack_type": "HTTP Flood",
        "protocol": "HTTP",
        "supported": True,
        "coverage_note": "Supported – Monitored via sliding-window rate limiter in Proxy & WAF API.",
        "indicator": "Unusually high rate of HTTP/HTTPS requests from a single client",
        "simple_explanation": "A device or bot is sending requests too rapidly in a short window.",
    },
    {
        "attack_type": "Port Scanning",
        "protocol": "TCP/UDP",
        "supported": True,
        "coverage_note": "Supported (Host Socket Heuristic) – Time-windowed multi-port probe tracking via OS sockets.",
        "indicator": "Repeated inbound probes across 5+ distinct listening/local ports within 60s",
        "simple_explanation": "An external device is probing multiple network ports to discover open services.",
    },
    {
        "attack_type": "SYN Flood",
        "protocol": "TCP",
        "supported": False,
        "coverage_note": "Not Monitored – Required traffic inspection is not implemented.",
        "indicator": "Requires TCP SYN/ACK flag and raw packet-rate inspection",
        "simple_explanation": "Requires raw packet/TCP-flag capture to distinguish half-open SYN floods from normal traffic.",
    },
    {
        "attack_type": "UDP Flood",
        "protocol": "UDP",
        "supported": False,
        "coverage_note": "Not Monitored – Required traffic inspection is not implemented.",
        "indicator": "Requires per-packet UDP traffic volume and datagram rate counters",
        "simple_explanation": "Requires packet-level UDP byte and datagram counters not available via socket snapshots.",
    },
    {
        "attack_type": "ICMP Flood",
        "protocol": "ICMP",
        "supported": False,
        "coverage_note": "Not Monitored – Required traffic inspection is not implemented.",
        "indicator": "Requires raw ICMP echo-request packet capture",
        "simple_explanation": "ICMP uses no ports and requires raw packet capture that is not enabled in userspace.",
    },
    {
        "attack_type": "DNS Tunneling",
        "protocol": "DNS",
        "supported": False,
        "coverage_note": "Not Monitored – Required traffic inspection is not implemented.",
        "indicator": "Requires DNS query payload and subdomain entropy inspection",
        "simple_explanation": "Requires inspecting raw DNS query payloads inside UDP/53 packets.",
    },
    {
        "attack_type": "Brute Force",
        "protocol": "SSH/FTP/HTTP",
        "supported": False,
        "coverage_note": "Not Monitored – Required traffic inspection is not implemented.",
        "indicator": "Requires SSH/FTP/HTTP authentication failure log correlation",
        "simple_explanation": "Requires failed login telemetry from SSH, FTP, or target authentication logs.",
    },
    {
        "attack_type": "IP Spoofing",
        "protocol": "IP",
        "supported": False,
        "coverage_note": "Not Monitored – Required traffic inspection is not implemented.",
        "indicator": "Requires Layer-3 IP header and ingress interface validation",
        "simple_explanation": "Requires inspecting raw IP packet headers and network interface routing.",
    },
]

ACTION_MEANINGS: dict[str, str] = {
    "Blocked": "The proxy or WAF actively blocked the request before it reached the target.",
    "Dropped": "The proxy or rate limiter rejected the excess traffic with HTTP 429.",
    "Connection Refused": "The proxy refused to open the encrypted HTTPS tunnel for the blocked target.",
    "Alert Generated": "The monitor observed this event and raised an alert without dropping OS-level traffic.",
    "Logged": "The firewall recorded this event for auditing and baseline tracking.",
    "Under Investigation": "A response recommendation is queued for administrator review and confirmation.",
    "Allowed": "The firewall verified this traffic as normal and permitted it to pass.",
}


def _parse_utc(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(timezone.utc)
    s = str(raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
        s = s.replace(" ", "T") + "Z"
    elif re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$", s):
        s += "Z"
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return datetime.now(timezone.utc)


def _severity_label(risk_level: str, risk_score: float, attack_type: str = "") -> str:
    if attack_type == "None" and risk_score < 20:
        return "INFO"
    lvl = (risk_level or "").strip().upper()
    if lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        return lvl
    if risk_score >= 85:
        return "CRITICAL"
    if risk_score >= 65:
        return "HIGH"
    if risk_score >= 38:
        return "MEDIUM"
    if risk_score >= 15:
        return "LOW"
    return "INFO"


def _infer_protocol_and_ports(ev: dict[str, Any]) -> tuple[str, int | None, int | None]:
    method = str(ev.get("method") or "GET").upper()
    endpoint = str(ev.get("endpoint") or "")
    attack_type = str(ev.get("attack_type") or "")
    domain = str(ev.get("website_domain") or "")

    # Extract explicit ports if formatted in endpoint (e.g., "192.168.1.10:51002 -> 203.0.113.44:4444" or "port 2222")
    src_port: int | None = None
    dst_port: int | None = None
    arrow_match = re.search(r":(\d+)\s*->\s*[^:]+:(\d+)", endpoint)
    if arrow_match:
        src_port = int(arrow_match.group(1))
        dst_port = int(arrow_match.group(2))
    else:
        single_port = re.search(r"(?:->\s*[^:]+:|port\s+)(\d+)", endpoint, re.IGNORECASE)
        if single_port:
            dst_port = int(single_port.group(1))

    at_lower = attack_type.lower()
    if "icmp" in at_lower:
        return "ICMP", None, None
    if "ip spoofing" in at_lower or attack_type in ("Blocked IP", "System: Blocked IP Connection"):
        if dst_port is None and method in ("GET", "POST", "PUT", "DELETE", "CONNECT"):
            return "HTTP", src_port, 80
        if attack_type == "Blocked IP" and not endpoint.startswith("/"):
            return "IP", None, None
    if "dns" in at_lower or dst_port == 53:
        return "DNS", src_port, dst_port or 53
    if "ssh" in at_lower or dst_port == 22 or "ssh" in endpoint.lower():
        return "SSH", src_port, dst_port or 22
    if "ftp" in at_lower or dst_port in (20, 21) or "ftp" in endpoint.lower():
        return "FTP", src_port, dst_port or 21
    if "smtp" in at_lower or dst_port in (25, 465, 587) or "smtp" in endpoint.lower():
        return "SMTP", src_port, dst_port or 25
    if method == "CONNECT" or dst_port == 443 or "https" in domain.lower():
        return "HTTPS", src_port, dst_port or 443
    if method == "UDP":
        return "UDP", src_port, dst_port
    if method == "TCP":
        return "TCP", src_port, dst_port
    if method in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "DOWNLOAD"):
        return "HTTP", src_port, dst_port or 80
    return "TCP", src_port, dst_port


def _canonical_attack_name(ev: dict[str, Any]) -> str:
    raw_type = str(ev.get("attack_type") or "None")
    if raw_type == "None":
        return "Normal Web Traffic"
    if raw_type == "System: Port Scan / Connection Burst":
        return "Port Scanning"
    if raw_type == "Rate Limit":
        return "HTTP Flood"
    return raw_type


def _map_action(action_taken: str, has_pending_rec: bool) -> str:
    act = (action_taken or "").lower()
    if act == "blocked":
        return "Blocked"
    if act == "rate_limited":
        return "Dropped"
    if act == "monitored":
        return "Under Investigation" if has_pending_rec else "Alert Generated"
    if act == "allowed":
        return "Allowed"
    return "Logged"


def _build_event_explanation(
    *,
    attack_name: str,
    raw_attack_type: str,
    protocol: str,
    source_ip: str,
    destination: str,
    severity: str,
    firewall_action: str,
    detection_status: str,
    matched_rule: str,
    snippet: str,
) -> dict[str, Any]:
    kb = ATTACK_KNOWLEDGE.get(raw_attack_type) or ATTACK_KNOWLEDGE.get(attack_name)
    matrix_match = next((m for m in DETECTION_MATRIX_DEFINITIONS if m["attack_type"].lower() == attack_name.lower()), None)

    if raw_attack_type == "None":
        what = f"A normal {protocol} request from {source_ip} accessed {destination}."
        why = "No attack signatures, abnormal request bursts, or blocked policies matched this traffic."
        impact = "None — this is regular authorized activity."
        needs_admin = False
        admin_note = "No administrator action is required."
    else:
        what = (
            kb["summary"]
            if kb
            else matrix_match["simple_explanation"]
            if matrix_match
            else f"{attack_name} activity was observed over {protocol} from {source_ip} toward {destination}."
        )
        why = (
            f"Matched rule {matched_rule}. {snippet}"
            if matched_rule
            else snippet or f"Traffic behavior deviated from normal {protocol} baselines ({detection_status})."
        )
        impact = (
            kb["why_dangerous"]
            if kb
            else "If left unchecked, repeated malicious attempts could disrupt service availability or expose sensitive data."
        )
        needs_admin = severity in ("CRITICAL", "HIGH") or firewall_action in ("Alert Generated", "Under Investigation")
        admin_note = (
            kb["advice"]
            if kb
            else "Review the source IP and verify whether permanent blocking or investigation is needed."
        )

    did = ACTION_MEANINGS.get(firewall_action, "The firewall recorded this event.")
    return {
        "what_happened": what,
        "why_suspicious": why,
        "potential_impact": impact,
        "what_firewall_did": did,
        "admin_action_required": needs_admin,
        "admin_recommendation": admin_note,
    }


def _build_plain_english_summary(
    *,
    attack_records: list[dict[str, Any]],
    blocked_count: int,
    critical_count: int,
    high_count: int,
    suspicious_count: int,
    firewall_mode: str,
) -> dict[str, Any]:
    """Generate the non-technical 'What Is My Firewall Telling Me?' panel."""
    statements: list[dict[str, str]] = []

    if not attack_records and suspicious_count == 0:
        return {
            "status_level": "safe",
            "headline": "Your network is operating normally.",
            "summary": "No confirmed attacks or significant suspicious activity have been detected in the selected view.",
            "admin_attention_needed": False,
            "statements": [
                {
                    "text": "Your network is operating normally. No significant suspicious activity has been detected.",
                    "detail": f"Firewall is active in {firewall_mode.capitalize()} Mode and monitoring incoming and system traffic.",
                    "tone": "safe",
                }
            ],
        }

    if critical_count > 0 or high_count > 0:
        status_level = "attention"
        headline = (
            f"{critical_count + high_count} high-priority security event(s) detected — "
            + ("all automatically blocked." if blocked_count >= len(attack_records) and firewall_mode == "blocking" else "review recommended.")
        )
    else:
        status_level = "watch"
        headline = f"{len(attack_records)} security event(s) recorded at low or medium risk."

    if blocked_count > 0:
        statements.append({
            "text": "The firewall blocked the detected suspicious traffic.",
            "detail": f"{blocked_count} malicious or policy-violating attempt(s) were stopped before reaching your protected applications or host.",
            "tone": "blocked",
        })

    for rec in attack_records[:4]:
        statements.append({
            "text": rec["non_technical"]["what_happened"],
            "detail": (
                f"Severity: {rec['severity']} ({rec['detection_status']}) · "
                f"Source: {rec['source_ip']} · Firewall action: {rec['firewall_action']}."
            ),
            "tone": "critical" if rec["severity"] in ("CRITICAL", "HIGH") else "medium",
        })

    if suspicious_count > 0:
        statements.append({
            "text": "Unusual activity is being watched closely without jumping to conclusions.",
            "detail": f"{suspicious_count} event(s) were flagged as suspicious activity rather than confirmed attacks.",
            "tone": "watch",
        })

    return {
        "status_level": status_level,
        "headline": headline,
        "summary": (
            "Confirmed attacks are verified rule or threshold matches, while suspicious activity represents unusual behavior that may require administrator review."
        ),
        "admin_attention_needed": any(r["non_technical"]["admin_action_required"] for r in attack_records),
        "statements": statements,
    }


_TCP_CARRIED_PROTOCOLS = frozenset({"TCP", "HTTP", "HTTPS", "SSH", "FTP", "SMTP"})
_UDP_CARRIED_PROTOCOLS = frozenset({"UDP", "DNS"})
_IP_CARRIED_PROTOCOLS = _TCP_CARRIED_PROTOCOLS | _UDP_CARRIED_PROTOCOLS | frozenset({"ICMP", "IP"})
_STOPPED_ACTIONS = frozenset({"Blocked", "Dropped", "Connection Refused"})

_TRAFFIC_SCOPE_LABELS = {
    "self": "Device Connected to Itself (Loopback)",
    "lan": "Device Connected to LAN / WLAN",
    "internet": "Device Connected to Internet",
}


def _clean_ip_or_host(raw: Any) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if " (" in val and val.endswith(")"):
        # Handle "example.com (1.2.3.4)" by extracting the IP inside parentheses if present
        inner = val.rsplit("(", 1)[1][:-1].strip()
        if inner:
            val = inner
    val = val.strip("[]")
    if "%" in val:
        val = val.split("%", 1)[0]
    return val.lower()


def _classify_peer_target(peer_raw: str) -> str:
    peer = _clean_ip_or_host(peer_raw)
    if peer in ("", "*", "0.0.0.0", "::", "localhost", "127.0.0.1", "::1"):
        return "self"
    try:
        ip = ipaddress.ip_address(peer)
        if ip.is_loopback or ip.is_unspecified:
            return "self"
        if ip.is_link_local or ip.is_multicast or ip.is_private:
            return "lan"
        return "internet"
    except ValueError:
        if peer.startswith("host:"):
            return "self"
        if peer.endswith((".local", ".lan", ".home", ".internal")) or "." not in peer:
            return "lan"
        return "internet"


def classify_traffic_scope(
    *,
    source_ip: Any,
    destination_ip: Any,
    direction: str = "outbound",
    website_domain: Any = "",
    connection_state: str = "",
) -> tuple[str, str]:
    """Classify a connection or event into 'self' (loopback/local), 'lan' (LAN/WLAN), or 'internet' (WAN)."""
    src = _clean_ip_or_host(source_ip)
    dst = _clean_ip_or_host(destination_ip)
    dom = _clean_ip_or_host(website_domain)
    state_up = str(connection_state or "").upper()

    if state_up == "LISTEN" and dst in ("", "*"):
        return "self", _TRAFFIC_SCOPE_LABELS["self"]

    if src and dst and src == dst:
        return "self", _TRAFFIC_SCOPE_LABELS["self"]

    if direction == "inbound":
        peer = src if src not in ("", "*", "0.0.0.0", "::") else (dst or dom)
    else:
        if dst not in ("", "*", "0.0.0.0", "::"):
            peer = dst
        elif dom and not dom.startswith("host:"):
            peer = dom
        else:
            peer = src

    scope = _classify_peer_target(peer)
    return scope, _TRAFFIC_SCOPE_LABELS[scope]


_WELL_KNOWN_DNS: dict[str, str] = {
    "127.0.0.1": "localhost (This Device)",
    "::1": "localhost (This Device)",
    "localhost": "localhost (This Device)",
    "0.0.0.0": "All Local Interfaces",
    "::": "All Local Interfaces",
    "*": "All Local Interfaces",
    "8.8.8.8": "dns.google (Google DNS)",
    "8.8.4.4": "dns.google (Google DNS)",
    "1.1.1.1": "one.one.one.one (Cloudflare DNS)",
    "1.0.0.1": "one.one.one.one (Cloudflare DNS)",
    "9.9.9.9": "dns.quad9.net (Quad9 DNS)",
    "149.112.112.112": "dns.quad9.net (Quad9 DNS)",
    "208.67.222.222": "resolver1.opendns.com (OpenDNS)",
    "208.67.220.220": "resolver2.opendns.com (OpenDNS)",
}

_DNS_LOCK = threading.Lock()
_DNS_CACHE: dict[str, dict[str, Any]] = {}
_DNS_PENDING: set[str] = set()
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="sentinel-rdns")


def _extract_rdap_org(rdap_json: dict[str, Any]) -> str:
    for ent in rdap_json.get("entities") or []:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if not any(r in ("registrant", "administrative", "technical", "abuse") for r in roles) and roles:
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    val = str(prop[3] or "").strip()
                    if val and val.lower() not in ("redacted for privacy", "privacy", "none"):
                        return val
        nested = _extract_rdap_org(ent)
        if nested:
            return nested
    return ""


def _peek_tls_san(ip_str: str, port: int = 443) -> str:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((ip_str, port), timeout=1.5) as raw_sock:
            with ctx.wrap_socket(raw_sock) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                for kind, val in cert.get("subjectAltName") or ():
                    if kind == "DNS" and val:
                        return str(val).strip()
                for rdn in cert.get("subject") or ():
                    for k, v in rdn:
                        if k == "commonName" and v:
                            return str(v).strip()
    except Exception:
        pass
    return ""


def _bg_resolve_ip(ip_str: str, *, is_public: bool = False, port_hint: int | None = None) -> None:
    ptr = ""
    tls_cn = ""
    org = ""
    country = ""
    net_name = ""
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip_str)
        if host and host.strip() and host.strip().lower() != ip_str.lower():
            ptr = host.strip()
    except Exception:
        ptr = ""

    if is_public:
        if port_hint == 443 and not ptr:
            tls_cn = _peek_tls_san(ip_str, 443)
        try:
            sess = requests.Session()
            sess.trust_env = False
            resp = sess.get(
                f"https://rdap.arin.net/registry/ip/{ip_str}",
                headers={"Accept": "application/rdap+json, application/json"},
                timeout=2.5,
                allow_redirects=True,
            )
            if resp.status_code == 200:
                data = resp.json()
                net_name = str(data.get("name") or "").strip()
                country = str(data.get("country") or "").strip()
                org = _extract_rdap_org(data)
            sess.close()
        except Exception:
            pass

    has_info = bool(ptr or tls_cn or org or net_name)
    ttl_ts = time.monotonic() + (600.0 if has_info else 60.0)
    with _DNS_LOCK:
        _DNS_CACHE[ip_str] = {
            "ptr": ptr,
            "tls_cn": tls_cn,
            "org": org,
            "country": country,
            "net_name": net_name,
            "expires_at": ttl_ts,
        }
        _DNS_PENDING.discard(ip_str)


def _format_enriched_label(info: dict[str, Any], *, is_private: bool) -> str:
    ptr = str(info.get("ptr") or "").strip()
    tls_cn = str(info.get("tls_cn") or "").strip()
    org = str(info.get("org") or "").strip()
    country = str(info.get("country") or "").strip()
    net_name = str(info.get("net_name") or "").strip()

    primary = ptr or tls_cn
    owner = org or net_name
    suffix = f" ({country})" if country else ""

    if primary and owner and owner.lower() not in primary.lower():
        return f"{primary} · {owner}{suffix}"
    if primary:
        return f"{primary}{suffix}"
    if owner:
        return f"{owner}{suffix}"
    return "Private LAN Host" if is_private else "External Host"


def resolve_readable_host(
    raw_target: Any,
    *,
    website_domain: Any = "",
    lan_host_map: dict[str, str] | None = None,
    port_hint: int | None = None,
    allow_external_lookup: bool = True,
    intel_map: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Convert an IP address into a readable DNS/org/TLS label without blocking the request thread."""
    cleaned = _clean_ip_or_host(raw_target)
    intel = (intel_map or {}).get(cleaned) or {}
    rep = str(intel.get("reputation") or "").strip()

    if cleaned in _WELL_KNOWN_DNS:
        label = _WELL_KNOWN_DNS[cleaned]
        return label, {"ptr": label, "reputation": rep}

    if lan_host_map and cleaned in lan_host_map:
        label = lan_host_map[cleaned]
        return label, {"ptr": label, "reputation": rep}

    dom = str(website_domain or "").strip()
    if dom and not dom.lower().startswith("host:") and _clean_ip_or_host(dom) != cleaned:
        return dom, {"ptr": dom, "reputation": rep}

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        raw_str = str(raw_target or "").strip()
        return raw_str or "-", {"reputation": rep}

    if ip.is_loopback:
        return "localhost (This Device)", {"ptr": "localhost", "reputation": rep}
    if ip.is_unspecified:
        return "All Local Interfaces", {"ptr": "0.0.0.0", "reputation": rep}

    is_priv = bool(ip.is_private or ip.is_link_local or ip.is_multicast)
    is_pub = not is_priv
    now_mono = time.monotonic()

    with _DNS_LOCK:
        cached = _DNS_CACHE.get(cleaned)
        if cached and now_mono < float(cached.get("expires_at") or 0):
            label = _format_enriched_label(cached, is_private=is_priv)
            if rep and rep.lower() not in ("unknown", "clean", ""):
                label = f"{label} [{rep}]"
            return label, {**cached, "reputation": rep}
        if (
            allow_external_lookup
            and cleaned not in _DNS_PENDING
            and os.getenv("SENTINEL_DISABLE_BG_DNS", "0") != "1"
        ):
            _DNS_PENDING.add(cleaned)
            try:
                _DNS_EXECUTOR.submit(_bg_resolve_ip, cleaned, is_public=is_pub, port_hint=port_hint)
            except Exception:
                _DNS_PENDING.discard(cleaned)

    fallback = "Private LAN Host" if is_priv else "External Host"
    if rep and rep.lower() not in ("unknown", "clean", ""):
        fallback = f"{fallback} [{rep}]"
    return fallback, {"reputation": rep}


@router.get("/overview")
def get_attack_monitoring_overview(
    search: str = Query(default=""),
    protocol: str = Query(default="all"),
    severity: str = Query(default="all"),
    action: str = Query(default="all"),
    attack_type: str = Query(default="all"),
    time_range: str = Query(default="all"),
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    source: str = Query(default="all"),
    source_ip: str = Query(default=""),
    destination_ip: str = Query(default=""),
    port: str = Query(default=""),
    event_category: str = Query(default="all"),
    detection_status: str = Query(default="all"),
    application: str = Query(default=""),
    host: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=5, le=500),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Unified Enterprise Attack Monitoring payload built strictly from real live WAF, proxy, incident, and host telemetry."""
    org_id = current_user["org_id"]
    now = datetime.now(timezone.utc)

    with get_db() as db:
        ensure_org_defaults(db, org_id)
        correlate_events_for_org(db, org_id=org_id, window_minutes=30)
        org_row = db.fetchone("SELECT name FROM organizations WHERE id = ?", (org_id,))
        fw_row = db.fetchone("SELECT mode FROM firewall_configs WHERE org_id = ?", (org_id,))
        firewall_mode = str(fw_row["mode"]) if fw_row else "blocking"
        raw_events = db.fetchall(
            """
            SELECT id, website_domain, source_ip, destination_ip,
                   source_port, destination_port, protocol, direction, packet_count,
                   method, endpoint, attack_type,
                   risk_level, risk_score, ml_anomaly_score, matched_rule,
                   action_taken, detection_status, enforcement_status,
                   false_positive_mitigated, sanitized_snippet, created_at,
                   event_uuid, event_category, source_component, application,
                   confidence, bytes_transferred, connection_state, evidence_json, incident_id
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 2000
            """,
            (org_id,),
        )
        incidents_rows = db.fetchall(
            """
            SELECT * FROM security_incidents
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 100
            """,
            (org_id,),
        )
        pending_recs = db.fetchall(
            "SELECT proposed_payload_json FROM rule_recommendations WHERE org_id = ? AND status = 'pending'",
            (org_id,),
        )
        try:
            active_tunnels = db.fetchall(
                "SELECT * FROM active_proxy_tunnels WHERE org_id = ? ORDER BY id DESC LIMIT 100",
                (org_id,),
            )
        except Exception:
            active_tunnels = []
        try:
            lan_rows = db.fetchall(
                "SELECT ip_address, hostname, manufacturer FROM lan_devices WHERE org_id = ?",
                (org_id,),
            )
        except Exception:
            lan_rows = []
        try:
            ti_rows = db.fetchall(
                "SELECT indicator, reputation, provider, reason FROM threat_intel_entries WHERE org_id = ?",
                (org_id,),
            )
        except Exception:
            ti_rows = []
        try:
            uni_row = db.fetchone(
                "SELECT force_offline FROM unified_security_configs WHERE org_id = ?",
                (org_id,),
            )
            allow_external_lookup = not bool(uni_row and uni_row.get("force_offline"))
        except Exception:
            allow_external_lookup = True
    org_name = str(org_row["name"]) if org_row else f"Org {org_id}"
    intel_map = {
        _clean_ip_or_host(tr.get("indicator")): tr
        for tr in ti_rows
        if tr.get("indicator")
    }
    lan_host_map: dict[str, str] = {}
    for lr in lan_rows:
        ip_k = _clean_ip_or_host(lr.get("ip_address"))
        hn = str(lr.get("hostname") or "").strip()
        mfr = str(lr.get("manufacturer") or "").strip()
        if ip_k and hn and hn.lower() != "unknown":
            lan_host_map[ip_k] = f"{hn} ({mfr})" if mfr and mfr.lower() != "unknown" else hn
        elif ip_k and mfr and mfr.lower() != "unknown":
            lan_host_map[ip_k] = f"{mfr} Device"

    pending_ips: set[str] = set()
    for r in pending_recs:
        try:
            payload = json.loads(r.get("proposed_payload_json") or "{}")
            if payload.get("ip"):
                pending_ips.add(str(payload["ip"]).strip())
        except Exception:
            pass

    telemetry = collect_system_telemetry()
    live_sockets = telemetry.get("connections") or []

    all_records: list[dict[str, Any]] = []
    for ev in raw_events:
        inf_proto, inf_src_port, inf_dst_port = _infer_protocol_and_ports(ev)
        proto = str(ev.get("protocol") or "").strip().upper() or inf_proto
        src_port = ev.get("source_port") if ev.get("source_port") is not None else inf_src_port
        dst_port = ev.get("destination_port") if ev.get("destination_port") is not None else inf_dst_port
        layer = next((p["layer"] for p in PROTOCOL_CATALOG if p["protocol"] == proto), "Application Layer")
        raw_type = str(ev.get("attack_type") or "None")
        attack_name = _canonical_attack_name(ev)
        snippet = str(ev.get("sanitized_snippet") or "")
        matched_rule = str(ev.get("matched_rule") or "")
        domain = str(ev.get("website_domain") or "local-host")
        endpoint_str = str(ev.get("endpoint") or "")
        direction = str(ev.get("direction") or "").strip().lower() or (
            "outbound" if matched_rule == "WEB-CONTROL" else "inbound"
        )
        src_ip = str(ev.get("source_ip") or "127.0.0.1")
        dst_ip = str(ev.get("destination_ip") or "").strip() or domain

        # Legacy correction for pre-Phase-5 system_monitor rows where source_ip held remote_addr and endpoint had local->remote
        if not ev.get("destination_ip") and matched_rule.startswith("SYS-"):
            arrow_ip = re.search(r"\(([^:\s]+):(\d+)\s*->\s*([^:\s)]+):(\d+)\)", endpoint_str)
            if arrow_ip:
                src_ip = arrow_ip.group(1)
                src_port = int(arrow_ip.group(2))
                dst_ip = arrow_ip.group(3)
                dst_port = int(arrow_ip.group(4))
                direction = "outbound"

        # Honest enforcement & detection classification
        stored_enforcement = str(ev.get("enforcement_status") or "").strip()
        if stored_enforcement:
            fw_action = stored_enforcement
        elif matched_rule.startswith("SYS-"):
            fw_action = "Alert Generated"
        else:
            fw_action = _map_action(str(ev.get("action_taken") or ""), src_ip in pending_ips)

        stored_detection = str(ev.get("detection_status") or "").strip()
        if stored_detection:
            ev_detection_status = stored_detection
        elif raw_type == "None":
            ev_detection_status = "Normal Traffic"
        elif not ev.get("enforcement_status") and matched_rule == "SYS-PORT-SCAN":
            ev_detection_status = "Potential Attack"
        elif matched_rule in ("WEB-CONTROL", "SYS-IP-BLOCK", "SYS-PORT-BLOCK"):
            ev_detection_status = "Blocked Policy Connection"
        elif raw_type == "Anomalous Traffic" or ev.get("action_taken") == "monitored":
            ev_detection_status = "Suspicious Activity"
        elif ev.get("action_taken") in ("blocked", "rate_limited"):
            ev_detection_status = "Confirmed Attack"
        else:
            ev_detection_status = "Potential Attack"

        # Severity normalization (never leave legacy passive SYS-* snapshots as CRITICAL)
        raw_score = float(ev.get("risk_score") or 0.0)
        raw_lvl = str(ev.get("risk_level") or "")
        if not ev.get("enforcement_status") and matched_rule == "SYS-IP-BLOCK" and raw_lvl.lower() == "critical":
            severity_lbl = "LOW"
        elif not ev.get("enforcement_status") and matched_rule == "SYS-PORT-SCAN" and raw_lvl.lower() == "critical":
            severity_lbl = "HIGH"
        else:
            severity_lbl = _severity_label(raw_lvl, raw_score, raw_type)

        if raw_type == "None":
            traffic_status = "Normal"
        elif fw_action in ("Blocked", "Dropped", "Connection Refused"):
            traffic_status = "Blocked"
        elif ev_detection_status in ("Suspicious Activity", "Blocked Policy Connection"):
            traffic_status = "Suspicious"
        else:
            traffic_status = "Malicious"

        origin_source = (
            "System Monitor (Passive Socket)"
            if matched_rule.startswith("SYS-") or domain.startswith("system:")
            else "Web Filtering / Proxy"
            if matched_rule == "WEB-CONTROL"
            else "WAF Engine"
        )
        pkt_count = int(ev.get("packet_count") or 1)
        volume = max(
            int(ev.get("bytes_transferred") or 0),
            len(snippet.encode("utf-8")),
            len(endpoint_str.encode("utf-8")),
            128,
        )
        ev_net_proto = "IPv6" if ":" in src_ip or ":" in dst_ip else "IPv4"
        ev_transport = "UDP" if proto == "UDP" else ("ICMP" if proto == "ICMP" else "TCP")
        ev_app_proto = proto if proto in ("HTTP", "HTTPS", "DNS", "SMTP", "FTP", "SSH", "TLS", "DHCP") else "Unknown"
        ev_category = str(ev.get("event_category") or "").strip() or (
            "URL Filtering Event"
            if matched_rule == "WEB-CONTROL"
            else "System Monitoring Event"
            if matched_rule.startswith("SYS-")
            else "Blocked Connection Event"
            if fw_action in ("Blocked", "Dropped", "Connection Refused") and raw_type == "None"
            else "WAF Security Event"
            if raw_type != "None"
            else "Network Connection Event"
        )
        ev_src_comp = str(ev.get("source_component") or "").strip() or (
            "Windows Socket Monitor"
            if matched_rule.startswith("SYS-")
            else "WAF Proxy"
            if matched_rule in ("WEB-CONTROL", "RATE-LIMIT")
            else "WAF Engine"
        )
        ev_conf = float(ev.get("confidence") or 0.0) or round(min(0.99, max(0.2, raw_score / 100.0)), 2)
        ev_scope, ev_scope_label = classify_traffic_scope(
            source_ip=src_ip,
            destination_ip=dst_ip,
            direction=direction,
            website_domain=domain,
            connection_state=str(ev.get("connection_state") or ""),
        )
        ev_src_dns, _ = resolve_readable_host(
            src_ip,
            lan_host_map=lan_host_map,
            port_hint=src_port,
            allow_external_lookup=allow_external_lookup,
            intel_map=intel_map,
        )
        ev_dst_dns, ev_dst_info = resolve_readable_host(
            dst_ip,
            website_domain=domain,
            lan_host_map=lan_host_map,
            port_hint=dst_port,
            allow_external_lookup=allow_external_lookup,
            intel_map=intel_map,
        )

        all_records.append({
            "id": f"live-{ev['id']}",
            "event_id": ev["id"],
            "event_uuid": str(ev.get("event_uuid") or f"ev-{ev['id']}"),
            "event_category": ev_category,
            "origin_source": origin_source,
            "source_component": ev_src_comp,
            "organization_name": org_name,
            "monitored_host": domain,
            "attack_name": attack_name,
            "raw_attack_type": raw_type,
            "protocol": proto,
            "network_protocol": ev_net_proto,
            "transport_protocol": ev_transport,
            "application_protocol": ev_app_proto,
            "application": str(ev.get("application") or "Unknown"),
            "layer": layer,
            "direction": direction,
            "traffic_scope": ev_scope,
            "traffic_scope_label": ev_scope_label,
            "source_dns": ev_src_dns,
            "destination_dns": ev_dst_dns,
            "destination_host_info": ev_dst_info,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "timestamp": str(ev.get("created_at") or ""),
            "packet_count": pkt_count,
            "traffic_volume_bytes": volume,
            "severity": severity_lbl,
            "confidence": ev_conf,
            "detection_status": ev_detection_status,
            "traffic_status": traffic_status,
            "firewall_action": fw_action,
            "connection_state": str(ev.get("connection_state") or ("REFUSED" if fw_action == "Connection Refused" else "INSPECTED")),
            "incident_id": ev.get("incident_id"),
            "detection_reason": (
                f"{matched_rule}: {snippet}" if matched_rule and snippet else matched_rule or snippet or "Normal request"
            ),
            "matched_rule": matched_rule,
            "website_domain": domain,
            "non_technical": _build_event_explanation(
                attack_name=attack_name,
                raw_attack_type=raw_type,
                protocol=proto,
                source_ip=src_ip,
                destination=dst_ip,
                severity=severity_lbl,
                firewall_action=fw_action,
                detection_status=ev_detection_status,
                matched_rule=matched_rule,
                snippet=snippet,
            ),
        })

    # Time range filtering (supports 15m, 1h, 24h, 7d, 30d, custom)
    cutoff: datetime | None = None
    upper_cutoff: datetime | None = None
    if time_range == "15m":
        cutoff = now - timedelta(minutes=15)
    elif time_range == "1h":
        cutoff = now - timedelta(hours=1)
    elif time_range == "24h":
        cutoff = now - timedelta(hours=24)
    elif time_range == "7d":
        cutoff = now - timedelta(days=7)
    elif time_range == "30d":
        cutoff = now - timedelta(days=30)
    elif time_range == "custom":
        if start_date.strip():
            try:
                cutoff = datetime.fromisoformat(start_date.strip()).replace(tzinfo=timezone.utc)
            except ValueError:
                cutoff = None
        if end_date.strip():
            try:
                upper_cutoff = datetime.fromisoformat(end_date.strip()).replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
            except ValueError:
                upper_cutoff = None

    q = search.strip().lower()
    src_ip_q = source_ip.strip().lower()
    dst_ip_q = destination_ip.strip().lower()
    port_q = port.strip()
    cat_q = event_category.strip().lower()
    det_q = detection_status.strip().lower()
    app_q = application.strip().lower()
    host_q = host.strip().lower()
    proto_upper = protocol.strip().upper()
    action_lower = action.strip().lower()
    source_lower = source.strip().lower()
    filtered: list[dict[str, Any]] = []
    for rec in all_records:
        ts_dt = _parse_utc(rec["timestamp"])
        if cutoff is not None and ts_dt < cutoff:
            continue
        if upper_cutoff is not None and ts_dt > upper_cutoff:
            continue
        if protocol != "all":
            rec_proto = rec["protocol"].upper()
            if proto_upper == "IP":
                if rec_proto not in _IP_CARRIED_PROTOCOLS:
                    continue
            elif proto_upper == "IPV4":
                if rec["network_protocol"] != "IPv4":
                    continue
            elif proto_upper == "IPV6":
                if rec["network_protocol"] != "IPv6":
                    continue
            elif proto_upper == "TCP":
                if rec_proto not in _TCP_CARRIED_PROTOCOLS:
                    continue
            elif proto_upper == "UDP":
                if rec_proto not in _UDP_CARRIED_PROTOCOLS:
                    continue
            elif rec_proto != proto_upper:
                continue
        if severity != "all" and rec["severity"].lower() != severity.lower():
            continue
        if action != "all":
            if action_lower == "blocked_all":
                if rec["firewall_action"] not in _STOPPED_ACTIONS:
                    continue
            elif rec["firewall_action"].lower() != action_lower:
                continue
        if attack_type != "all" and rec["attack_name"].lower() != attack_type.lower():
            continue
        if src_ip_q and src_ip_q not in rec["source_ip"].lower():
            continue
        if dst_ip_q and dst_ip_q not in rec["destination_ip"].lower():
            continue
        if port_q and port_q not in str(rec.get("source_port") or "") and port_q not in str(rec.get("destination_port") or ""):
            continue
        if event_category != "all" and rec["event_category"].lower() != cat_q:
            continue
        if detection_status != "all":
            if det_q == "suspicious_all":
                if rec["detection_status"] not in ("Suspicious Activity", "Blocked Policy Connection", "Potential Attack"):
                    continue
            elif rec["detection_status"].lower() != det_q:
                continue
        if app_q and app_q not in rec["application"].lower() and app_q not in rec["application_protocol"].lower():
            continue
        if host_q and host_q not in rec["monitored_host"].lower() and host_q not in rec["destination_ip"].lower():
            continue
        if q:
            hay = " ".join([
                rec["source_ip"],
                rec["destination_ip"],
                rec["attack_name"],
                rec["protocol"],
                rec["event_category"],
                rec["detection_reason"],
            ]).lower()
            if q not in hay:
                continue
        filtered.append(rec)

    # Consistent aggregations computed from the filtered dataset
    attack_records = [r for r in filtered if r["raw_attack_type"] != "None"]
    severity_counts = Counter(r["severity"] for r in attack_records)
    blocked_attacks = [
        r for r in attack_records if r["firewall_action"] in ("Blocked", "Dropped", "Connection Refused")
    ]
    suspicious_events = [
        r
        for r in filtered
        if r["detection_status"] in ("Suspicious Activity", "Blocked Policy Connection", "Potential Attack")
    ]

    summary_cards = {
        "total_attacks": len(attack_records),
        "critical": severity_counts.get("CRITICAL", 0),
        "high": severity_counts.get("HIGH", 0),
        "medium": severity_counts.get("MEDIUM", 0),
        "low": severity_counts.get("LOW", 0),
        "info": Counter(r["severity"] for r in filtered).get("INFO", 0),
        "blocked_attacks": len(blocked_attacks),
        "suspicious_events": len(suspicious_events),
    }

    # Protocol monitoring counts (live host sockets + filtered events)
    socket_proto_counts: Counter[str] = Counter()
    for s in live_sockets:
        proto_raw = str(s.get("protocol") or "TCP").upper()
        l_port = int(s.get("local_port") or 0)
        r_port = int(s.get("remote_port") or 0)
        socket_proto_counts[proto_raw] += 1
        socket_proto_counts["IP"] += 1
        for p_num in (l_port, r_port):
            if p_num == 443:
                socket_proto_counts["HTTPS"] += 1
            elif p_num in (80, 8080, 8000, 5173):
                socket_proto_counts["HTTP"] += 1
            elif p_num == 53:
                socket_proto_counts["DNS"] += 1
            elif p_num in (25, 465, 587):
                socket_proto_counts["SMTP"] += 1
            elif p_num in (20, 21):
                socket_proto_counts["FTP"] += 1
            elif p_num == 22:
                socket_proto_counts["SSH"] += 1

    protocols_out: list[dict[str, Any]] = []
    for p_def in PROTOCOL_CATALOG:
        p_name = p_def["protocol"]
        if p_name == "IP":
            p_events = [r for r in filtered if r["protocol"] in _IP_CARRIED_PROTOCOLS]
        elif p_name == "TCP":
            p_events = [r for r in filtered if r["protocol"] in _TCP_CARRIED_PROTOCOLS]
        elif p_name == "UDP":
            p_events = [r for r in filtered if r["protocol"] in _UDP_CARRIED_PROTOCOLS]
        else:
            p_events = [r for r in filtered if r["protocol"] == p_name]
        p_packets = sum(r["packet_count"] for r in p_events) + socket_proto_counts.get(p_name, 0)
        p_bytes = sum(r["traffic_volume_bytes"] for r in p_events)
        p_susp = sum(1 for r in p_events if r["raw_attack_type"] != "None")
        if not p_def["live_capable"]:
            status = "Requires Raw Packet Capture"
        elif p_packets > 0:
            status = "Active & Monitored"
        else:
            status = "Monitoring Ready (No Traffic)"
        protocols_out.append({
            **p_def,
            "observed_count": p_packets,
            "traffic_volume_bytes": p_bytes,
            "suspicious_events": p_susp,
            "status": status,
        })

    # Attack detection matrix: honest support status + detected counts
    matrix_rows: list[dict[str, Any]] = []
    for m_def in DETECTION_MATRIX_DEFINITIONS:
        matching = [r for r in attack_records if r["attack_name"].lower() == m_def["attack_type"].lower()]
        matrix_rows.append({
            **m_def,
            "detected_count": len(matching),
            "confirmed_count": sum(1 for r in matching if r["detection_status"] == "Confirmed Attack"),
            "suspicious_count": sum(
                1 for r in matching if r["detection_status"] in ("Suspicious Activity", "Potential Attack")
            ),
            "latest_event": matching[0] if matching else None,
        })

    # Charts (6 charts computed strictly from filtered records)
    attacks_by_severity = [
        {"label": lvl, "count": severity_counts.get(lvl, 0)}
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    ]

    bucket_counts: dict[str, int] = defaultdict(int)
    for r in attack_records:
        dt = _parse_utc(r["timestamp"])
        bucket_counts[dt.strftime("%m-%d %H:00")] += 1
    attacks_over_time = [
        {"label": k, "count": v}
        for k, v in sorted(bucket_counts.items())[-12:]
    ]

    proto_attack_counts = Counter(r["protocol"] for r in attack_records)
    attacks_by_protocol = [
        {"label": p_def["protocol"], "count": proto_attack_counts.get(p_def["protocol"], 0)}
        for p_def in PROTOCOL_CATALOG
        if proto_attack_counts.get(p_def["protocol"], 0) > 0
    ]

    allowed_traffic_count = sum(1 for r in filtered if r["firewall_action"] == "Allowed")
    blocked_traffic_count = sum(
        1 for r in filtered if r["firewall_action"] in ("Blocked", "Dropped", "Connection Refused")
    )
    alerted_traffic_count = sum(
        1 for r in filtered if r["firewall_action"] in ("Alert Generated", "Under Investigation", "Logged")
    )
    blocked_vs_allowed = [
        {"label": "Blocked / Dropped", "count": blocked_traffic_count},
        {"label": "Allowed", "count": allowed_traffic_count},
        {"label": "Alerted / Logged", "count": alerted_traffic_count},
    ]

    target_counts = Counter(r["destination_ip"] for r in attack_records)
    top_targeted_ips = [
        {"target": k, "count": v}
        for k, v in target_counts.most_common(6)
    ]

    type_counts = Counter(r["attack_name"] for r in attack_records)
    top_attack_types = [
        {"label": k, "count": v}
        for k, v in type_counts.most_common(6)
    ]

    # Live traffic table includes events + active proxy tunnels + live host sockets (filterable by source & capped cleanly by pagination)
    live_socket_rows: list[dict[str, Any]] = []
    active_connections: list[dict[str, Any]] = []

    for t in active_tunnels:
        t_dom = str(t.get("domain") or "")
        t_port = int(t.get("port") or 443)
        t_src = str(t.get("source_ip") or "127.0.0.1")
        t_sport = t.get("source_port")
        t_rem = str(t.get("remote_ip") or t_dom)
        if q and q not in f"{t_dom} {t_rem} {t_src} https proxy tunnel".lower():
            continue
        if protocol != "all" and proto_upper not in ("IP", "IPV4", "TCP", "HTTPS"):
            continue
        t_dst_label = t_dom if not t_rem or t_rem == t_dom else f"{t_dom} ({t_rem})"
        t_scope, t_scope_label = classify_traffic_scope(
            source_ip=t_src,
            destination_ip=t_rem or t_dom,
            direction="outbound",
            website_domain=t_dom,
            connection_state="ESTABLISHED",
        )
        t_src_dns, _ = resolve_readable_host(
            t_src,
            lan_host_map=lan_host_map,
            allow_external_lookup=allow_external_lookup,
            intel_map=intel_map,
        )
        t_dst_dns, t_dst_info = resolve_readable_host(
            t_rem or t_dom,
            website_domain=t_dom,
            lan_host_map=lan_host_map,
            port_hint=t_port,
            allow_external_lookup=allow_external_lookup,
            intel_map=intel_map,
        )
        tunnel_row = {
            "id": f"tunnel-{t['id']}",
            "event_id": None,
            "event_uuid": f"tunnel-{t['id']}",
            "event_category": "Active Proxy Tunnel",
            "origin_source": "WAF Proxy (Open Tunnel)",
            "source_component": "WAF Proxy",
            "organization_name": org_name,
            "monitored_host": t_dom,
            "attack_name": "Active HTTPS Proxy Tunnel",
            "raw_attack_type": "None",
            "protocol": "HTTPS",
            "network_protocol": "IPv6" if ":" in t_rem else "IPv4",
            "transport_protocol": "TCP",
            "application_protocol": "HTTPS (CONNECT Tunnel)",
            "application": "Browser / Proxy Client",
            "layer": "Application Layer",
            "direction": "outbound",
            "traffic_scope": t_scope,
            "traffic_scope_label": t_scope_label,
            "source_dns": t_src_dns,
            "destination_dns": t_dst_dns,
            "destination_host_info": t_dst_info,
            "source_ip": t_src,
            "destination_ip": t_dst_label,
            "source_port": t_sport,
            "destination_port": t_port,
            "timestamp": str(t.get("started_at") or now.isoformat()),
            "packet_count": None,
            "traffic_volume_bytes": None,
            "severity": "INFO",
            "confidence": 1.0,
            "detection_status": "Normal Traffic",
            "traffic_status": "Normal",
            "firewall_action": "Allowed",
            "connection_state": "ESTABLISHED",
            "incident_id": None,
            "detection_reason": f"Active HTTPS CONNECT tunnel open between {t_src}:{t_sport or '*'} and {t_dom}:{t_port}.",
            "matched_rule": "",
            "website_domain": t_dom,
            "non_technical": _build_event_explanation(
                attack_name="Active HTTPS Proxy Tunnel",
                raw_attack_type="None",
                protocol="HTTPS",
                source_ip=t_src,
                destination=f"{t_dom}:{t_port}",
                severity="INFO",
                firewall_action="Allowed",
                detection_status="Normal Traffic",
                matched_rule="",
                snippet="",
            ),
        }
        active_connections.append(tunnel_row)

    if source_lower != "events" and proto_upper in ("ALL", "IP", "IPV4", "IPV6", "TCP", "UDP", "HTTP", "HTTPS", "DNS", "SMTP", "FTP", "SSH"):
        for idx, s in enumerate(live_sockets[:250]):
            s_proto = str(s.get("protocol") or "TCP").upper()
            l_port = int(s.get("local_port") or 0)
            r_port = int(s.get("remote_port") or 0)
            net_p = str(s.get("network_protocol") or ("IPv6" if ":" in str(s.get("local_addr") or "") else "IPv4"))
            app_proto = s_proto
            if r_port == 443 or l_port == 443:
                app_proto = "HTTPS"
            elif r_port in (80, 8080, 8000, 5173) or l_port in (80, 8080, 8000, 5173):
                app_proto = "HTTP"
            elif r_port == 53 or l_port == 53:
                app_proto = "DNS"
            elif r_port == 22 or l_port == 22:
                app_proto = "SSH"
            elif r_port in (20, 21) or l_port in (20, 21):
                app_proto = "FTP"
            elif r_port in (25, 465, 587) or l_port in (25, 465, 587):
                app_proto = "SMTP"
            if protocol != "all":
                if proto_upper == "IPV4" and net_p != "IPv4":
                    continue
                elif proto_upper == "IPV6" and net_p != "IPv6":
                    continue
                elif proto_upper not in ("IP", "IPV4", "IPV6") and app_proto.lower() != protocol.lower() and s_proto.lower() != protocol.lower():
                    continue
            if severity != "all" and severity.lower() != "info":
                continue
            if action != "all" and action_lower != "logged":
                continue
            if attack_type != "all":
                continue
            if src_ip_q and src_ip_q not in str(s.get("local_addr") or "").lower():
                continue
            if dst_ip_q and dst_ip_q not in str(s.get("remote_addr") or "").lower():
                continue
            if port_q and port_q not in str(l_port) and port_q not in str(r_port):
                continue
            if event_category != "all" and cat_q != "network connection event":
                continue
            if detection_status != "all" and det_q != "normal traffic":
                continue
            if app_q and app_q not in str(s.get("process_name") or "").lower():
                continue
            if q and q not in f"{s.get('local_addr','')} {s.get('remote_addr','')} {s.get('process_name','')} {s_proto} {app_proto}".lower():
                continue
            s_state = str(s.get("state") or "").upper()
            s_direction = "inbound" if s_state in ("LISTEN", "SYN_RCVD") else "outbound"
            # Never claim HTTPS packet inspection solely from socket port 443!
            port_hint = f"Port {r_port or l_port} (Uninspected)" if (r_port in (443, 80, 53, 22, 21, 25) or l_port in (443, 80, 53, 22, 21, 25)) else "Unknown"
            sock_src_ip = str(s.get("remote_addr") if s_state == "SYN_RCVD" else s.get("local_addr") or "127.0.0.1")
            sock_dst_ip = str(s.get("local_addr") if s_state == "SYN_RCVD" else s.get("remote_addr") or "*")
            sock_scope, sock_scope_label = classify_traffic_scope(
                source_ip=sock_src_ip,
                destination_ip=sock_dst_ip,
                direction=s_direction,
                website_domain=f"host:{s.get('process_name')}",
                connection_state=s_state,
            )
            sock_src_dns, _ = resolve_readable_host(
                sock_src_ip,
                lan_host_map=lan_host_map,
                port_hint=l_port,
                allow_external_lookup=allow_external_lookup,
                intel_map=intel_map,
            )
            sock_dst_dns, sock_dst_info = resolve_readable_host(
                sock_dst_ip,
                lan_host_map=lan_host_map,
                port_hint=r_port or l_port,
                allow_external_lookup=allow_external_lookup,
                intel_map=intel_map,
            )
            sock_row = {
                "id": f"socket-{idx}",
                "event_id": None,
                "event_uuid": f"socket-{idx}",
                "event_category": "Network Connection Event",
                "origin_source": f"Windows Socket Monitor ({s.get('process_name')})",
                "source_component": "Windows Socket Monitor",
                "organization_name": org_name,
                "monitored_host": f"host:{s.get('process_name')}",
                "attack_name": "Active System Socket",
                "raw_attack_type": "None",
                "protocol": s_proto,
                "network_protocol": net_p,
                "transport_protocol": s_proto,
                "application_protocol": "Unknown",
                "application_hint": port_hint,
                "application": str(s.get("process_name") or "Unknown"),
                "layer": "Transport Layer",
                "direction": s_direction,
                "traffic_scope": sock_scope,
                "traffic_scope_label": sock_scope_label,
                "source_dns": sock_src_dns,
                "destination_dns": sock_dst_dns,
                "destination_host_info": sock_dst_info,
                "source_ip": sock_src_ip,
                "destination_ip": sock_dst_ip,
                "source_port": r_port if s_state == "SYN_RCVD" else l_port,
                "destination_port": l_port if s_state == "SYN_RCVD" else (r_port if r_port > 0 else None),
                "timestamp": telemetry.get("scanned_at") or now.isoformat(),
                "packet_count": None,
                "traffic_volume_bytes": None,
                "severity": "INFO",
                "confidence": 1.0,
                "detection_status": "Normal Traffic",
                "traffic_status": "Normal",
                "firewall_action": "Logged",
                "connection_state": s_state,
                "incident_id": None,
                "detection_reason": f"Process {s.get('process_name')} (PID {s.get('pid')}) socket state: {s_state} ({net_p}/{s_proto})",
                "matched_rule": "",
                "website_domain": f"host:{s.get('process_name')}",
                "non_technical": _build_event_explanation(
                    attack_name="Active System Socket",
                    raw_attack_type="None",
                    protocol=s_proto,
                    source_ip=str(s.get("local_addr") or "127.0.0.1"),
                    destination=f"{s.get('remote_addr')}:{r_port}",
                    severity="INFO",
                    firewall_action="Logged",
                    detection_status="Normal Traffic",
                    matched_rule="",
                    snippet="",
                ),
            }
            live_socket_rows.append(sock_row)
            if s_state in ("ESTABLISHED", "SYN_RCVD", "SYN_SENT", "CLOSE_WAIT"):
                active_connections.append(sock_row)

    live_traffic_rows = ([] if source_lower == "sockets" else list(filtered))
    if source_lower == "sockets":
        live_traffic_rows = list(active_connections if active_connections else []) + [
            r for r in live_socket_rows if r.get("connection_state") not in ("ESTABLISHED", "SYN_RCVD", "SYN_SENT", "CLOSE_WAIT")
        ]
    elif source_lower != "events":
        live_traffic_rows.extend(live_socket_rows)

    active_connections.sort(key=lambda r: _parse_utc(r.get("timestamp")), reverse=True)
    live_traffic_rows.sort(key=lambda r: _parse_utc(r.get("timestamp")), reverse=True)

    total_traffic = len(live_traffic_rows)
    total_pages = max(1, (total_traffic + page_size - 1) // page_size)
    effective_page = min(page, total_pages)
    start_idx = (effective_page - 1) * page_size
    paged_traffic = live_traffic_rows[start_idx : start_idx + page_size]

    section_defs = (
        ("self", "Device Connected to Itself", "Loopback (127.0.0.1 / ::1), localhost IPC, and local host listeners."),
        ("lan", "Device Connected to LAN / WLAN", "Local network peers, Wi-Fi / Ethernet router & private subnet traffic (RFC1918 / link-local)."),
        ("internet", "Device Connected to Internet", "External public IPv4/IPv6 WAN connections, websites, and open HTTPS proxy tunnels."),
    )
    network_traffic_sections: dict[str, dict[str, Any]] = {}
    for s_key, s_title, s_sub in section_defs:
        s_active = [r for r in active_connections if r.get("traffic_scope") == s_key]
        s_all = [r for r in live_traffic_rows if r.get("traffic_scope") == s_key]
        network_traffic_sections[s_key] = {
            "key": s_key,
            "title": s_title,
            "subtitle": s_sub,
            "active_count": len(s_active),
            "total_count": len(s_all),
            "blocked_count": sum(1 for r in s_all if r.get("firewall_action") in _STOPPED_ACTIONS),
            "active_connections": s_active[:100],
            "recent_traffic": s_all[:100],
        }

    # Per-site / per-host breakdown
    site_rollups: dict[str, dict[str, Any]] = {}
    for r in filtered:
        dom = r["website_domain"] or "(unknown)"
        entry = site_rollups.setdefault(
            dom,
            {
                "website_domain": dom,
                "total_requests": 0,
                "allowed_count": 0,
                "blocked_count": 0,
                "suspicious_count": 0,
                "last_seen": r["timestamp"],
            },
        )
        entry["total_requests"] += 1
        if r["firewall_action"] == "Allowed":
            entry["allowed_count"] += 1
        elif r["firewall_action"] in _STOPPED_ACTIONS:
            entry["blocked_count"] += 1
        else:
            entry["suspicious_count"] += 1

    firewall_action_rows = [
        {
            **r,
            "action_meaning": ACTION_MEANINGS.get(r["firewall_action"], ""),
        }
        for r in filtered
        if r["raw_attack_type"] != "None" or r["firewall_action"] != "Allowed"
    ]

    enterprise_matrix = build_enterprise_matrix(
        attack_records=attack_records,
        telemetry_available=bool(telemetry.get("telemetry_available")),
    )
    charts_12 = build_12_analytics_charts(
        filtered=filtered,
        attack_records=attack_records,
        incidents=incidents_rows,
        severity_counts=severity_counts,
    )

    confirmed_attacks_count = sum(1 for r in attack_records if r["detection_status"] == "Confirmed Attack")
    active_incidents = [i for i in incidents_rows if i.get("status") not in ("Resolved", "Closed", "False Positive")]
    unique_hosts = {
        r["source_ip"] for r in all_records if r.get("source_ip")
    } | {
        r["destination_ip"] for r in all_records if r.get("destination_ip") and not r["destination_ip"].startswith(("system:", "host:"))
    }
    health_snapshot = compute_system_health(org_id)
    health_ind = health_snapshot["health_status"]
    if not telemetry.get("telemetry_available") and health_ind == "Warning":
        health_ind = "Monitoring Unavailable" if len(all_records) == 0 else "Warning"

    overview_10_kpis = {
        "total_security_events": len(filtered),
        "confirmed_attacks": confirmed_attacks_count,
        "suspicious_activities": len(suspicious_events),
        "critical_threats": severity_counts.get("CRITICAL", 0),
        "high_severity_threats": severity_counts.get("HIGH", 0),
        "blocked_connections": sum(1 for r in filtered if r["firewall_action"] in _STOPPED_ACTIONS),
        "allowed_connections": sum(1 for r in filtered if r["firewall_action"] == "Allowed"),
        "active_incidents": len(active_incidents),
        "monitored_hosts": max(len(unique_hosts), 1 if telemetry.get("telemetry_available") else 0),
        "firewall_health": health_ind,
    }

    # Correlated incident groups for expandable Unified Events UI
    events_by_inc: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for r in filtered:
        if r.get("incident_id"):
            events_by_inc[int(r["incident_id"])].append(r)

    has_event_filter = any([
        cutoff is not None,
        upper_cutoff is not None,
        protocol != "all",
        severity != "all",
        action != "all",
        attack_type != "all",
        src_ip_q,
        dst_ip_q,
        port_q,
        event_category != "all",
        detection_status != "all",
        app_q,
        host_q,
        q,
    ])
    correlated_groups = []
    for inc in incidents_rows[:30]:
        iid = int(inc["id"])
        rel = events_by_inc.get(iid, [])
        if has_event_filter and not rel:
            continue
        correlated_groups.append({
            "incident_id": iid,
            "incident_code": inc["incident_code"],
            "title": inc["title"],
            "category": inc["category"],
            "severity": inc["severity"],
            "status": inc["status"],
            "correlation_reason": inc["correlation_reason"],
            "first_seen": inc["first_seen"],
            "last_seen": inc["last_seen"],
            "total_related_events": len(rel) or int(inc["event_count"]),
            "affected_hosts": sorted({inc["target_host"], *(r["destination_ip"] for r in rel)} - {""}),
            "events": rel[:20],
        })

    # Separated Connection Protocol counts (IPv4 / IPv6 / ICMP + TCP / UDP + App layer)
    conn_proto_out = []
    for cp in CONNECTION_PROTOCOL_CATALOG:
        pname = cp["protocol"]
        if pname in ("IPv4", "IPv6"):
            cnt = sum(1 for r in live_traffic_rows if r.get("network_protocol") == pname)
        elif pname in ("TCP", "UDP"):
            cnt = sum(1 for r in live_traffic_rows if r.get("transport_protocol") == pname)
        else:
            cnt = sum(1 for r in filtered if r.get("application_protocol") == pname)
        conn_proto_out.append({**cp, "observed_count": cnt})

    return {
        "firewall_mode": firewall_mode,
        "telemetry_available": bool(telemetry.get("telemetry_available")),
        "summary_cards": summary_cards,
        "overview": {
            "kpis": overview_10_kpis,
            "security_health": health_ind,
            "health_detail": health_snapshot["status_note"],
            "security_posture": "Elevated" if confirmed_attacks_count > 0 or active_incidents else ("Watch" if suspicious_events else "Normal"),
            "system_scorecard": compute_system_scorecard(org_id, health_snapshot=health_snapshot),
            "recent_incidents": incidents_rows[:8],
            "monitoring_coverage": {
                "implemented": sum(1 for m in enterprise_matrix if m["implementation_status"] == "Fully Implemented"),
                "partial": sum(1 for m in enterprise_matrix if m["implementation_status"] == "Partially Implemented"),
                "not_implemented": sum(1 for m in enterprise_matrix if m["implementation_status"] == "Not Implemented"),
                "unavailable": sum(1 for m in enterprise_matrix if m["implementation_status"] == "Monitoring Unavailable"),
            },
            "data_sources_active": [
                s
                for s, ok in [
                    ("WAF Engine", True),
                    ("WAF Proxy", True),
                    ("Windows Socket Monitor", bool(telemetry.get("telemetry_available"))),
                ]
                if ok
            ],
        },
        "plain_english_panel": _build_plain_english_summary(
            attack_records=attack_records,
            blocked_count=len(blocked_attacks),
            critical_count=severity_counts.get("CRITICAL", 0),
            high_count=severity_counts.get("HIGH", 0),
            suspicious_count=len(suspicious_events),
            firewall_mode=firewall_mode,
        ),
        "protocols": protocols_out,
        "connection_protocols": conn_proto_out,
        "active_connections": active_connections[:200],
        "network_traffic_sections": network_traffic_sections,
        "detection_matrix": matrix_rows,
        "enterprise_matrix": enterprise_matrix,
        "detected_attacks": attack_records[:500],
        "correlated_groups": correlated_groups,
        "firewall_actions": firewall_action_rows[:250],
        "live_traffic": {
            "items": paged_traffic,
            "total": total_traffic,
            "page": effective_page,
            "page_size": page_size,
            "total_pages": total_pages,
        },
        "sites": list(site_rollups.values()),
        "charts": charts_12,
        "available_attack_types": sorted({r["attack_name"] for r in all_records if r["raw_attack_type"] != "None"}),
        "available_categories": sorted({r["event_category"] for r in all_records}),
        "action_meanings": ACTION_MEANINGS,
    }


@router.get("/saved-searches")
def list_saved_searches(current_user: dict[str, Any] = Depends(require_permission("view_events"))) -> dict[str, Any]:
    with get_db() as db:
        rows = db.fetchall(
            "SELECT id, name, filters_json, created_at FROM saved_searches WHERE org_id = ? AND user_id = ? ORDER BY id DESC",
            (current_user["org_id"], current_user["id"]),
        )
    for r in rows:
        try:
            r["filters"] = json.loads(r.get("filters_json") or "{}")
        except Exception:
            r["filters"] = {}
    return {"saved_searches": rows}


@router.post("/saved-searches", status_code=201)
def create_saved_search(
    payload: SavedSearchCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    with get_db() as db:
        sid = db.insert_returning_id(
            "INSERT INTO saved_searches (org_id, user_id, name, filters_json) VALUES (?, ?, ?, ?)",
            (current_user["org_id"], current_user["id"], payload.name.strip(), json.dumps(payload.filters)),
        )
        row = db.fetchone("SELECT id, name, filters_json, created_at FROM saved_searches WHERE id = ?", (sid,))
    return {"saved_search": {**(row or {}), "filters": payload.filters}}


@router.delete("/saved-searches/{search_id}")
def delete_saved_search(
    search_id: int,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, str]:
    with get_db() as db:
        row = db.fetchone(
            "SELECT id FROM saved_searches WHERE id = ? AND org_id = ? AND user_id = ?",
            (search_id, current_user["org_id"], current_user["id"]),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Saved search not found")
        db.execute("DELETE FROM saved_searches WHERE id = ?", (search_id,))
    return {"message": "Saved search deleted"}


@router.get("/table-prefs")
def get_table_preferences(
    table_key: str = Query(default="unified_events"),
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    with get_db() as db:
        row = db.fetchone(
            "SELECT preferences_json FROM user_table_preferences WHERE user_id = ? AND table_key = ?",
            (current_user["id"], table_key),
        )
    try:
        prefs = json.loads(row["preferences_json"]) if row else {}
    except Exception:
        prefs = {}
    return {"table_key": table_key, "preferences": prefs}


@router.put("/table-prefs")
def save_table_preferences(
    payload: TablePrefsUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    with get_db() as db:
        existing = db.fetchone(
            "SELECT id FROM user_table_preferences WHERE user_id = ? AND table_key = ?",
            (current_user["id"], payload.table_key),
        )
        if existing:
            db.execute(
                "UPDATE user_table_preferences SET preferences_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (json.dumps(payload.preferences), existing["id"]),
            )
        else:
            db.execute(
                "INSERT INTO user_table_preferences (user_id, table_key, preferences_json) VALUES (?, ?, ?)",
                (current_user["id"], payload.table_key, json.dumps(payload.preferences)),
            )
    return {"table_key": payload.table_key, "preferences": payload.preferences}
