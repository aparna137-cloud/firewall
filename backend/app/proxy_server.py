"""Local HTTP/HTTPS Forward Proxy enforcing SentinelWAF Web Filtering & Access Policies."""

from __future__ import annotations

from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import json
import os
from pathlib import Path, PurePosixPath
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.db.database import ensure_org_defaults, get_db, init_db
from app.modules.automated_response import decide_policy_action, maybe_create_recommendation
from app.modules.gateway_api import resolve_gateway_org_id
from app.modules.logging_service import record_security_event
from app.modules.rate_limit import get_rate_limiter
from app.modules.threat_intel import get_threat_detector
from app.modules.waf_engine import evaluate_waf_rules
from app.modules.web_control import _serialize_policy, evaluate_web_control

HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})

_POLICY_CACHE_LOCK = threading.Lock()
_POLICY_CACHE: dict[str, Any] = {"expires_at": 0.0, "data": None}
_POLICY_TTL_SECONDS = 1.0

_POPUP_LOCK = threading.Lock()
_LAST_POPUP_BY_DOMAIN: dict[str, float] = {}
_POPUP_COOLDOWN_SECONDS = 5.0

_ALLOWED_LOG_LOCK = threading.Lock()
_LAST_ALLOWED_LOG: dict[tuple[int, str, str], float] = {}
_ALLOWED_LOG_COOLDOWN_SECONDS = 60.0


def reset_proxy_state() -> None:
    """Clear in-memory proxy caches (used in tests)."""
    with _POLICY_CACHE_LOCK:
        _POLICY_CACHE["expires_at"] = 0.0
        _POLICY_CACHE["data"] = None
    with _POPUP_LOCK:
        _LAST_POPUP_BY_DOMAIN.clear()
    with _ALLOWED_LOG_LOCK:
        _LAST_ALLOWED_LOG.clear()


def notify_blocked_popup(domain: str, category: str, reason: str) -> bool:
    """Trigger an on-screen desktop popup notification with per-domain cooldown."""
    if os.getenv("SENTINEL_PROXY_POPUP", "1") == "0":
        return False
    clean_domain = domain.strip().lower() or "unknown"
    now = time.monotonic()
    with _POPUP_LOCK:
        last_shown = _LAST_POPUP_BY_DOMAIN.get(clean_domain, 0.0)
        if now - last_shown < _POPUP_COOLDOWN_SECONDS:
            return False
        _LAST_POPUP_BY_DOMAIN[clean_domain] = now

    cmd = [
        sys.executable,
        "-m",
        "app.proxy_popup",
        "--domain",
        clean_domain,
        "--category",
        category,
        "--reason",
        reason,
    ]
    kwargs: dict[str, Any] = {
        "cwd": str(BACKEND_DIR),
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        subprocess.Popen(cmd, **kwargs)
        return True
    except Exception:
        return False


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Parse a host[:port] authority string (supporting IPv6 brackets)."""
    text = authority.strip()
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            host = text[1:end].lower()
            rest = text[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if ":" in text and text.count(":") == 1:
        host, port_str = text.split(":", 1)
        if port_str.isdigit():
            return host.lower(), int(port_str)
    return text.lower(), default_port


def _is_loopback(host: str) -> bool:
    return host.lower() in ("127.0.0.1", "localhost", "::1")


def _is_control_plane(host: str, port: int) -> bool:
    """Return True for SentinelWAF's own local UI/API ports to avoid self-blocking or poll spam."""
    return _is_loopback(host) and port in (3000, 5173, 8000)


def _load_active_policy(force_refresh: bool = False) -> dict[str, Any]:
    """Load the active organization's web-control and firewall policy with a short TTL cache."""
    now = time.monotonic()
    with _POLICY_CACHE_LOCK:
        if not force_refresh and _POLICY_CACHE["data"] is not None and now < _POLICY_CACHE["expires_at"]:
            return _POLICY_CACHE["data"]

    with get_db() as db:
        org_id = resolve_gateway_org_id(db, 1)
        if org_id is None:
            data = {
                "org_id": None,
                "mode": "blocking",
                "rate_limit_requests": 60,
                "rate_limit_window_seconds": 60,
                "ip_block_duration_seconds": 300,
                "ip_allowlist": [],
                "ip_blocklist": [],
                "blocked_ports": [],
                "auto_response_enabled": True,
                "auto_ban_high_risk_ips": False,
                "rules": [],
                "policy": {
                    "url_mode": "blacklist",
                    "url_whitelist": [],
                    "url_blacklist": [],
                    "blocked_categories": [],
                    "blocked_apps": [],
                    "https_inspection_enabled": True,
                    "https_legal_consent": True,
                    "malware_protection_enabled": True,
                    "block_dangerous_downloads": True,
                    "blocked_extensions": [],
                    "phishing_protection_enabled": True,
                    "access_rules": [],
                    "bandwidth_limit_mbps": 50,
                    "max_download_mb": 100,
                    "limit_streaming": False,
                    "priority_domains": [],
                },
            }
        else:
            ensure_org_defaults(db, org_id)
            wc_row = db.fetchone("SELECT * FROM web_control_policies WHERE org_id = ?", (org_id,))
            fw_row = db.fetchone("SELECT * FROM firewall_configs WHERE org_id = ?", (org_id,))
            rules = db.fetchall("SELECT * FROM firewall_rules WHERE org_id = ? AND enabled = 1", (org_id,))
            data = {
                "org_id": org_id,
                "mode": str(fw_row["mode"]) if fw_row else "blocking",
                "rate_limit_requests": int(fw_row.get("rate_limit_requests", 60)) if fw_row else 60,
                "rate_limit_window_seconds": int(fw_row.get("rate_limit_window_seconds", 60)) if fw_row else 60,
                "ip_block_duration_seconds": int(fw_row.get("ip_block_duration_seconds", 300)) if fw_row else 300,
                "ip_allowlist": json.loads(fw_row.get("ip_allowlist_json") or "[]") if fw_row else [],
                "ip_blocklist": json.loads(fw_row.get("ip_blocklist_json") or "[]") if fw_row else [],
                "blocked_ports": [int(p) for p in json.loads(fw_row.get("blocked_ports_json") or "[]")] if fw_row else [],
                "auto_response_enabled": bool(fw_row.get("auto_response_enabled", 1)) if fw_row else True,
                "auto_ban_high_risk_ips": bool(fw_row.get("auto_ban_high_risk_ips", 0)) if fw_row else False,
                "rules": rules,
                "policy": _serialize_policy(wc_row),  # type: ignore[arg-type]
            }

    with _POLICY_CACHE_LOCK:
        _POLICY_CACHE["data"] = data
        _POLICY_CACHE["expires_at"] = time.monotonic() + _POLICY_TTL_SECONDS
    return data


def _log_proxy_event_async(
    *,
    org_id: int | None,
    domain: str,
    port: int = 0,
    source_ip: str,
    source_port: int | None = None,
    destination_ip: str = "",
    protocol: str = "",
    direction: str = "outbound",
    packet_count: int = 1,
    method: str,
    endpoint: str,
    attack_type: str,
    action_taken: str,
    detection_status: str = "",
    enforcement_status: str = "",
    risk_level: str = "info",
    risk_score: float = 5.0,
    ml_anomaly_score: float = 0.05,
    matched_rule: str = "",
    false_positive_mitigated: bool = False,
    reason: str = "",
    threat_result: dict[str, Any] | None = None,
    auto_response_enabled: bool = False,
    auto_ban_high_risk_ips: bool = False,
) -> None:
    if org_id is None:
        return
    if _is_control_plane(domain, port) and action_taken == "allowed":
        return
    if action_taken == "allowed":
        now_ts = time.monotonic()
        key = (org_id, domain.lower(), method.upper())
        with _ALLOWED_LOG_LOCK:
            last = _LAST_ALLOWED_LOG.get(key, 0.0)
            if now_ts - last < _ALLOWED_LOG_COOLDOWN_SECONDS:
                return
            _LAST_ALLOWED_LOG[key] = now_ts

    def _write() -> None:
        try:
            with get_db() as db:
                record_security_event(
                    db,
                    org_id=org_id,
                    website_id=None,
                    website_domain=domain,
                    source_ip=source_ip,
                    destination_ip=destination_ip or domain,
                    source_port=source_port,
                    destination_port=port if port > 0 else None,
                    protocol=protocol,
                    direction=direction,
                    packet_count=packet_count,
                    method=method,
                    endpoint=endpoint,
                    attack_type=attack_type,
                    risk_level=risk_level,
                    risk_score=risk_score,
                    ml_anomaly_score=ml_anomaly_score,
                    matched_rule=matched_rule,
                    action_taken=action_taken,
                    detection_status=detection_status,
                    enforcement_status=enforcement_status,
                    false_positive_mitigated=false_positive_mitigated,
                    raw_snippet=reason,
                )
                if auto_response_enabled and threat_result and action_taken in ("blocked", "rate_limited", "monitored"):
                    maybe_create_recommendation(
                        db,
                        org_id=org_id,
                        source_ip=source_ip,
                        attack_type=attack_type,
                        threat_result=threat_result,
                        auto_ban=auto_ban_high_risk_ips and action_taken in ("blocked", "rate_limited"),
                    )
        except Exception:
            pass

    threading.Thread(target=_write, daemon=True).start()


def evaluate_proxy_request(
    *,
    host: str,
    port: int,
    target_url: str,
    source_ip: str,
    download_filename: str = "",
    active_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a proxy request against blocked ports, IP blocklist, and Web Filtering policies."""
    state = active_state or _load_active_policy()
    clean_host = host.strip().lower().rstrip(".")

    if port in state["blocked_ports"]:
        return {
            "allowed": False,
            "action": "blocked",
            "category": "Blocked Port",
            "reason": f"Port {port} is blocked by SentinelWAF policy.",
            "org_id": state["org_id"],
            "policy": state["policy"],
        }

    allowlist = {ip.strip().lower() for ip in state["ip_allowlist"]}
    blocklist = {entry.strip().lower() for entry in state["ip_blocklist"]}
    if not _is_loopback(source_ip) and source_ip.strip().lower() not in allowlist and source_ip.strip().lower() in blocklist:
        return {
            "allowed": False,
            "action": "blocked",
            "category": "Blocked IP",
            "reason": "Source IP is blocked by SentinelWAF IP policy.",
            "org_id": state["org_id"],
            "policy": state["policy"],
        }

    if clean_host in blocklist:
        return {
            "allowed": False,
            "action": "blocked",
            "category": "Blocked Destination",
            "reason": f"Destination '{clean_host}' is blocked by SentinelWAF policy.",
            "org_id": state["org_id"],
            "policy": state["policy"],
        }

    policy = dict(state["policy"])
    # Never trap local dashboard/API loopback traffic in whitelist_only mode unless explicitly blacklisted.
    if _is_loopback(clean_host) and policy.get("url_mode") == "whitelist_only":
        policy["url_mode"] = "blacklist"

    decision = evaluate_web_control(
        policy=policy,
        url=target_url,
        download_filename=download_filename,
    )
    decision["org_id"] = state["org_id"]
    decision["policy"] = policy
    decision["state"] = state
    return decision


def _configure_tunnel_socket(sock: socket.socket) -> None:
    """Clear connect timeout and enable TCP_NODELAY/SO_KEEPALIVE for HTTP/2 and gRPC streams."""
    try:
        sock.settimeout(None)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass


def _relay_sockets(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    initial_client_bytes: bytes = b"",
) -> None:
    """Bidirectionally relay TCP traffic for an established CONNECT tunnel."""
    _configure_tunnel_socket(client_sock)
    _configure_tunnel_socket(upstream_sock)
    sockets = [client_sock, upstream_sock]
    try:
        if initial_client_bytes:
            upstream_sock.sendall(initial_client_bytes)
        while sockets:
            readable, _, exceptional = select.select(sockets, [], sockets, 300.0)
            if exceptional or not readable:
                break
            for sock in readable:
                peer = upstream_sock if sock is client_sock else client_sock
                data = sock.recv(65536)
                if not data:
                    sockets.remove(sock)
                    try:
                        peer.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    if not sockets:
                        return
                    continue
                peer.sendall(data)
    except OSError:
        pass
    finally:
        try:
            upstream_sock.close()
        except OSError:
            pass


class SentinelProxyHandler(BaseHTTPRequestHandler):
    """HTTP/HTTPS forward proxy handler enforcing SentinelWAF Web Filtering."""

    protocol_version = "HTTP/1.1"
    server_version = "SentinelWAF-Proxy/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_blocked_response(self, status_code: int, category: str, reason: str) -> None:
        accept = (self.headers.get("Accept") or "").lower()
        if "application/json" in accept and "text/html" not in accept:
            body = json.dumps({
                "blocked": True,
                "service": "SentinelWAF",
                "category": category,
                "message": reason,
            }).encode("utf-8")
            ctype = "application/json"
        else:
            body = (
                "<!doctype html><html><head><title>Blocked by SentinelWAF</title></head>"
                "<body style=\"margin:0;font-family:system-ui,sans-serif;background:#020617;color:#f8fafc;"
                "display:flex;align-items:center;justify-content:center;min-height:100vh;\">"
                "<div style=\"max-width:480px;padding:32px;border-radius:16px;border:1px solid #e11d48;"
                "background:#0f172a;text-align:center;\">"
                "<div style=\"font-size:13px;font-weight:700;color:#fb7185;letter-spacing:1px;"
                "text-transform:uppercase;\">SentinelWAF Web Filtering</div>"
                f"<h1 style=\"margin:12px 0 8px;font-size:24px;\">Blocked ({html.escape(category)})</h1>"
                f"<p style=\"color:#cbd5e1;font-size:14px;line-height:1.5;\">{html.escape(reason)}</p>"
                "</div></body></html>"
            ).encode("utf-8")
            ctype = "text/html; charset=utf-8"

        self.send_response(status_code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self) -> None:  # noqa: N802
        host, port = _split_host_port(self.path, 443)
        proxy_port = self.server.server_address[1]
        if _is_loopback(host) and port == proxy_port:
            self.send_error(400, "Cannot tunnel proxy to itself")
            return

        src_ip, src_port = self.client_address[0], self.client_address[1]
        decision = evaluate_proxy_request(
            host=host,
            port=port,
            target_url=f"https://{host}/",
            source_ip=src_ip,
        )
        if not decision["allowed"]:
            is_security_threat = decision["category"] in ("Phishing Protection", "Malware Protection")
            _log_proxy_event_async(
                org_id=decision["org_id"],
                domain=host,
                port=port,
                source_ip=src_ip,
                source_port=src_port,
                destination_ip=host,
                protocol="HTTPS",
                direction="outbound",
                method="CONNECT",
                endpoint="/",
                attack_type=decision["category"],
                action_taken="blocked",
                detection_status="Confirmed Attack" if is_security_threat else "Blocked Policy Connection",
                enforcement_status="Connection Refused",
                risk_level="high" if is_security_threat else "low",
                risk_score=78.0 if is_security_threat else 25.0,
                ml_anomaly_score=0.75 if is_security_threat else 0.15,
                matched_rule="WEB-CONTROL",
                reason=decision["reason"],
            )
            notify_blocked_popup(host, decision["category"], decision["reason"])
            self._send_blocked_response(403, decision["category"], decision["reason"])
            return

        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            self.send_error(502, f"Upstream connection failed: {exc}")
            return

        tunnel_id: int | None = None
        remote_ip = ""
        try:
            remote_ip = str(upstream.getpeername()[0])
        except Exception:
            remote_ip = ""
        try:
            if decision.get("org_id") is not None:
                with get_db() as db:
                    tunnel_id = db.insert_returning_id(
                        """
                        INSERT INTO active_proxy_tunnels (org_id, domain, port, source_ip, source_port, remote_ip, protocol)
                        VALUES (?, ?, ?, ?, ?, ?, 'HTTPS')
                        """,
                        (int(decision["org_id"]), host, port, src_ip, src_port, remote_ip),
                    )
        except Exception:
            tunnel_id = None

        _log_proxy_event_async(
            org_id=decision["org_id"],
            domain=host,
            port=port,
            source_ip=src_ip,
            source_port=src_port,
            destination_ip=host,
            protocol="HTTPS",
            direction="outbound",
            method="CONNECT",
            endpoint="/",
            attack_type="None",
            action_taken="allowed",
            detection_status="Normal Traffic",
            enforcement_status="Allowed",
            risk_level="info",
            risk_score=0.0,
            ml_anomaly_score=0.0,
            reason=decision["reason"],
        )
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        try:
            _relay_sockets(self.connection, upstream)
        finally:
            if tunnel_id is not None:
                try:
                    with get_db() as db:
                        db.execute("DELETE FROM active_proxy_tunnels WHERE id = ?", (tunnel_id,))
                except Exception:
                    pass

    def _handle_http_proxy(self) -> None:
        raw_target = self.path
        proxy_port = self.server.server_address[1]
        if raw_target.startswith(("http://", "https://")):
            parsed = urlparse(raw_target)
            scheme = parsed.scheme.lower()
            default_port = 443 if scheme == "https" else 80
            host, port = _split_host_port(parsed.netloc, default_port)
            upstream_path = parsed.path or "/"
            if parsed.query:
                upstream_path += f"?{parsed.query}"
            target_url = raw_target
        else:
            host_header = self.headers.get("Host") or ""
            host, port = _split_host_port(host_header, 80)
            scheme = "http"
            upstream_path = raw_target or "/"
            target_url = f"http://{host_header}{upstream_path}" if host_header else upstream_path

        if not host or (_is_loopback(host) and port == proxy_port):
            body = json.dumps({"status": "ok", "service": "SentinelWAF-Proxy"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        src_ip, src_port = self.client_address[0], self.client_address[1]
        proto_name = "HTTPS" if scheme == "https" else "HTTP"
        filename = PurePosixPath(urlparse(target_url).path).name
        if "." not in filename:
            filename = ""
        decision = evaluate_proxy_request(
            host=host,
            port=port,
            target_url=target_url,
            source_ip=src_ip,
            download_filename=filename,
        )
        if not decision["allowed"]:
            is_security_threat = decision["category"] in ("Phishing Protection", "Malware Protection")
            _log_proxy_event_async(
                org_id=decision["org_id"],
                domain=host,
                port=port,
                source_ip=src_ip,
                source_port=src_port,
                destination_ip=host,
                protocol=proto_name,
                direction="outbound",
                method=self.command,
                endpoint=upstream_path,
                attack_type=decision["category"],
                action_taken="blocked",
                detection_status="Confirmed Attack" if is_security_threat else "Blocked Policy Connection",
                enforcement_status="Blocked",
                risk_level="high" if is_security_threat else "low",
                risk_score=78.0 if is_security_threat else 25.0,
                ml_anomaly_score=0.75 if is_security_threat else 0.15,
                matched_rule="WEB-CONTROL",
                reason=decision["reason"],
            )
            notify_blocked_popup(host, decision["category"], decision["reason"])
            self._send_blocked_response(403, decision["category"], decision["reason"])
            return

        content_len = int(self.headers.get("Content-Length") or 0)
        req_body = self.rfile.read(content_len) if content_len > 0 else None

        # Inspect non-control-plane HTTP requests against rate limiting & WAF attack rules
        if not _is_control_plane(host, port):
            state = decision.get("state") or {}
            if decision.get("org_id") is not None and not _is_loopback(src_ip):
                rate_res = get_rate_limiter().check_ip_and_rate(
                    org_id=int(decision["org_id"]),
                    source_ip=src_ip,
                    limit=int(state.get("rate_limit_requests", 60)),
                    window_seconds=int(state.get("rate_limit_window_seconds", 60)),
                    block_duration_seconds=int(state.get("ip_block_duration_seconds", 300)),
                    allowlist=state.get("ip_allowlist") or [],
                    blocklist=state.get("ip_blocklist") or [],
                )
                if rate_res.get("rate_limited"):
                    mode = state.get("mode", "blocking")
                    act = "rate_limited" if mode == "blocking" else "monitored"
                    enf = "Dropped" if mode == "blocking" else "Alert Generated"
                    det = "Potential Attack" if mode == "blocking" else "Suspicious Activity"
                    msg = f"HTTP request rate exceeded ({rate_res.get('current_count')} requests in window)."
                    _log_proxy_event_async(
                        org_id=decision["org_id"],
                        domain=host,
                        port=port,
                        source_ip=src_ip,
                        source_port=src_port,
                        destination_ip=host,
                        protocol=proto_name,
                        direction="outbound",
                        packet_count=int(rate_res.get("current_count") or 1),
                        method=self.command,
                        endpoint=upstream_path,
                        attack_type="HTTP Flood",
                        action_taken=act,
                        detection_status=det,
                        enforcement_status=enf,
                        risk_level="high" if mode == "blocking" else "medium",
                        risk_score=76.0 if mode == "blocking" else 55.0,
                        ml_anomaly_score=0.75,
                        matched_rule="RATE-LIMIT",
                        reason=msg,
                    )
                    if mode == "blocking":
                        notify_blocked_popup(host, "HTTP Flood", msg)
                        self._send_blocked_response(429, "HTTP Flood", msg)
                        return

            parsed_req = urlparse(target_url)
            body_text = req_body.decode("utf-8", errors="replace") if req_body else ""
            waf_result = evaluate_waf_rules(
                method=self.command,
                endpoint=parsed_req.path or "/",
                query=parsed_req.query or "",
                headers={k: v for k, v in self.headers.items()},
                body=body_text,
                rules=state.get("rules") or [],
            )
            if waf_result.matched:
                detector = get_threat_detector()
                threat_result = detector.analyze(
                    method=self.command,
                    endpoint=parsed_req.path or "/",
                    query=parsed_req.query or "",
                    headers={k: v for k, v in self.headers.items()},
                    body=body_text,
                    matched_rule_severity=waf_result.highest_severity,
                    rule_hit_count=len(waf_result.matches),
                    request_rate_ratio=0.0,
                )
                action = decide_policy_action(
                    protection_enabled=True,
                    mode=state.get("mode", "blocking"),
                    rate_result={"blocked_permanently": False, "rate_limited": False},
                    waf_matched=True,
                    threat_result=threat_result,
                )
                attack_reason = (
                    f"Blocked malicious {waf_result.attack_type} payload "
                    f"(rule {waf_result.primary_rule}) targeting {host}."
                )
                _log_proxy_event_async(
                    org_id=decision["org_id"],
                    domain=host,
                    port=port,
                    source_ip=src_ip,
                    source_port=src_port,
                    destination_ip=host,
                    protocol=proto_name,
                    direction="outbound",
                    method=self.command,
                    endpoint=upstream_path,
                    attack_type=waf_result.attack_type,
                    action_taken=action,
                    detection_status="Confirmed Attack" if action == "blocked" else "Suspicious Activity",
                    enforcement_status="Blocked" if action == "blocked" else "Alert Generated",
                    risk_level=threat_result["risk_level"],
                    risk_score=threat_result["risk_score"],
                    ml_anomaly_score=threat_result["ml_anomaly_score"],
                    matched_rule=waf_result.primary_rule,
                    false_positive_mitigated=threat_result["false_positive_mitigated"],
                    reason=f"{self.command} {upstream_path} {body_text}".strip(),
                    threat_result=threat_result,
                    auto_response_enabled=bool(state.get("auto_response_enabled", True)),
                    auto_ban_high_risk_ips=bool(state.get("auto_ban_high_risk_ips", False)),
                )
                if action == "blocked":
                    notify_blocked_popup(host, waf_result.attack_type, attack_reason)
                    self._send_blocked_response(403, waf_result.attack_type, attack_reason)
                    return

        forward_headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in HOP_BY_HOP_HEADERS
        }

        conn_cls = HTTPSConnection if scheme == "https" else HTTPConnection
        conn = conn_cls(host, port, timeout=15)
        try:
            conn.request(self.command, upstream_path, body=req_body, headers=forward_headers)
            resp = conn.getresponse()
            max_bytes = int(decision["policy"].get("max_download_mb") or 0) * 1024 * 1024
            if max_bytes > 0 and resp.getheader("Content-Length"):
                try:
                    if int(resp.getheader("Content-Length") or 0) > max_bytes:
                        msg = f"Download exceeds max allowed limit ({decision['policy']['max_download_mb']} MB)."
                        notify_blocked_popup(host, "Bandwidth Management", msg)
                        self._send_blocked_response(
                            403,
                            "Bandwidth Management",
                            msg,
                        )
                        return
                except ValueError:
                    pass

            resp_body = resp.read()
            if max_bytes > 0 and len(resp_body) > max_bytes:
                msg = f"Download exceeds max allowed limit ({decision['policy']['max_download_mb']} MB)."
                notify_blocked_popup(host, "Bandwidth Management", msg)
                self._send_blocked_response(
                    403,
                    "Bandwidth Management",
                    msg,
                )
                return

            _log_proxy_event_async(
                org_id=decision["org_id"],
                domain=host,
                port=port,
                source_ip=src_ip,
                source_port=src_port,
                destination_ip=host,
                protocol=proto_name,
                direction="outbound",
                method=self.command,
                endpoint=upstream_path,
                attack_type="None",
                action_taken="allowed",
                detection_status="Normal Traffic",
                enforcement_status="Allowed",
                risk_level="info",
                risk_score=0.0,
                ml_anomaly_score=0.0,
                reason=decision["reason"],
            )

            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp_body)
        except Exception as exc:
            self.send_error(502, f"Upstream request failed: {exc}")
        finally:
            conn.close()

    def do_GET(self) -> None:  # noqa: N802
        self._handle_http_proxy()

    def do_POST(self) -> None:  # noqa: N802
        self._handle_http_proxy()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_http_proxy()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_http_proxy()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_http_proxy()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle_http_proxy()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_http_proxy()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    """Start the local SentinelWAF Web Filtering HTTP/HTTPS forward proxy."""
    init_db()
    try:
        with get_db() as db:
            db.execute("DELETE FROM active_proxy_tunnels")
    except Exception:
        pass
    host = os.getenv("PROXY_HOST", "127.0.0.1")
    port = int(os.getenv("PROXY_PORT", "8080"))

    server = ReusableThreadingHTTPServer((host, port), SentinelProxyHandler)

    def _shutdown(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _shutdown)

    print(f"SentinelWAF Web-Filtering Proxy listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        try:
            with get_db() as db:
                db.execute("DELETE FROM active_proxy_tunnels")
        except Exception:
            pass
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
