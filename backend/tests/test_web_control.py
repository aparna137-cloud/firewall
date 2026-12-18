"""Tests for Web Filtering, Categories, Apps, Access Control, HTTPS, Malware, Phishing & Bandwidth."""

from tests.conftest import register_and_login


def test_url_filtering_matches_domains_and_path_boundaries(client):
    reg = register_and_login(client, "urlfilter-paths@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    policy = client.put(
        "/api/webfilter/policy",
        json={
            "url_mode": "blacklist",
            "url_blacklist": ["https://blocked.example/private"],
            "url_whitelist": ["https://approved.example/safe"],
        },
        headers=headers,
    )
    assert policy.status_code == 200

    blocked = client.post(
        "/api/webfilter/check",
        json={"url": "https://blocked.example/private/account"},
        headers=headers,
    )
    assert blocked.json()["action"] == "blocked"

    http_blocked = client.post(
        "/api/webfilter/check",
        json={"url": "http://blocked.example/private/account"},
        headers=headers,
    )
    assert http_blocked.json()["action"] == "blocked"

    sibling_path = client.post(
        "/api/webfilter/check",
        json={"url": "https://blocked.example/privateer"},
        headers=headers,
    )
    assert sibling_path.json()["action"] == "allowed"

    substring_host = client.post(
        "/api/webfilter/check",
        json={"url": "https://evil.example/?next=blocked.example/private"},
        headers=headers,
    )
    assert substring_host.json()["action"] == "allowed"

    approved_path = client.post(
        "/api/webfilter/check",
        json={"url": "https://approved.example/safe/resource"},
        headers=headers,
    )
    assert approved_path.json()["action"] == "allowed"

    approved_sibling = client.post(
        "/api/webfilter/check",
        json={"url": "https://approved.example/safest"},
        headers=headers,
    )
    assert approved_sibling.json()["action"] == "allowed"

    strict = client.put(
        "/api/webfilter/policy",
        json={
            "url_mode": "whitelist_only",
            "url_whitelist": ["https://approved.example/safe"],
        },
        headers=headers,
    )
    assert strict.status_code == 200

    strict_sibling = client.post(
        "/api/webfilter/check",
        json={"url": "https://approved.example/safest"},
        headers=headers,
    )
    assert strict_sibling.json()["action"] == "blocked"

    conflict = client.put(
        "/api/webfilter/policy",
        json={
            "url_mode": "blacklist",
            "url_whitelist": ["conflict.example"],
            "url_blacklist": ["conflict.example"],
        },
        headers=headers,
    )
    assert conflict.status_code == 200

    explicitly_blocked = client.post(
        "/api/webfilter/check",
        json={"url": "https://conflict.example"},
        headers=headers,
    )
    assert explicitly_blocked.json()["action"] == "blocked"


def test_web_filtering_categories_apps_phishing_malware_access_bandwidth(client):
    reg = register_and_login(client, "webfilter@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Fetch default policy & catalog
    pol = client.get("/api/webfilter/policy", headers=headers)
    assert pol.status_code == 200
    assert len(pol.json()["catalog"]["categories"]) == 8
    assert len(pol.json()["catalog"]["applications"]) == 7

    # Update policy: block gaming + youtube, add role/time access rule for students on instagram
    upd = client.put(
        "/api/webfilter/policy",
        json={
            "url_mode": "blacklist",
            "url_whitelist": ["wikipedia.org"],
            "url_blacklist": ["bad-example.com"],
            "blocked_categories": ["adult", "gambling", "gaming"],
            "blocked_apps": ["youtube", "telegram"],
            "https_inspection_enabled": True,
            "https_legal_consent": True,
            "malware_protection_enabled": True,
            "block_dangerous_downloads": True,
            "blocked_extensions": [".exe", ".bat", ".ps1"],
            "phishing_protection_enabled": True,
            "access_rules": [
                {
                    "name": "School Hours",
                    "role": "student",
                    "user_email": "",
                    "blocked_categories": ["social_media"],
                    "blocked_domains": [],
                    "start_time": "09:00",
                    "end_time": "17:00",
                    "enabled": True,
                }
            ],
            "bandwidth_limit_mbps": 25,
            "max_download_mb": 50,
            "limit_streaming": True,
            "priority_domains": ["wikipedia.org"],
        },
        headers=headers,
    )
    assert upd.status_code == 200

    # 1. URL Blacklist blocked
    r_black = client.post("/api/webfilter/check", json={"url": "https://bad-example.com"}, headers=headers)
    assert r_black.json()["action"] == "blocked"
    assert r_black.json()["category"] == "URL Filtering"

    # 2. Category Filtering (gaming) blocked
    r_cat = client.post("/api/webfilter/check", json={"url": "https://poki.com"}, headers=headers)
    assert r_cat.json()["action"] == "blocked"
    assert "Gaming" in r_cat.json()["category"]

    # 3. Application Control (youtube & telegram) blocked
    r_app = client.post("/api/webfilter/check", json={"url": "https://web.telegram.org"}, headers=headers)
    assert r_app.json()["action"] == "blocked"
    assert "Telegram" in r_app.json()["category"]

    # 4. Phishing Protection blocks lookalike URL
    r_phish = client.post("/api/webfilter/check", json={"url": "https://paypa1-verify-account.com/login"}, headers=headers)
    assert r_phish.json()["action"] == "blocked"
    assert r_phish.json()["category"] == "Phishing Protection"

    # 5. Access Control: student blocked on social media at 11:00 IST, employee allowed
    r_student = client.post(
        "/api/webfilter/check",
        json={"url": "https://instagram.com", "user_role": "student", "current_time_ist": "11:00"},
        headers=headers,
    )
    assert r_student.json()["action"] == "blocked"
    assert r_student.json()["category"] == "Access Control"

    r_emp = client.post(
        "/api/webfilter/check",
        json={"url": "https://instagram.com", "user_role": "employee", "current_time_ist": "11:00"},
        headers=headers,
    )
    assert r_emp.json()["action"] == "allowed"

    # 6. Bandwidth Management: download > 50 MB blocked; streaming throttled; priority allowed
    r_dl = client.post("/api/webfilter/check", json={"url": "https://files.example.com/archive.zip", "download_size_mb": 120}, headers=headers)
    assert r_dl.json()["action"] == "blocked"
    assert r_dl.json()["category"] == "Bandwidth Management"

    r_stream = client.post("/api/webfilter/check", json={"url": "https://netflix.com"}, headers=headers)
    assert r_stream.json()["action"] == "throttled"

    r_prio = client.post("/api/webfilter/check", json={"url": "https://wikipedia.org"}, headers=headers)
    assert r_prio.json()["action"] == "allowed"
    assert r_prio.json()["bandwidth_priority"] == "high"
    assert r_prio.json()["https_inspected"] is True

    # 7. Malware Protection file scanner
    bad_file = client.post(
        "/api/webfilter/scan-file",
        json={"filename": "payload.exe", "content_sample": "powershell -enc SQBFAFgA", "source_url": "https://evil.test"},
        headers=headers,
    )
    assert bad_file.status_code == 200
    assert bad_file.json()["safe"] is False
    assert bad_file.json()["action"] == "blocked"

    good_file = client.post(
        "/api/webfilter/scan-file",
        json={"filename": "notes.txt", "content_sample": "hello world", "source_url": "https://docs.example.com"},
        headers=headers,
    )
    assert good_file.status_code == 200
    assert good_file.json()["safe"] is True


def test_category_matching_ignores_path_and_query_substrings(client):
    reg = register_and_login(client, "cat-hostonly@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    upd = client.put(
        "/api/webfilter/policy",
        json={
            "url_mode": "blacklist",
            "blocked_categories": ["adult", "gambling", "social_media"],
        },
        headers=headers,
    )
    assert upd.status_code == 200

    # Path or query containing 'casino' or 'facebook.com' on an unrelated host must be allowed.
    for safe_url in (
        "https://news.example.com/articles/casino-regulation",
        "https://example.org/?ref=facebook.com",
        "https://docs.example.net/api/xxx-spec",
    ):
        res = client.post("/api/webfilter/check", json={"url": safe_url}, headers=headers)
        assert res.status_code == 200
        assert res.json()["action"] == "allowed", f"False positive on {safe_url}: {res.json()}"


def test_gateway_config_syncs_latest_org_web_control_and_proxy_enforces_toggle(client):
    # Org 1 exists with defaults
    register_and_login(client, "org1-gw@test.com")
    # Org 2 is the active user editing Web Filtering
    reg2 = register_and_login(client, "org2-gw@test.com")
    headers2 = {"Authorization": f"Bearer {reg2['access_token']}"}

    # Block social_media on Org 2
    upd = client.put(
        "/api/webfilter/policy",
        json={"url_mode": "blacklist", "blocked_categories": ["social_media"]},
        headers=headers2,
    )
    assert upd.status_code == 200

    gw_headers = {"X-Gateway-Key": "sentinel-gateway-internal-key"}
    cfg = client.get("/api/gateway/config?org_id=1", headers=gw_headers)
    assert cfg.status_code == 200
    assert cfg.json()["org_id"] == reg2["user"]["org_id"]
    assert "social_media" in cfg.json()["web_control"]["blocked_categories"]

    # Unblock social_media on Org 2 -> gateway config immediately reflects it
    upd2 = client.put(
        "/api/webfilter/policy",
        json={"url_mode": "blacklist", "blocked_categories": []},
        headers=headers2,
    )
    assert upd2.status_code == 200
    cfg2 = client.get("/api/gateway/config?org_id=1", headers=gw_headers)
    assert cfg2.json()["web_control"]["blocked_categories"] == []


def test_local_forward_proxy_allows_normal_traffic_and_blocks_policy_matches(client):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import socket
    import threading
    import urllib.error
    import urllib.request

    from app.proxy_server import (
        _POLICY_CACHE,
        ReusableThreadingHTTPServer,
        SentinelProxyHandler,
        evaluate_proxy_request,
    )

    _POLICY_CACHE["expires_at"] = 0.0
    _POLICY_CACHE["data"] = None
    reg = register_and_login(client, "proxy-live@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    class EchoHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            body = b"hello from origin"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    origin = HTTPServer(("127.0.0.1", 0), EchoHandler)
    origin_port = origin.server_address[1]
    origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
    origin_thread.start()

    proxy = ReusableThreadingHTTPServer(("127.0.0.1", 0), SentinelProxyHandler)
    proxy_port = proxy.server_address[1]
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        # 1. Normal HTTP request through proxy succeeds
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"})
        )
        with opener.open(f"http://127.0.0.1:{origin_port}/page", timeout=3) as resp:
            assert resp.status == 200
            assert resp.read() == b"hello from origin"

        # 2. HTTPS CONNECT tunnel through proxy succeeds when allowed
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as sock:
            sock.sendall(
                f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n".encode()
            )
            banner = sock.recv(4096)
            assert b"200 Connection Established" in banner
            sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            tunneled = b"".join(chunks)
            assert b"hello from origin" in tunneled

        # 3. Policy evaluation blocks/unblocks categories and exempts loopback from whitelist_only
        state_blocked = {
            "org_id": 1,
            "mode": "blocking",
            "ip_allowlist": [],
            "ip_blocklist": [],
            "blocked_ports": [],
            "policy": {
                "url_mode": "whitelist_only",
                "url_whitelist": [],
                "url_blacklist": [],
                "blocked_categories": ["gaming"],
                "blocked_apps": [],
                "https_inspection_enabled": True,
                "https_legal_consent": True,
                "malware_protection_enabled": True,
                "block_dangerous_downloads": True,
                "blocked_extensions": [".exe"],
                "phishing_protection_enabled": True,
                "access_rules": [],
                "bandwidth_limit_mbps": 50,
                "max_download_mb": 100,
                "limit_streaming": False,
                "priority_domains": [],
            },
        }
        assert evaluate_proxy_request(
            host="localhost",
            port=5173,
            target_url="http://localhost:5173/",
            source_ip="127.0.0.1",
            active_state=state_blocked,
        )["allowed"] is True

        state_cat = {
            **state_blocked,
            "policy": {**state_blocked["policy"], "url_mode": "blacklist", "blocked_categories": ["gaming"]},
        }
        assert evaluate_proxy_request(
            host="poki.com",
            port=443,
            target_url="https://poki.com/",
            source_ip="127.0.0.1",
            active_state=state_cat,
        )["allowed"] is False

        assert evaluate_proxy_request(
            host="example.com",
            port=443,
            target_url="https://example.com/",
            source_ip="127.0.0.1",
            active_state=state_cat,
        )["allowed"] is True
    finally:
        proxy.shutdown()
        proxy.server_close()
        origin.shutdown()
        origin.server_close()


def test_proxy_does_not_block_loopback_or_legitimate_ai_domains(client):
    import socket
    from app.proxy_server import _configure_tunnel_socket, evaluate_proxy_request

    state = {
        "org_id": 1,
        "mode": "blocking",
        "rate_limit_requests": 60,
        "rate_limit_window_seconds": 60,
        "ip_block_duration_seconds": 300,
        "ip_allowlist": [],
        "ip_blocklist": ["127.0.0.1"],  # Even if 127.0.0.1 is in blocklist, local workstation must not be self-blocked
        "blocked_ports": [],
        "auto_response_enabled": True,
        "auto_ban_high_risk_ips": False,
        "rules": [],
        "policy": {
            "url_mode": "blacklist",
            "url_whitelist": [],
            "url_blacklist": [],
            "blocked_categories": ["adult", "gambling", "malware_phishing"],
            "blocked_apps": [],
            "https_inspection_enabled": True,
            "https_legal_consent": True,
            "malware_protection_enabled": True,
            "block_dangerous_downloads": True,
            "blocked_extensions": [".exe", ".ps1"],
            "phishing_protection_enabled": True,
            "access_rules": [],
            "bandwidth_limit_mbps": 50,
            "max_download_mb": 100,
            "limit_streaming": False,
            "priority_domains": [],
        },
    }

    for domain in ("daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "generativelanguage.googleapis.com"):
        dec = evaluate_proxy_request(
            host=domain,
            port=443,
            target_url=f"https://{domain}/",
            source_ip="127.0.0.1",
            active_state=state,
        )
        assert dec["allowed"] is True

    s1, s2 = socket.socketpair()
    try:
        s1.settimeout(10.0)
        _configure_tunnel_socket(s1)
        assert s1.gettimeout() is None
    finally:
        s1.close()
        s2.close()


def test_proxy_blocked_popup_trigger_and_cooldown(monkeypatch):
    import subprocess

    from app import proxy_server

    proxy_server._LAST_POPUP_BY_DOMAIN.clear()
    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "1")

    launched = []

    def fake_popen(cmd, **kwargs):
        launched.append((cmd, kwargs))
        return None

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    assert proxy_server.notify_blocked_popup("poki.com", "Category: Gaming", "Blocked by Gaming") is True
    assert proxy_server.notify_blocked_popup("poki.com", "Category: Gaming", "Blocked by Gaming") is False
    assert proxy_server.notify_blocked_popup("youtube.com", "App Control: YouTube", "Blocked app") is True
    assert len(launched) == 2
    assert "--domain" in launched[0][0] and "poki.com" in launched[0][0]
    assert "--category" in launched[0][0] and "Category: Gaming" in launched[0][0]

    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    assert proxy_server.notify_blocked_popup("other.com", "URL Filtering", "Blocked") is False


def test_proxy_blocks_malicious_attacks_and_events_lists_every_site(client, monkeypatch):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    import time
    import urllib.error
    import urllib.request

    from app.proxy_server import (
        ReusableThreadingHTTPServer,
        SentinelProxyHandler,
        reset_proxy_state,
    )

    monkeypatch.setenv("SENTINEL_PROXY_POPUP", "0")
    reset_proxy_state()

    reg = register_and_login(client, "proxy-waf-sites@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    origin_hits = []

    class OriginHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            origin_hits.append(self.path)
            body = b"origin ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    origin = HTTPServer(("127.0.0.1", 0), OriginHandler)
    origin_port = origin.server_address[1]
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    proxy = ReusableThreadingHTTPServer(("127.0.0.1", 0), SentinelProxyHandler)
    proxy_port = proxy.server_address[1]
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"})
        )
        # Normal request passes
        with opener.open(f"http://127.0.0.1:{origin_port}/products?id=1", timeout=3) as resp:
            assert resp.status == 200

        # Malicious SQLi request is blocked with 403 and never hits origin
        try:
            opener.open(f"http://127.0.0.1:{origin_port}/login?user=admin%27%20OR%20%271%27=%271", timeout=3)
            raise AssertionError("Expected 403 for SQLi attack")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            body = exc.read().decode("utf-8")
            assert "SQL Injection" in body

        # Malicious XSS request is blocked with 403
        try:
            opener.open(f"http://127.0.0.1:{origin_port}/comment?msg=%3Cscript%3Ealert(1)%3C/script%3E", timeout=3)
            raise AssertionError("Expected 403 for XSS attack")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            assert "XSS" in exc.read().decode("utf-8")

        assert origin_hits == ["/products?id=1"]

        # Wait briefly for async event logging, then check /api/events per-site breakdown
        time.sleep(0.3)
        ev_res = client.get("/api/events", headers=headers)
        assert ev_res.status_code == 200
        data = ev_res.json()
        assert data["counts"]["blocked"] >= 2
        assert any(s["website_domain"] == "127.0.0.1" and s["blocked_count"] >= 2 for s in data["sites"])
        filtered = client.get("/api/events?website_domain=127.0.0.1", headers=headers).json()["events"]
        assert len(filtered) >= 3
    finally:
        proxy.shutdown()
        proxy.server_close()
        origin.shutdown()
        origin.server_close()


def test_proxy_does_not_block_loopback_or_legitimate_ai_domains(client):
    import socket
    from app.proxy_server import _configure_tunnel_socket, evaluate_proxy_request

    state = {
        "org_id": 1,
        "mode": "blocking",
        "rate_limit_requests": 60,
        "rate_limit_window_seconds": 60,
        "ip_block_duration_seconds": 300,
        "ip_allowlist": [],
        "ip_blocklist": ["127.0.0.1"],  # Even if 127.0.0.1 is in blocklist, local workstation must not be self-blocked
        "blocked_ports": [],
        "auto_response_enabled": True,
        "auto_ban_high_risk_ips": False,
        "rules": [],
        "policy": {
            "url_mode": "blacklist",
            "url_whitelist": [],
            "url_blacklist": [],
            "blocked_categories": ["adult", "gambling", "malware_phishing"],
            "blocked_apps": [],
            "https_inspection_enabled": True,
            "https_legal_consent": True,
            "malware_protection_enabled": True,
            "block_dangerous_downloads": True,
            "blocked_extensions": [".exe", ".ps1"],
            "phishing_protection_enabled": True,
            "access_rules": [],
            "bandwidth_limit_mbps": 50,
            "max_download_mb": 100,
            "limit_streaming": False,
            "priority_domains": [],
        },
    }

    for domain in ("daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "generativelanguage.googleapis.com"):
        dec = evaluate_proxy_request(
            host=domain,
            port=443,
            target_url=f"https://{domain}/",
            source_ip="127.0.0.1",
            active_state=state,
        )
        assert dec["allowed"] is True

    s1, s2 = socket.socketpair()
    try:
        s1.settimeout(10.0)
        _configure_tunnel_socket(s1)
        assert s1.gettimeout() is None
    finally:
        s1.close()
        s2.close()
