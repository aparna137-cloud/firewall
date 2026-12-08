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
