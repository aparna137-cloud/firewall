"""Tests for SentinelWAF Hybrid SQL + Firebase Firestore Sync & Auth Bridge."""

from __future__ import annotations

from conftest import register_and_login


def test_firebase_hybrid_status_sync_snapshot_and_auth_link(client):
    auth = register_and_login(client, "fbadmin@hybrid.test")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    # 1. Status reflects hybrid SQL + Firestore structure cleanly even without live GCP credentials
    st = client.get("/api/firebase/status", headers=headers)
    assert st.status_code == 200, st.text
    st_data = st.json()
    assert st_data["architecture"] == "hybrid_sql_plus_firestore"
    assert st_data["primary_datastore"] == "sqlite_or_postgresql"
    assert st_data["mode"] == "local_queue"
    assert "organizations/{orgId}/alerts/{alertId}" in st_data["collections"]

    # 2. Link Firebase UID to current SentinelWAF user
    link_res = client.post(
        "/api/firebase/auth/link",
        json={"firebase_uid": "fb_uid_admin_001"},
        headers=headers,
    )
    assert link_res.status_code == 200, link_res.text
    assert link_res.json()["firebase_uid"] == "fb_uid_admin_001"
    assert link_res.json()["role"] == "super_admin"

    # 3. Populate a LAN device & trigger a hybrid Firestore snapshot sync
    client.post(
        "/api/discovery/scan-lan",
        json={
            "authorized": True,
            "override_interfaces": [
                {
                    "name": "Wi-Fi",
                    "ip_address": "10.0.0.10",
                    "subnet_mask": "255.255.255.0",
                    "cidr": "10.0.0.0/24",
                    "gateway": "10.0.0.1",
                    "is_virtual": False,
                    "is_primary": True,
                }
            ],
            "override_neighbors": [
                {
                    "ip_address": "10.0.0.1",
                    "mac_address": "50:C7:BF:AA:BB:CC",
                    "observed_macs": ["50:C7:BF:AA:BB:CC"],
                    "hostname": "gateway.office",
                },
                {
                    "ip_address": "10.0.0.10",
                    "mac_address": "00:26:B9:11:22:33",
                    "observed_macs": ["00:26:B9:11:22:33"],
                    "hostname": "ADMIN-PC",
                },
            ],
        },
        headers=headers,
    )

    sync_res = client.post("/api/firebase/sync-snapshot", headers=headers)
    assert sync_res.status_code == 200, sync_res.text
    sync_data = sync_res.json()
    assert sync_data["total_documents"] >= 4
    assert sync_data["queued_count"] == sync_data["total_documents"]

    # 4. Inspect staged hybrid documents and confirm member UID + deviceSummaries schema
    log_res = client.get("/api/firebase/sync-log", headers=headers)
    assert log_res.status_code == 200
    items = log_res.json()["items"]
    col_paths = {it["collection_path"] for it in items}
    assert "organizations" in col_paths
    assert any(p.endswith("/members") for p in col_paths)
    assert any(p.endswith("/agents") for p in col_paths)
    assert any(p.endswith("/deviceSummaries") for p in col_paths)
    assert any(p.endswith("/liveMetrics") for p in col_paths)

    member_docs = [it for it in items if it["collection_path"].endswith("/members")]
    assert any(d["document_id"] == "fb_uid_admin_001" for d in member_docs)

    # 5. Multi-tenant isolation check
    other = register_and_login(client, "other@tenant2.test")
    other_headers = {"Authorization": f"Bearer {other['access_token']}"}
    other_log = client.get("/api/firebase/sync-log", headers=other_headers)
    assert other_log.status_code == 200
    assert other_log.json()["items"] == []


def test_firebase_web_config_and_token_exchange(client, monkeypatch):
    from app.modules import firebase_bridge

    wc = client.get("/api/firebase/web-config")
    assert wc.status_code == 200
    assert "configured" in wc.json()

    class _FakeAuth:
        def __init__(self):
            self.claims = None

        def verify_id_token(self, token):
            assert token == "fake.firebase.id.token.value"
            return {"uid": "fb_oauth_007", "email": "sso@commercial.test", "name": "SSO Admin"}

        def set_custom_user_claims(self, uid, claims):
            self.claims = (uid, claims)

    fake_auth = _FakeAuth()
    monkeypatch.setattr(firebase_bridge, "_get_firestore_client", lambda: (object(), None))
    monkeypatch.setattr(firebase_bridge, "fb_auth", fake_auth)

    ex = client.post(
        "/api/firebase/auth/session",
        json={"id_token": "fake.firebase.id.token.value", "organization_name": "Commercial Corp"},
    )
    assert ex.status_code == 200, ex.text
    ex_data = ex.json()
    assert ex_data["firebase_uid"] == "fb_oauth_007"
    assert ex_data["claims_synced"] is True
    assert ex_data["user"]["email"] == "sso@commercial.test"
    assert ex_data["user"]["organization"]["name"] == "Commercial Corp"
    assert fake_auth.claims == ("fb_oauth_007", {"orgId": ex_data["user"]["org_id"], "role": "super_admin"})
