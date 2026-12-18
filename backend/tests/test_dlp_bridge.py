"""Tests for ZPlus DLP Sidecar Bridge and Unified Events/Incidents Forwarding."""

import os
import socket
import threading
import time

from fastapi import FastAPI
import pytest
import uvicorn

from app.config import get_settings
from app.modules import dlp_bridge
from tests.conftest import register_and_login


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def dlp_sidecar_server():
    """Spin up an in-process FastAPI stub matching ZPlus DLP sidecar API contracts."""
    dlp_app = FastAPI()
    state = {
        "endpoints": [],
        "policies": [],
        "events": [
            {
                "id": 101,
                "organization_id": 1,
                "endpoint_id": 1,
                "hostname": "WIN11-FIN-01",
                "username": "jdoe",
                "event_type": "usb_write",
                "source": "C:\\finance\\payroll.csv",
                "destination": "usb",
                "data_classification": "confidential_pii",
                "policy_decision": "blocked",
                "matched_policy_id": 1,
                "matched_policy_name": "Block Confidential USB",
                "matched_rule_id": "RULE-USB-BLCK-01",
                "decision_reason": "Matched confidential_pii -> usb",
                "risk_score": 85,
                "occurred_at": "2026-12-18T10:00:00+00:00",
            }
        ],
        "alerts": [
            {
                "id": 201,
                "organization_id": 1,
                "event_id": 101,
                "policy_id": 1,
                "endpoint_id": 1,
                "hostname": "WIN11-FIN-01",
                "username": "jdoe",
                "matched_policy_name": "Block Confidential USB",
                "title": "Blocked Confidential PII copy to USB",
                "severity": "critical",
                "status": "open",
                "risk_score": 85,
                "description": "Blocked payroll.csv transfer to removable USB.",
                "created_at": "2026-12-18T10:00:01+00:00",
            }
        ],
        "incidents": [
            {
                "id": 301,
                "organization_id": 1,
                "alert_id": 201,
                "title": "Suspected Payroll Exfiltration",
                "priority": "P1 - Critical",
                "description": "Repeated USB exfiltration attempt",
                "status": "open",
                "owner": "soc@sentinelwaf.local",
                "affected_endpoints": ["WIN11-FIN-01"],
                "affected_users": ["jdoe"],
                "linked_event_ids": [101],
                "created_at": "2026-12-18T10:00:05+00:00",
            }
        ],
        "uam_rules": [],
    }

    @dlp_app.get("/health")
    def health():
        return {"service": "ZPLUS DLP API", "status": "healthy", "database": "connected"}

    @dlp_app.post("/auth/login")
    def login(payload: dict):
        return {"access_token": "mock-dlp-jwt", "token_type": "bearer", "expires_in": 1800}

    @dlp_app.get("/dashboard/metrics")
    def metrics():
        return {
            "total_endpoints": len(state["endpoints"]),
            "endpoints_online": len(state["endpoints"]),
            "endpoints_offline": 0,
            "endpoints_unhealthy": 0,
            "endpoints_pending": 0,
            "events_today": len(state["events"]),
            "policy_violations_today": 1,
            "open_critical_alerts": 1,
            "open_high_alerts": 0,
            "open_incidents": len(state["incidents"]),
            "verified_enforcement_rate": 100.0,
        }

    @dlp_app.get("/endpoints")
    def list_endpoints():
        return state["endpoints"]

    @dlp_app.post("/endpoints", status_code=201)
    def create_endpoint(payload: dict):
        ep = {
            "id": len(state["endpoints"]) + 1,
            "hostname": payload["hostname"],
            "operating_system": payload.get("operating_system", "Windows 11"),
            "agent_version": payload.get("agent_version", "0.1.0"),
            "status": "pending",
            "enforcement_status": "inactive",
            "agent_token": "one-time-agent-secret-token",
        }
        state["endpoints"].append(ep)
        return ep

    @dlp_app.get("/policies")
    def list_policies():
        return state["policies"]

    @dlp_app.post("/policies", status_code=201)
    def create_policy(payload: dict):
        pol = {
            "id": len(state["policies"]) + 1,
            **payload,
        }
        state["policies"].append(pol)
        return pol

    @dlp_app.patch("/policies/{policy_id}")
    def update_policy(policy_id: int, payload: dict):
        for pol in state["policies"]:
            if pol["id"] == policy_id:
                pol.update(payload)
                return pol
        return {}

    @dlp_app.post("/policies/simulate")
    def simulate(payload: dict):
        matched = "secret" in payload.get("sample_content", "").lower()
        return {
            "matched": matched,
            "matched_patterns": [],
            "matched_keywords": ["secret"] if matched else [],
            "matched_extension": False,
            "simulated_decision": "MATCH: Policy violation detected -> Action enforced" if matched else "NO_MATCH: File passed inspection",
        }

    @dlp_app.get("/events")
    def list_events():
        return {"items": state["events"], "total": len(state["events"]), "limit": 100, "offset": 0}

    @dlp_app.post("/events", status_code=201)
    def create_event(payload: dict):
        ev = {
            "id": 100 + len(state["events"]) + 1,
            "hostname": "WIN11-FIN-02",
            "username": payload.get("username") or "alice",
            "event_type": payload.get("event_type", "file_transfer"),
            "source": payload.get("source"),
            "destination": payload.get("destination"),
            "data_classification": payload.get("data_classification"),
            "policy_decision": "alerted",
            "matched_rule_id": "RULE-WEB-01",
            "decision_reason": "Policy matched",
            "risk_score": 60,
            "occurred_at": "2026-12-18T11:00:00+00:00",
        }
        state["events"].append(ev)
        return ev

    @dlp_app.get("/alerts")
    def list_alerts():
        return state["alerts"]

    @dlp_app.patch("/alerts/{alert_id}")
    def update_alert(alert_id: int, payload: dict):
        for al in state["alerts"]:
            if al["id"] == alert_id:
                al["status"] = payload["status"]
                return al
        return {}

    @dlp_app.get("/incidents")
    def list_incidents():
        return state["incidents"]

    @dlp_app.get("/uam/rules")
    def list_uam_rules():
        return state["uam_rules"]

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(dlp_app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 5
    import requests
    sess = requests.Session()
    sess.trust_env = False
    while time.time() < deadline:
        try:
            if sess.get(f"{base_url}/health", timeout=0.5).status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.05)

    yield base_url, state

    server.should_exit = True
    thread.join(timeout=3)
    sess.close()


def test_dlp_status_graceful_when_sidecar_offline(client):
    reg = register_and_login(client, "dlp-offline@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    os.environ["DLP_SERVICE_URL"] = "http://127.0.0.1:59999"
    get_settings.cache_clear()
    dlp_bridge._invalidate_token()

    res = client.get("/api/dlp/status", headers=headers)
    assert res.status_code == 200
    body = res.json()
    assert body["connected"] is False
    assert body["sync_summary"]["forwarded_events"] == 0


def test_dlp_bridge_endpoints_policies_and_forwarding(client, dlp_sidecar_server):
    base_url, _state = dlp_sidecar_server
    os.environ["DLP_SERVICE_URL"] = base_url
    get_settings.cache_clear()
    dlp_bridge._invalidate_token()

    reg = register_and_login(client, "dlp-admin@test.com")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # 1. Overview & Status
    overview = client.get("/api/dlp/overview", headers=headers)
    assert overview.status_code == 200
    ov_data = overview.json()
    assert ov_data["connected"] is True
    assert ov_data["metrics"]["policy_violations_today"] == 1
    assert len(ov_data["alerts"]) == 1

    # 2. Enroll endpoint
    enroll = client.post(
        "/api/dlp/endpoints/enroll",
        headers=headers,
        json={"hostname": "WIN11-FIN-01", "operating_system": "Windows 11"},
    )
    assert enroll.status_code == 201
    assert enroll.json()["agent_token"] == "one-time-agent-secret-token"

    # 3. Create, toggle, and simulate DLP policy
    pol = client.post(
        "/api/dlp/policies",
        headers=headers,
        json={
            "name": "Block USB Confidential",
            "data_classification": "confidential",
            "destination_type": "usb",
            "action": "block",
            "severity": "critical",
        },
    )
    assert pol.status_code == 201
    pol_id = pol.json()["id"]

    toggled = client.patch(
        f"/api/dlp/policies/{pol_id}",
        headers=headers,
        json={"is_enabled": False},
    )
    assert toggled.status_code == 200
    assert toggled.json()["is_enabled"] is False

    sim = client.post(
        "/api/dlp/policies/simulate",
        headers=headers,
        json={"sample_content": "Top secret document", "filename": "doc.txt"},
    )
    assert sim.status_code == 200
    assert sim.json()["matched"] is True

    # 4. Sync DLP events, alerts, and incidents into SentinelWAF without duplication
    sync1 = client.post("/api/dlp/sync", headers=headers)
    assert sync1.status_code == 200
    s1 = sync1.json()
    assert s1["forwarded_events"] == 1
    assert s1["forwarded_alerts"] == 1
    assert s1["forwarded_incidents"] == 2  # 1 high/critical alert + 1 DLP incident

    # Re-syncing must be idempotent
    sync2 = client.post("/api/dlp/sync", headers=headers)
    assert sync2.status_code == 200
    s2 = sync2.json()
    assert s2["forwarded_events"] == 0
    assert s2["forwarded_alerts"] == 0
    assert s2["forwarded_incidents"] == 0

    # Verify forwarded event appears in SentinelWAF Unified Events & Incidents
    ev_list = client.get("/api/events?limit=20", headers=headers)
    assert ev_list.status_code == 200
    events = ev_list.json().get("events", [])
    assert any(it.get("matched_rule") == "RULE-USB-BLCK-01" for it in events)

    am_overview = client.get("/api/attack-monitoring/overview", headers=headers)
    assert am_overview.status_code == 200
    am_events = am_overview.json().get("detected_attacks", [])
    assert any(it.get("source_component") == "ZPlus DLP" for it in am_events)

    inc_list = client.get("/api/incidents", headers=headers)
    assert inc_list.status_code == 200
    inc_items = inc_list.json().get("incidents", [])
    assert any("DLP" in str(it.get("incident_code", "")) for it in inc_items)

    # 5. Triage DLP alert
    triage = client.patch(
        "/api/dlp/alerts/201",
        headers=headers,
        json={"status": "resolved"},
    )
    assert triage.status_code == 200
    assert triage.json()["status"] == "resolved"
