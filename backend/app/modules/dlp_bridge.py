"""ZPlus DLP Sidecar Bridge: Proxies DLP controls and forwards DLP events, alerts, and incidents into SentinelWAF."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import threading
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
import requests

from app.config import get_settings
from app.core.rbac import record_audit_log
from app.db.database import DBWrapper, get_db
from app.modules.auth import get_current_user, require_permission
from app.modules.logging_service import record_security_event
from app.modules.notifications import emit_notification


router = APIRouter(prefix="/api/dlp", tags=["Data Loss Prevention (ZPlus DLP)"])

_session_lock = threading.Lock()
_http_session = requests.Session()
_http_session.trust_env = False
_cached_token: str | None = None
_cached_token_expiry: float = 0.0

_bg_stop = threading.Event()
_bg_thread: threading.Thread | None = None


class DlpEndpointEnrollRequest(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=150)
    assigned_user: str | None = Field(default=None, max_length=255)
    operating_system: str = Field(default="Windows 11", max_length=100)
    agent_version: str = Field(default="0.1.0", max_length=30)
    ip_address: str | None = Field(default=None, max_length=64)


class DlpPolicyCreateRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=150)
    description: str = Field(default="", max_length=2000)
    category: str = Field(default="data_protection", max_length=50)
    data_classification: str = Field(default="confidential", max_length=64)
    data_classifications: list[str] | None = None
    destination_type: str = Field(default="usb", max_length=50)
    action: str = Field(default="block", pattern="^(allow|alert|block|quarantine)$")
    severity: str = Field(default="high", pattern="^(low|medium|high|critical|informational)$")
    priority: int = Field(default=1, ge=1, le=1000)
    is_enabled: bool = True
    detection_criteria: dict[str, Any] | None = None
    exceptions: dict[str, Any] | None = None


class DlpPolicyUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=150)
    description: str | None = Field(default=None, max_length=2000)
    action: str | None = Field(default=None, pattern="^(allow|alert|block|quarantine)$")
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical|informational)$")
    is_enabled: bool | None = None
    destination_type: str | None = Field(default=None, max_length=50)
    data_classification: str | None = Field(default=None, max_length=64)
    detection_criteria: dict[str, Any] | None = None


class DlpPolicySimulateRequest(BaseModel):
    sample_content: str = ""
    filename: str = "sample.txt"
    destination: str = "removable_usb"
    detection_criteria: dict[str, Any] = Field(default_factory=dict)


class DlpEventCreateRequest(BaseModel):
    endpoint_id: int | None = Field(default=None, gt=0)
    username: str | None = Field(default=None, max_length=150)
    event_type: str = Field(default="file_transfer", min_length=1, max_length=100)
    source: str | None = Field(default=None, max_length=500)
    destination: str | None = Field(default="usb", max_length=500)
    data_classification: str | None = Field(default="confidential", max_length=64)
    event_details: dict[str, Any] | None = None


class DlpAlertUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(open|investigating|resolved|new|in_review|triaged|false_positive)$")
    resolution_notes: str | None = Field(default=None, max_length=2000)
    assigned_to: str | None = Field(default=None, max_length=200)


def _dlp_base_url() -> str:
    return (os.getenv("DLP_SERVICE_URL") or get_settings().dlp_service_url).strip().rstrip("/")


def _dlp_bridge_credentials() -> tuple[str, str]:
    settings = get_settings()
    email = (os.getenv("DLP_BRIDGE_EMAIL") or settings.dlp_bridge_email).strip()
    password = os.getenv("DLP_BRIDGE_PASSWORD") or settings.dlp_bridge_password
    return email, password


def _invalidate_token() -> None:
    global _cached_token, _cached_token_expiry
    with _session_lock:
        _cached_token = None
        _cached_token_expiry = 0.0


def _get_dlp_token(force_refresh: bool = False) -> str:
    global _cached_token, _cached_token_expiry
    now = time.monotonic()
    with _session_lock:
        if not force_refresh and _cached_token and now < _cached_token_expiry:
            return _cached_token

        base_url = _dlp_base_url()
        bridge_email, bridge_password = _dlp_bridge_credentials()
        if not base_url:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="DLP_SERVICE_URL is not configured.",
            )

        try:
            resp = _http_session.post(
                f"{base_url}/auth/login",
                json={
                    "email": bridge_email,
                    "password": bridge_password,
                },
                timeout=4,
            )
        except requests.RequestException as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"ZPlus DLP sidecar is unreachable at {base_url}: {exc}",
            ) from exc

        if resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"DLP sidecar authentication failed ({resp.status_code}): {resp.text[:200]}",
            )

        data = resp.json()
        token = str(data.get("access_token") or "")
        expires_in = int(data.get("expires_in") or 1800)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="DLP sidecar did not return an access token.",
            )
        _cached_token = token
        _cached_token_expiry = now + max(60, expires_in - 60)
        return token


def _dlp_request(
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> Any:
    base_url = _dlp_base_url()
    if not base_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="DLP_SERVICE_URL is not configured.",
        )

    for attempt in range(2):
        token = _get_dlp_token(force_refresh=(attempt == 1))
        try:
            resp = _http_session.request(
                method,
                f"{base_url}{path}",
                headers={"Authorization": f"Bearer {token}"},
                json=json_body,
                params=params,
                timeout=timeout,
            )
        except requests.RequestException as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"ZPlus DLP sidecar request failed: {exc}",
            ) from exc

        if resp.status_code == 401 and attempt == 0:
            _invalidate_token()
            continue

        if resp.status_code >= 400:
            detail_msg = resp.text[:300]
            try:
                err_json = resp.json()
                detail_msg = str(err_json.get("detail") or detail_msg)
            except ValueError:
                pass
            raise HTTPException(
                status_code=resp.status_code if resp.status_code < 500 else status.HTTP_502_BAD_GATEWAY,
                detail=detail_msg,
            )

        if resp.status_code == 204 or not resp.content:
            return {}
        return resp.json()

    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="DLP sidecar authentication retry exhausted.",
    )


def _severity_from_dlp(raw: str | None, risk_score: int = 0) -> str:
    val = str(raw or "").strip().lower()
    if val in {"critical", "high", "medium", "low"}:
        return val
    if val == "informational":
        return "info"
    if risk_score >= 75:
        return "critical"
    if risk_score >= 50:
        return "high"
    if risk_score >= 30:
        return "medium"
    return "low"


def _action_from_dlp_decision(decision: str | None) -> str:
    val = str(decision or "").strip().lower()
    if val in {"blocked", "block", "quarantined", "quarantine"}:
        return "blocked"
    if val in {"alerted", "alert"}:
        return "monitored"
    return "allowed"


def sync_dlp_to_sentinel(db: DBWrapper, *, org_id: int) -> dict[str, Any]:
    """Pull unsynced DLP events, alerts, and incidents into SentinelWAF tables without duplication."""
    events_payload = _dlp_request("GET", "/events", params={"limit": 100, "offset": 0})
    alerts_list = _dlp_request("GET", "/alerts", params={"limit": 100, "offset": 0})
    incidents_list = _dlp_request("GET", "/incidents", params={"limit": 50, "offset": 0})

    dlp_events = events_payload.get("items", []) if isinstance(events_payload, dict) else []
    dlp_alerts = alerts_list if isinstance(alerts_list, list) else []
    dlp_incidents = incidents_list if isinstance(incidents_list, list) else []

    forwarded_events = 0
    forwarded_alerts = 0
    forwarded_incidents = 0

    for ev in reversed(dlp_events):
        dlp_id = int(ev["id"])
        existing = db.fetchone(
            "SELECT id FROM dlp_sync_items WHERE org_id = ? AND item_type = 'event' AND dlp_item_id = ?",
            (org_id, dlp_id),
        )
        if existing:
            continue

        decision = str(ev.get("policy_decision") or "allowed").lower()
        risk_score = int(ev.get("risk_score") or 0)
        action_taken = _action_from_dlp_decision(decision)
        risk_level = _severity_from_dlp(None, risk_score)
        is_violation = decision in {"blocked", "block", "alerted", "alert", "quarantined", "quarantine"}

        hostname = str(ev.get("hostname") or "endpoint")
        username = str(ev.get("username") or "unknown")
        destination = str(ev.get("destination") or "unknown")
        classification = str(ev.get("data_classification") or "unclassified")
        matched_rule = str(ev.get("matched_rule_id") or f"DLP-{str(ev.get('event_type') or 'EVENT').upper()}")
        attack_type = (
            f"DLP Policy Violation ({classification})"
            if is_violation
            else "None"
        )
        snippet = (
            f"user={username} host={hostname} src={ev.get('source') or '-'} "
            f"dest={destination} decision={decision} reason={ev.get('decision_reason') or '-'}"
        )

        sentinel_ev_id = record_security_event(
            db,
            org_id=org_id,
            website_id=None,
            website_domain=hostname,
            source_ip=hostname,
            destination_ip=destination,
            protocol="DLP",
            direction="outbound",
            method="DLP",
            endpoint=str(ev.get("source") or f"/{ev.get('event_type', 'dlp')}"),
            attack_type=attack_type,
            risk_level=risk_level,
            risk_score=float(risk_score),
            ml_anomaly_score=round(min(1.0, risk_score / 100.0), 2),
            matched_rule=matched_rule,
            action_taken=action_taken,
            false_positive_mitigated=False,
            raw_snippet=snippet,
            detection_status="DLP Violation" if is_violation else "DLP Telemetry",
            enforcement_status="Blocked" if action_taken == "blocked" else ("Alert Generated" if is_violation else "Logged"),
            event_category="Data Loss Prevention",
            source_component="ZPlus DLP",
            application=str(ev.get("event_type") or "DLP Agent"),
            confidence=round(min(0.99, max(0.5, risk_score / 100.0)), 2) if is_violation else 0.25,
            evidence={
                "dlp_event_id": dlp_id,
                "hostname": hostname,
                "username": username,
                "destination": destination,
                "data_classification": classification,
                "matched_policy_name": ev.get("matched_policy_name"),
                "decision_reason": ev.get("decision_reason"),
            },
        )
        db.execute(
            """
            INSERT INTO dlp_sync_items (org_id, item_type, dlp_item_id, sentinel_event_id)
            VALUES (?, 'event', ?, ?)
            """,
            (org_id, dlp_id, sentinel_ev_id),
        )
        forwarded_events += 1

    for al in reversed(dlp_alerts):
        dlp_alert_id = int(al["id"])
        existing = db.fetchone(
            "SELECT id FROM dlp_sync_items WHERE org_id = ? AND item_type = 'alert' AND dlp_item_id = ?",
            (org_id, dlp_alert_id),
        )
        if existing:
            continue

        sev = _severity_from_dlp(al.get("severity"), int(al.get("risk_score") or 0)).upper()
        if sev not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            sev = "MEDIUM"
        title = f"[DLP] {al.get('title') or 'Policy Alert'}"
        message = (
            f"Endpoint: {al.get('hostname') or 'unknown'} | User: {al.get('username') or 'unknown'} | "
            f"Policy: {al.get('matched_policy_name') or 'DLP Rule'} | "
            f"{al.get('description') or ''}"
        ).strip()

        emit_notification(
            db,
            org_id=org_id,
            trigger_type="high_severity_event",
            dedup_key=f"dlp-alert-{org_id}-{dlp_alert_id}",
            title=title[:140],
            message=message[:450],
            severity=sev,
        )

        sentinel_inc_id: int | None = None
        if sev in {"HIGH", "CRITICAL"}:
            inc_code = f"DLP-ALT-{dlp_alert_id:04d}"
            host_name = str(al.get("hostname") or "endpoint")
            user_name = str(al.get("username") or "unknown")
            sentinel_inc_id = db.insert_returning_id(
                """
                INSERT INTO security_incidents (
                    org_id, incident_code, title, category, severity, confidence,
                    status, source_ip, target_host, correlation_reason,
                    event_count, evidence_json
                ) VALUES (?, ?, ?, 'Data Loss Prevention', ?, ?, 'New', ?, ?, ?, 1, ?)
                """,
                (
                    org_id,
                    inc_code,
                    title[:180],
                    sev,
                    round(min(0.99, max(0.6, float(al.get("risk_score") or 70) / 100.0)), 2),
                    user_name,
                    host_name,
                    str(al.get("description") or f"High/Critical DLP alert raised by {al.get('matched_policy_name') or 'policy engine'}."),
                    json.dumps({"dlp_alert_id": dlp_alert_id, "policy": al.get("matched_policy_name")}),
                ),
            )
            forwarded_incidents += 1

        db.execute(
            """
            INSERT INTO dlp_sync_items (org_id, item_type, dlp_item_id, sentinel_incident_id)
            VALUES (?, 'alert', ?, ?)
            """,
            (org_id, dlp_alert_id, sentinel_inc_id),
        )
        forwarded_alerts += 1

    for inc in reversed(dlp_incidents):
        dlp_inc_id = int(inc["id"])
        existing = db.fetchone(
            "SELECT id FROM dlp_sync_items WHERE org_id = ? AND item_type = 'incident' AND dlp_item_id = ?",
            (org_id, dlp_inc_id),
        )
        if existing:
            continue

        prio = str(inc.get("priority") or "").lower()
        sev = "CRITICAL" if "p1" in prio or "critical" in prio else ("HIGH" if "p2" in prio or "high" in prio else "MEDIUM")
        endpoints = inc.get("affected_endpoints") or []
        users = inc.get("affected_users") or []
        status_map = {
            "open": "New",
            "investigating": "Under Investigation",
            "contained": "Contained",
            "remediated": "Resolved",
            "resolved": "Resolved",
            "closed": "Closed",
        }
        sentinel_status = status_map.get(str(inc.get("status") or "open").lower(), "New")
        sentinel_inc_id = db.insert_returning_id(
            """
            INSERT INTO security_incidents (
                org_id, incident_code, title, category, severity, confidence,
                status, source_ip, target_host, correlation_reason,
                event_count, evidence_json
            ) VALUES (?, ?, ?, 'Data Loss Prevention', ?, 0.9, ?, ?, ?, ?, ?, ?)
            """,
            (
                org_id,
                f"DLP-INC-{dlp_inc_id:04d}",
                f"[DLP] {inc.get('title') or 'DLP Incident'}"[:180],
                sev,
                sentinel_status,
                str(users[0]) if users else "dlp-user",
                str(endpoints[0]) if endpoints else "dlp-endpoint",
                str(inc.get("description") or "Forwarded from ZPlus DLP incident case."),
                max(1, len(inc.get("linked_event_ids") or [])),
                json.dumps({"dlp_incident_id": dlp_inc_id, "owner": inc.get("owner")}),
            ),
        )
        db.execute(
            """
            INSERT INTO dlp_sync_items (org_id, item_type, dlp_item_id, sentinel_incident_id)
            VALUES (?, 'incident', ?, ?)
            """,
            (org_id, dlp_inc_id, sentinel_inc_id),
        )
        forwarded_incidents += 1

    return {
        "forwarded_events": forwarded_events,
        "forwarded_alerts": forwarded_alerts,
        "forwarded_incidents": forwarded_incidents,
        "synced_at": datetime.now(timezone.utc).isoformat(),
    }


def _auto_sync_loop() -> None:
    interval = max(10, int(os.getenv("SENTINEL_DLP_SYNC_INTERVAL", "30")))
    while not _bg_stop.wait(interval):
        try:
            with get_db() as db:
                orgs = db.fetchall("SELECT id FROM organizations ORDER BY id ASC")
                for org in orgs:
                    sync_dlp_to_sentinel(db, org_id=int(org["id"]))
        except Exception:
            # Sidecar may not be started in minimal deployments; fail silently in background loop.
            pass


def start_background_dlp_sync() -> None:
    global _bg_thread
    if os.getenv("SENTINEL_DLP_AUTO_SYNC", "1") != "1":
        return
    if _bg_thread is not None and _bg_thread.is_alive():
        return
    _bg_stop.clear()
    _bg_thread = threading.Thread(target=_auto_sync_loop, name="sentinel-dlp-sync", daemon=True)
    _bg_thread.start()


def stop_background_dlp_sync() -> None:
    global _bg_thread
    _bg_stop.set()
    if _bg_thread is not None and _bg_thread.is_alive():
        _bg_thread.join(timeout=2.0)
    _bg_thread = None


@router.get("/status")
def dlp_status(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return DLP sidecar health and SentinelWAF sync summary."""
    base_url = _dlp_base_url()
    connected = False
    sidecar_health: dict[str, Any] = {}
    error = ""

    if not base_url:
        error = "DLP_SERVICE_URL is not configured."
    else:
        try:
            resp = _http_session.get(f"{base_url}/health", timeout=2.5)
            if resp.status_code == 200:
                sidecar_health = resp.json()
                connected = True
            else:
                error = f"DLP sidecar returned HTTP {resp.status_code}"
        except requests.RequestException as exc:
            error = f"DLP sidecar unreachable at {base_url}: {exc}"

    with get_db() as db:
        counts = db.fetchall(
            """
            SELECT item_type, COUNT(*) AS cnt, MAX(synced_at) AS last_synced_at
            FROM dlp_sync_items
            WHERE org_id = ?
            GROUP BY item_type
            """,
            (current_user["org_id"],),
        )
    by_type = {str(r["item_type"]): int(r["cnt"]) for r in counts}
    last_synced = max((str(r["last_synced_at"]) for r in counts if r.get("last_synced_at")), default="")

    return {
        "connected": connected,
        "service_url": base_url,
        "sidecar": sidecar_health,
        "error": error,
        "sync_summary": {
            "forwarded_events": by_type.get("event", 0),
            "forwarded_alerts": by_type.get("alert", 0),
            "forwarded_incidents": by_type.get("incident", 0),
            "last_synced_at": last_synced,
        },
    }


@router.get("/overview")
def dlp_overview(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Fetch combined DLP dashboard metrics, endpoints, policies, alerts, events, and UAM rules."""
    status_info = dlp_status(current_user)
    if not status_info["connected"]:
        return {
            **status_info,
            "metrics": None,
            "endpoints": [],
            "policies": [],
            "alerts": [],
            "events": [],
            "incidents": [],
            "uam_rules": [],
        }

    try:
        metrics = _dlp_request("GET", "/dashboard/metrics")
        endpoints = _dlp_request("GET", "/endpoints")
        policies = _dlp_request("GET", "/policies")
        alerts = _dlp_request("GET", "/alerts", params={"limit": 30, "offset": 0})
        events_resp = _dlp_request("GET", "/events", params={"limit": 30, "offset": 0})
        incidents = _dlp_request("GET", "/incidents", params={"limit": 30, "offset": 0})
        uam_rules = _dlp_request("GET", "/uam/rules")
    except HTTPException as exc:
        return {
            **status_info,
            "connected": False,
            "error": str(exc.detail),
            "metrics": None,
            "endpoints": [],
            "policies": [],
            "alerts": [],
            "events": [],
            "incidents": [],
            "uam_rules": [],
        }

    return {
        **status_info,
        "metrics": metrics,
        "endpoints": endpoints if isinstance(endpoints, list) else [],
        "policies": policies if isinstance(policies, list) else [],
        "alerts": alerts if isinstance(alerts, list) else [],
        "events": events_resp.get("items", []) if isinstance(events_resp, dict) else [],
        "incidents": incidents if isinstance(incidents, list) else [],
        "uam_rules": uam_rules if isinstance(uam_rules, list) else [],
    }


@router.get("/endpoints")
def list_dlp_endpoints(current_user: dict[str, Any] = Depends(get_current_user)) -> list[dict[str, Any]]:
    _ = current_user
    data = _dlp_request("GET", "/endpoints")
    return data if isinstance(data, list) else []


@router.post("/endpoints/enroll", status_code=status.HTTP_201_CREATED)
def enroll_dlp_endpoint(
    payload: DlpEndpointEnrollRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    created = _dlp_request("POST", "/endpoints", json_body=payload.model_dump())
    with get_db() as db:
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="dlp.endpoint.enrolled",
            resource_type="dlp_endpoint",
            resource_id=str(created.get("id") or (created.get("endpoint") or {}).get("id", "")),
            details={"hostname": payload.hostname, "os": payload.operating_system},
        )
    return created


@router.get("/policies")
def list_dlp_policies(current_user: dict[str, Any] = Depends(get_current_user)) -> list[dict[str, Any]]:
    _ = current_user
    data = _dlp_request("GET", "/policies")
    return data if isinstance(data, list) else []


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_dlp_policy(
    payload: DlpPolicyCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    created = _dlp_request("POST", "/policies", json_body=payload.model_dump())
    with get_db() as db:
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="dlp.policy.created",
            resource_type="dlp_policy",
            resource_id=str(created.get("id") or (created.get("endpoint") or {}).get("id", "")),
            details={"name": payload.name, "action": payload.action, "destination_type": payload.destination_type},
        )
    return created


@router.patch("/policies/{policy_id}")
def update_dlp_policy(
    policy_id: int,
    payload: DlpPolicyUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=422, detail="Provide at least one field to update.")
    updated = _dlp_request("PATCH", f"/policies/{policy_id}", json_body=changes)
    with get_db() as db:
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="dlp.policy.updated",
            resource_type="dlp_policy",
            resource_id=str(policy_id),
            details={"changes": changes},
        )
    return updated


@router.post("/policies/simulate")
def simulate_dlp_policy(
    payload: DlpPolicySimulateRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    _ = current_user
    return _dlp_request("POST", "/policies/simulate", json_body=payload.model_dump())


@router.get("/events")
def list_dlp_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    category: str | None = Query(default=None),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    _ = current_user
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if category:
        params["category"] = category
    return _dlp_request("GET", "/events", params=params)


@router.post("/events", status_code=status.HTTP_201_CREATED)
def submit_dlp_event(
    payload: DlpEventCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_policies")),
) -> dict[str, Any]:
    created = _dlp_request("POST", "/events", json_body=payload.model_dump(exclude_none=True))
    with get_db() as db:
        sync_result = sync_dlp_to_sentinel(db, org_id=current_user["org_id"])
    return {"event": created, "sync": sync_result}


@router.get("/alerts")
def list_dlp_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    _ = current_user
    data = _dlp_request("GET", "/alerts", params={"limit": limit, "offset": offset})
    return data if isinstance(data, list) else []


@router.patch("/alerts/{alert_id}")
def update_dlp_alert(
    alert_id: int,
    payload: DlpAlertUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("investigate_incidents")),
) -> dict[str, Any]:
    updated = _dlp_request("PATCH", f"/alerts/{alert_id}", json_body=payload.model_dump(exclude_none=True))
    with get_db() as db:
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="dlp.alert.updated",
            resource_type="dlp_alert",
            resource_id=str(alert_id),
            details={"status": payload.status},
        )
    return updated


@router.get("/incidents")
def list_dlp_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    _ = current_user
    data = _dlp_request("GET", "/incidents", params={"limit": limit, "offset": offset})
    return data if isinstance(data, list) else []


@router.get("/uam-rules")
def list_dlp_uam_rules(current_user: dict[str, Any] = Depends(get_current_user)) -> list[dict[str, Any]]:
    _ = current_user
    data = _dlp_request("GET", "/uam/rules")
    return data if isinstance(data, list) else []


@router.post("/sync")
def trigger_dlp_sync(
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Manually forward all new DLP events, alerts, and incidents into SentinelWAF Unified Events & Incidents."""
    with get_db() as db:
        result = sync_dlp_to_sentinel(db, org_id=current_user["org_id"])
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="dlp.sync",
            resource_type="dlp_bridge",
            resource_id=str(current_user["org_id"]),
            details=result,
        )
    return result
