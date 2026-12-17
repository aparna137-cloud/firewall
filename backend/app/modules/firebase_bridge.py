"""Hybrid Firebase Firestore Real-Time Sync, Startup Auto-Connect & Firebase Auth Bridge."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import secrets
import socket
import threading
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.core.rbac import record_audit_log
from app.core.security import create_access_token, hash_password
from app.db.database import DBWrapper, ensure_org_defaults, get_db
from app.modules.auth import _serialize_user, get_current_user, require_permission
from app.modules.lan_scanner import detect_local_interfaces, list_lan_devices
from app.modules.windows_firewall import get_firewall_status

try:
    import firebase_admin
    from firebase_admin import auth as fb_auth, credentials as fb_credentials, firestore as fb_firestore
except ImportError:
    firebase_admin = None
    fb_auth = None
    fb_credentials = None
    fb_firestore = None

router = APIRouter(prefix="/api/firebase", tags=["Firebase Hybrid Bridge"])

_FIREBASE_APP_INIT_TRIED = False
_FIRESTORE_CLIENT: Any = None
_FIREBASE_LOCK = threading.Lock()
_SYNC_THREAD: threading.Thread | None = None
_SYNC_STOP = threading.Event()
_AUTO_SYNC_STATE: dict[str, Any] = {
    "auto_sync_enabled": False,
    "startup_connected": False,
    "last_sync_at": None,
    "last_error": "",
    "sync_cycles": 0,
    "last_docs_pushed": 0,
}


def _get_firebase_config() -> dict[str, Any]:
    project_id = os.getenv("FIREBASE_PROJECT_ID", "").strip()
    cred_path = (
        os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
        or os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    )
    return {
        "project_id": project_id,
        "credentials_path": cred_path,
        "sdk_installed": firebase_admin is not None,
        "configured": bool(project_id and cred_path and os.path.exists(cred_path) and firebase_admin is not None),
    }


def _get_web_sdk_config() -> dict[str, Any]:
    """Return public Firebase Web SDK parameters when provided in environment/.env."""
    project_id = os.getenv("FIREBASE_PROJECT_ID", "").strip()
    api_key = (os.getenv("FIREBASE_WEB_API_KEY", "") or os.getenv("VITE_FIREBASE_API_KEY", "")).strip()
    auth_domain = (
        os.getenv("FIREBASE_WEB_AUTH_DOMAIN", "")
        or os.getenv("VITE_FIREBASE_AUTH_DOMAIN", "")
        or (f"{project_id}.firebaseapp.com" if project_id else "")
    ).strip()
    app_id = (os.getenv("FIREBASE_WEB_APP_ID", "") or os.getenv("VITE_FIREBASE_APP_ID", "")).strip()
    storage_bucket = (
        os.getenv("FIREBASE_WEB_STORAGE_BUCKET", "")
        or os.getenv("VITE_FIREBASE_STORAGE_BUCKET", "")
        or (f"{project_id}.firebasestorage.app" if project_id else "")
    ).strip()
    messaging_sender_id = (
        os.getenv("FIREBASE_WEB_MESSAGING_SENDER_ID", "") or os.getenv("VITE_FIREBASE_MESSAGING_SENDER_ID", "")
    ).strip()
    measurement_id = (
        os.getenv("FIREBASE_WEB_MEASUREMENT_ID", "") or os.getenv("VITE_FIREBASE_MEASUREMENT_ID", "")
    ).strip()
    database_url = (
        os.getenv("FIREBASE_WEB_DATABASE_URL", "") or os.getenv("VITE_FIREBASE_DATABASE_URL", "")
    ).strip()

    configured = bool(project_id and api_key and app_id)
    return {
        "configured": configured,
        "projectId": project_id,
        "apiKey": api_key,
        "authDomain": auth_domain,
        "databaseURL": database_url,
        "storageBucket": storage_bucket,
        "messagingSenderId": messaging_sender_id,
        "appId": app_id,
        "measurementId": measurement_id,
    }


def _get_firestore_client() -> tuple[Any, str | None]:
    global _FIREBASE_APP_INIT_TRIED, _FIRESTORE_CLIENT
    cfg = _get_firebase_config()
    if not cfg["configured"]:
        return (None, "Firebase Admin SDK / credentials not configured; running in local SQLite/PostgreSQL queue mode.")

    with _FIREBASE_LOCK:
        if _FIRESTORE_CLIENT is not None:
            return _FIRESTORE_CLIENT, None
        if _FIREBASE_APP_INIT_TRIED:
            return (None, "Previous Firebase Admin initialization failed.")

        _FIREBASE_APP_INIT_TRIED = True
        try:
            if not firebase_admin._apps:
                cred = fb_credentials.Certificate(cfg["credentials_path"])
                firebase_admin.initialize_app(cred, {"projectId": cfg["project_id"]})
            _FIRESTORE_CLIENT = fb_firestore.client()
            return _FIRESTORE_CLIENT, None
        except Exception as exc:
            return None, str(exc)


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_claim_role(role: str) -> str:
    r = str(role or "viewer").strip().lower()
    if r == "admin":
        return "super_admin"
    if r in ("super_admin", "security_admin", "security_analyst", "viewer"):
        return r
    return "viewer"


def mint_firebase_custom_token(uid: str, org_id: int, role: str) -> str | None:
    """Create a Firebase Custom Token so SentinelWAF email/password logins also sign into Firestore."""
    client, _ = _get_firestore_client()
    if client is None or fb_auth is None:
        return None
    try:
        claim_role = _normalize_claim_role(role)
        raw = fb_auth.create_custom_token(uid, {"orgId": int(org_id), "role": claim_role})
        return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
    except Exception:
        return None


def build_hybrid_firestore_bundle(db: DBWrapper, org_id: int) -> dict[str, list[dict[str, Any]]]:
    """Construct exact Cloud Firestore document payloads mirroring SentinelWAF's hybrid schema + live metrics."""
    ensure_org_defaults(db, org_id)
    org_row = db.fetchone("SELECT id, name, plan FROM organizations WHERE id = ?", (org_id,))
    users = db.fetchall("SELECT id, email, role, firebase_uid FROM users WHERE org_id = ?", (org_id,))
    alerts = db.fetchall(
        "SELECT id, title, message, severity, channel, acknowledged, created_at FROM notifications WHERE org_id = ? ORDER BY id DESC LIMIT 50",
        (org_id,),
    )
    devices = list_lan_devices(db, org_id=org_id)
    incidents = db.fetchall(
        """
        SELECT id, title, category, severity, status, source_ip, target_host,
               event_count, first_seen, last_seen
        FROM security_incidents
        WHERE org_id = ?
        ORDER BY id DESC LIMIT 50
        """,
        (org_id,),
    )
    event_stats = db.fetchone(
        """
        SELECT COUNT(*) AS total_events,
               SUM(CASE WHEN action_taken = 'allowed' THEN 1 ELSE 0 END) AS allowed_events,
               SUM(CASE WHEN action_taken IN ('blocked', 'rate_limited', 'Connection Refused', 'Blocked', 'Dropped') THEN 1 ELSE 0 END) AS blocked_events,
               SUM(CASE WHEN detection_status = 'Confirmed Attack' THEN 1 ELSE 0 END) AS confirmed_attacks,
               SUM(CASE WHEN detection_status IN ('Suspicious Activity', 'Potential Attack', 'Blocked Policy Connection') THEN 1 ELSE 0 END) AS suspicious_events
        FROM security_events
        WHERE org_id = ?
        """,
        (org_id,),
    ) or {}
    recent_events = db.fetchall(
        """
        SELECT id, source_ip, destination_ip, protocol, attack_type, risk_level,
               action_taken, detection_status, created_at
        FROM security_events
        WHERE org_id = ?
        ORDER BY id DESC LIMIT 12
        """,
        (org_id,),
    )

    iface_info = detect_local_interfaces()
    fw_status = get_firewall_status()
    primary_iface = (iface_info.get("interfaces") or [{}])[0]
    raw_host = iface_info.get("local_hostname") or socket.gethostname() or f"agent-{org_id}"
    agent_id = raw_host.replace(".", "_")
    now_iso = _utc_iso()

    docs: list[dict[str, Any]] = []

    if org_row:
        docs.append(
            {
                "collection_path": "organizations",
                "document_id": str(org_id),
                "payload": {
                    "orgId": int(org_row["id"]),
                    "name": str(org_row["name"]),
                    "deploymentPlan": str(org_row.get("plan") or "self-hosted"),
                    "updatedAt": now_iso,
                },
            }
        )

    online_devices = sum(1 for d in devices if str(d.get("status") or "").lower() == "online")
    active_incidents = sum(1 for inc in incidents if str(inc.get("status") or "") not in ("Resolved", "Closed", "False Positive"))
    agent_health = "Healthy" if fw_status.get("active") or not fw_status.get("firewall_available") else "Warning"

    docs.append(
        {
            "collection_path": f"organizations/{org_id}/liveMetrics",
            "document_id": "current",
            "payload": {
                "orgId": int(org_id),
                "totalEvents": int(event_stats.get("total_events") or 0),
                "allowedEvents": int(event_stats.get("allowed_events") or 0),
                "blockedEvents": int(event_stats.get("blocked_events") or 0),
                "confirmedAttacks": int(event_stats.get("confirmed_attacks") or 0),
                "suspiciousEvents": int(event_stats.get("suspicious_events") or 0),
                "totalDevices": len(devices),
                "onlineDevices": online_devices,
                "activeIncidents": active_incidents,
                "firewallActive": bool(fw_status.get("active")),
                "healthStatus": agent_health,
                "recentEvents": [
                    {
                        "id": int(ev["id"]),
                        "sourceIp": str(ev.get("source_ip") or ""),
                        "destinationIp": str(ev.get("destination_ip") or ""),
                        "protocol": str(ev.get("protocol") or "HTTP"),
                        "attackType": str(ev.get("attack_type") or "None"),
                        "severity": str(ev.get("risk_level") or "INFO").upper(),
                        "actionTaken": str(ev.get("action_taken") or "allowed"),
                        "detectionStatus": str(ev.get("detection_status") or "Normal Traffic"),
                        "createdAt": str(ev.get("created_at") or now_iso),
                    }
                    for ev in recent_events
                ],
                "updatedAt": now_iso,
            },
        }
    )

    for u in users:
        uid = str(u.get("firebase_uid") or f"local_user_{u['id']}")
        role = _normalize_claim_role(str(u.get("role") or "viewer"))
        docs.append(
            {
                "collection_path": f"organizations/{org_id}/members",
                "document_id": uid,
                "payload": {
                    "uid": uid,
                    "email": str(u["email"]),
                    "role": role,
                    "active": True,
                    "linkedUserId": int(u["id"]),
                    "updatedAt": now_iso,
                },
            }
        )

    docs.append(
        {
            "collection_path": f"organizations/{org_id}/agents",
            "document_id": agent_id,
            "payload": {
                "agentId": agent_id,
                "hostname": str(iface_info.get("local_hostname") or socket.gethostname()),
                "osName": str(iface_info.get("os_name") or "Unknown"),
                "primaryCidr": str(primary_iface.get("cidr") or "Unavailable"),
                "firewallActive": bool(fw_status.get("active")),
                "fwProfilesCount": len(fw_status.get("profiles") or []),
                "status": agent_health,
                "lastHeartbeatAt": now_iso,
            },
        }
    )

    for al in alerts:
        docs.append(
            {
                "collection_path": f"organizations/{org_id}/alerts",
                "document_id": f"alert_{al['id']}",
                "payload": {
                    "alertId": f"alert_{al['id']}",
                    "title": str(al.get("title") or "Security Alert")[:200],
                    "message": str(al.get("message") or "")[:1000],
                    "severity": str(al.get("severity") or "MEDIUM").upper(),
                    "category": "Security Notification",
                    "sourceIp": "",
                    "actionTaken": "Alert Generated",
                    "acknowledged": bool(al.get("acknowledged")),
                    "createdAt": str(al.get("created_at") or now_iso),
                },
            }
        )

    for dev in devices:
        ip_key = str(dev["ip_address"]).replace(".", "_")
        docs.append(
            {
                "collection_path": f"organizations/{org_id}/deviceSummaries",
                "document_id": ip_key,
                "payload": {
                    "ipAddress": str(dev["ip_address"]),
                    "macAddress": str(dev.get("mac_address") or "Unknown"),
                    "hostname": str(dev.get("hostname") or "Unknown"),
                    "manufacturer": str(dev.get("manufacturer") or "Unknown"),
                    "deviceType": str(dev.get("device_type") or "Unknown"),
                    "status": str(dev.get("status") or "Offline"),
                    "allowlisted": bool(dev.get("allowlisted")),
                    "blocklisted": bool(dev.get("blocklisted")),
                    "isUnknown": bool(dev.get("is_unknown")),
                    "duplicateIpDetected": bool(dev.get("duplicate_ip_detected")),
                    "firstSeen": str(dev.get("first_seen") or now_iso),
                    "lastSeen": str(dev.get("last_seen") or now_iso),
                    "updatedAt": now_iso,
                },
            }
        )

    for inc in incidents:
        docs.append(
            {
                "collection_path": f"organizations/{org_id}/incidentSummaries",
                "document_id": f"inc_{inc['id']}",
                "payload": {
                    "incidentId": int(inc["id"]),
                    "title": str(inc.get("title") or "Incident"),
                    "category": str(inc.get("category") or "Security Event"),
                    "severity": str(inc.get("severity") or "MEDIUM"),
                    "status": str(inc.get("status") or "New"),
                    "sourceIp": str(inc.get("source_ip") or ""),
                    "targetHost": str(inc.get("target_host") or ""),
                    "eventCount": int(inc.get("event_count") or 1),
                    "firstDetected": str(inc.get("first_seen") or now_iso),
                    "lastDetected": str(inc.get("last_seen") or now_iso),
                    "updatedAt": now_iso,
                },
            }
        )

    return {"documents": docs}


def sync_hybrid_snapshot(db: DBWrapper, org_id: int, record_log: bool = True) -> dict[str, Any]:
    """Push organization summary documents to Firestore if configured, otherwise stage cleanly in firebase_sync_log."""
    bundle = build_hybrid_firestore_bundle(db, org_id=org_id)
    docs = bundle["documents"]
    client, reason = _get_firestore_client()

    synced_count = 0
    queued_count = 0
    failed_count = 0

    for item in docs:
        col_path = item["collection_path"]
        doc_id = item["document_id"]
        payload = item["payload"]
        doc_status = "queued"
        err_msg = reason or ""
        synced_at = None

        if client is not None:
            try:
                client.collection(col_path).document(doc_id).set(payload, merge=True)
                doc_status = "synced"
                err_msg = ""
                synced_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                synced_count += 1
            except Exception as exc:
                doc_status = "failed"
                err_msg = str(exc)[:300]
                failed_count += 1
        else:
            queued_count += 1

        if record_log:
            db.execute(
                """
                INSERT INTO firebase_sync_log (
                    org_id, collection_path, document_id, payload_json, status, error_message, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (org_id, col_path, doc_id, json.dumps(payload), doc_status, err_msg, synced_at),
            )

    return {
        "mode": "live" if client is not None else "local_queue",
        "total_documents": len(docs),
        "synced_count": synced_count,
        "queued_count": queued_count,
        "failed_count": failed_count,
        "note": reason or "Synced successfully to Cloud Firestore.",
    }


def _sync_all_orgs_once() -> None:
    client, reason = _get_firestore_client()
    if client is None:
        _AUTO_SYNC_STATE["startup_connected"] = False
        _AUTO_SYNC_STATE["last_error"] = reason or ""
        return

    _AUTO_SYNC_STATE["startup_connected"] = True
    pushed = 0
    try:
        with get_db() as db:
            orgs = db.fetchall("SELECT id FROM organizations ORDER BY id ASC")
            for org in orgs:
                res = sync_hybrid_snapshot(db, org_id=int(org["id"]), record_log=False)
                pushed += int(res.get("synced_count") or 0)
        _AUTO_SYNC_STATE["last_sync_at"] = _utc_iso()
        _AUTO_SYNC_STATE["last_docs_pushed"] = pushed
        _AUTO_SYNC_STATE["sync_cycles"] = int(_AUTO_SYNC_STATE.get("sync_cycles") or 0) + 1
        _AUTO_SYNC_STATE["last_error"] = ""
    except Exception as exc:
        _AUTO_SYNC_STATE["last_error"] = str(exc)[:300]


def _firebase_sync_loop(interval_seconds: float) -> None:
    # Run an immediate sync cycle on startup so Cloud Firestore has live data without manual triggers.
    _sync_all_orgs_once()
    while not _SYNC_STOP.wait(interval_seconds):
        _sync_all_orgs_once()


def start_background_firebase_sync(interval_seconds: float = 15.0) -> None:
    """Connect Firebase at application startup and keep Cloud Firestore continuously synced in real time."""
    global _SYNC_THREAD
    if os.getenv("SENTINEL_FIREBASE_AUTO_SYNC", "1") != "1":
        return

    cfg = _get_firebase_config()
    if not cfg["configured"]:
        _AUTO_SYNC_STATE["auto_sync_enabled"] = False
        _AUTO_SYNC_STATE["startup_connected"] = False
        return

    client, reason = _get_firestore_client()
    _AUTO_SYNC_STATE["auto_sync_enabled"] = True
    _AUTO_SYNC_STATE["startup_connected"] = client is not None
    if reason:
        _AUTO_SYNC_STATE["last_error"] = reason

    if _SYNC_THREAD is not None and _SYNC_THREAD.is_alive():
        return

    _SYNC_STOP.clear()
    _SYNC_THREAD = threading.Thread(
        target=_firebase_sync_loop,
        args=(interval_seconds,),
        name="sentinel-firebase-realtime-sync",
        daemon=True,
    )
    _SYNC_THREAD.start()


def stop_background_firebase_sync() -> None:
    """Stop the background real-time Firebase sync thread cleanly."""
    _SYNC_STOP.set()


class FirebaseLinkRequest(BaseModel):
    firebase_uid: str | None = Field(default=None, min_length=6, max_length=128)
    id_token: str | None = Field(default=None, min_length=20)


class FirebaseSessionRequest(BaseModel):
    id_token: str = Field(..., min_length=20)
    full_name: str | None = Field(default=None, max_length=100)
    organization_name: str | None = Field(default=None, max_length=120)


@router.get("/web-config")
def get_firebase_web_config() -> dict[str, Any]:
    """Return public Firebase Web App config so the frontend initializes Firebase Auth & Firestore automatically."""
    return _get_web_sdk_config()


@router.get("/status")
def get_firebase_bridge_status(
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Inspect Firebase Hybrid Sync configuration, startup real-time state, and sync queue stats."""
    org_id = current_user["org_id"]
    cfg = _get_firebase_config()
    web_cfg = _get_web_sdk_config()
    with get_db() as db:
        row = db.fetchone(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN status = 'synced' THEN 1 ELSE 0 END) AS synced,
                   SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END) AS queued,
                   SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed
            FROM firebase_sync_log
            WHERE org_id = ?
            """,
            (org_id,),
        )

    return {
        "architecture": "hybrid_sql_plus_firestore",
        "primary_datastore": "sqlite_or_postgresql",
        "firebase_configured": cfg["configured"],
        "web_sdk_configured": web_cfg["configured"],
        "project_id": cfg["project_id"],
        "mode": "live" if cfg["configured"] else "local_queue",
        "auto_sync": dict(_AUTO_SYNC_STATE),
        "collections": [
            "organizations/{orgId}",
            "organizations/{orgId}/liveMetrics/current",
            "organizations/{orgId}/members/{uid}",
            "organizations/{orgId}/agents/{agentId}",
            "organizations/{orgId}/alerts/{alertId}",
            "organizations/{orgId}/deviceSummaries/{ipKey}",
            "organizations/{orgId}/incidentSummaries/{incidentId}",
        ],
        "sync_stats": {
            "total": int((row or {}).get("total") or 0),
            "synced": int((row or {}).get("synced") or 0),
            "queued": int((row or {}).get("queued") or 0),
            "failed": int((row or {}).get("failed") or 0),
        },
    }


@router.post("/sync-snapshot")
def trigger_hybrid_sync_snapshot(
    current_user: dict[str, Any] = Depends(require_permission("manage_config")),
) -> dict[str, Any]:
    """Generate and sync (or locally stage) the organization's hybrid Firestore snapshot."""
    org_id = current_user["org_id"]
    with get_db() as db:
        result = sync_hybrid_snapshot(db, org_id=org_id, record_log=True)
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="firebase_hybrid_sync",
            resource_type="firebase_sync_log",
            resource_id=None,
            details=result,
        )
    return result


@router.get("/sync-log")
def list_firebase_sync_log(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return recent Firestore hybrid sync payloads staged or pushed for this organization."""
    org_id = current_user["org_id"]
    with get_db() as db:
        rows = db.fetchall(
            "SELECT * FROM firebase_sync_log WHERE org_id = ? ORDER BY id DESC LIMIT ?",
            (org_id, limit),
        )
    items = []
    for row in rows:
        try:
            payload = json.loads(row.get("payload_json") or "{}")
        except json.JSONDecodeError:
            payload = {}
        items.append(
            {
                "id": row["id"],
                "collection_path": row["collection_path"],
                "document_id": row["document_id"],
                "payload": payload,
                "status": row["status"],
                "error_message": row["error_message"],
                "synced_at": row["synced_at"],
                "created_at": row["created_at"],
            }
        )
    return {"items": items}


@router.post("/auth/session")
def exchange_firebase_session(
    payload: FirebaseSessionRequest,
    request: Request,
) -> dict[str, Any]:
    """Verify a Firebase ID token, provision/match the SentinelWAF user & org, sync claims, and issue a session JWT."""
    client, _ = _get_firestore_client()
    if client is None or fb_auth is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Firebase Authentication is not configured on this backend.",
        )

    try:
        decoded = fb_auth.verify_id_token(payload.id_token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired Firebase ID token: {exc}",
        ) from exc

    uid = str(decoded.get("uid") or "").strip()
    email = str(decoded.get("email") or "").strip().lower()
    if not uid or not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Firebase account must have a verified UID and email address.",
        )

    display_name = (payload.full_name or decoded.get("name") or email.split("@")[0]).strip()[:100]
    org_name_default = (payload.organization_name or f"{display_name} Workspace").strip()[:120]
    client_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = (request.headers.get("user-agent") or "")[:180]

    with get_db() as db:
        user = db.fetchone(
            "SELECT * FROM users WHERE firebase_uid = ? OR LOWER(email) = ?",
            (uid, email),
        )
        if not user:
            org_id = db.insert_returning_id(
                "INSERT INTO organizations (name, plan) VALUES (?, 'cloud')",
                (org_name_default,),
            )
            random_pw = hash_password(secrets.token_urlsafe(24) + "A1!")
            user_id = db.insert_returning_id(
                """
                INSERT INTO users (org_id, email, full_name, password_hash, role, firebase_uid)
                VALUES (?, ?, ?, ?, 'admin', ?)
                """,
                (org_id, email, display_name, random_pw, uid),
            )
            ensure_org_defaults(db, org_id)
            user = db.fetchone("SELECT * FROM users WHERE id = ?", (user_id,))
        else:
            if not user.get("firebase_uid"):
                db.execute("UPDATE users SET firebase_uid = ? WHERE id = ?", (uid, int(user["id"])))
                user = db.fetchone("SELECT * FROM users WHERE id = ?", (int(user["id"]),))

        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (int(user["org_id"]),))
        org_id = int(user["org_id"])
        role_raw = str(user["role"])
        claim_role = _normalize_claim_role(role_raw)

        claims_synced = False
        try:
            fb_auth.set_custom_user_claims(uid, {"orgId": org_id, "role": claim_role})
            claims_synced = True
        except Exception:
            claims_synced = False

        session_id = secrets.token_urlsafe(24)
        ttl_minutes = int(user.get("session_timeout_minutes") or 480)
        token, exp = create_access_token(
            user_id=int(user["id"]),
            org_id=org_id,
            role=role_raw,
            session_id=session_id,
            expires_minutes=ttl_minutes,
        )
        db.execute(
            """
            INSERT INTO sessions (id, user_id, ip_address, user_agent, is_revoked, expires_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (session_id, int(user["id"]), client_ip, user_agent, exp),
        )
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=int(user["id"]),
            actor_email=str(user["email"]),
            actor_role=role_raw,
            action="login_success",
            resource_type="auth",
            resource_id=session_id,
            details={"method": "firebase_auth", "firebase_uid": uid, "claims_synced": claims_synced},
            source_ip=client_ip,
        )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp,
        "firebase_uid": uid,
        "claims_synced": claims_synced,
        "user": _serialize_user(user, org),  # type: ignore[arg-type]
    }


@router.post("/auth/link")
def link_firebase_uid(
    payload: FirebaseLinkRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Bind a Firebase Auth UID (or verified ID token) to the current SentinelWAF user & set RBAC claims."""
    org_id = current_user["org_id"]
    role = _normalize_claim_role(str(current_user["role"]))
    client, _ = _get_firestore_client()

    if payload.id_token:
        if client is None or fb_auth is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Firebase Admin SDK is not configured to verify ID tokens.",
            )
        try:
            decoded = fb_auth.verify_id_token(payload.id_token)
            uid = str(decoded.get("uid") or "").strip()
        except Exception as exc:
            raise HTTPException(status_code=401, detail=f"Invalid Firebase ID token: {exc}") from exc
    elif payload.firebase_uid:
        uid = payload.firebase_uid.strip()
    else:
        raise HTTPException(status_code=422, detail="Provide id_token or firebase_uid.")

    claims_synced = False
    if client is not None and fb_auth is not None:
        try:
            fb_auth.set_custom_user_claims(uid, {"orgId": int(org_id), "role": role})
            claims_synced = True
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Failed to set Firebase custom claims: {exc}",
            ) from exc

    with get_db() as db:
        db.execute("UPDATE users SET firebase_uid = ? WHERE id = ?", (uid, current_user["id"]))
        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="link_firebase_uid",
            resource_type="user",
            resource_id=str(current_user["id"]),
            details={"firebase_uid": uid, "claims_synced": claims_synced},
        )

    return {
        "status": "linked",
        "firebase_uid": uid,
        "org_id": org_id,
        "role": role,
        "claims_synced": claims_synced,
    }
