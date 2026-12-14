"""Evidence-Based Event Correlation & Enterprise Incident Management (Phases 2, 7, 14)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.core.rbac import record_audit_log
from app.db.database import DBWrapper, get_db
from app.modules.auth import get_current_user, require_permission
from app.modules.notifications import emit_notification


router = APIRouter(prefix="/api/incidents", tags=["Incident Management"])

VALID_STATUSES = (
    "New",
    "Under Investigation",
    "Escalated",
    "Contained",
    "Resolved",
    "Closed",
    "False Positive",
)
_SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_LOCAL_IPS = frozenset({"", "127.0.0.1", "::1", "0.0.0.0", "localhost"})


class CorrelateRequest(BaseModel):
    window_minutes: int = Field(default=30, ge=5, le=1440)


class IncidentUpdateRequest(BaseModel):
    status: str | None = Field(
        default=None,
        pattern="^(New|Under Investigation|Escalated|Contained|Resolved|Closed|False Positive)$",
    )
    assigned_to: str | None = Field(default=None, max_length=150)
    resolution_summary: str | None = Field(default=None, max_length=1000)
    false_positive_reason: str | None = Field(default=None, max_length=500)


class IncidentNoteCreateRequest(BaseModel):
    content: str = Field(..., min_length=2, max_length=1500)


def _parse_ts(raw: Any) -> datetime:
    if not raw:
        return datetime.now(timezone.utc)
    s = str(raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
        s = s.replace(" ", "T") + "Z"
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return datetime.now(timezone.utc)


def _incident_plain_english(inc: dict[str, Any]) -> dict[str, str]:
    cat = str(inc.get("category") or "Security Incident")
    src = str(inc.get("source_ip") or "unknown source")
    tgt = str(inc.get("target_host") or "monitored target")
    count = int(inc.get("event_count") or 1)
    sev = str(inc.get("severity") or "MEDIUM")
    status = str(inc.get("status") or "New")
    reason = str(inc.get("correlation_reason") or "")

    return {
        "what_happened": (
            f"SentinelWAF grouped {count} related {cat} event(s) involving source {src} targeting {tgt}."
        ),
        "which_system_affected": f"{tgt} (source address: {src}).",
        "why_detected": reason or f"Multiple correlated rule/rate triggers occurred inside the evidence window ({sev} severity).",
        "what_firewall_did": (
            "Enforced WAF/proxy blocking on supported inline traffic and raised investigation alerts where applicable."
            if sev in ("CRITICAL", "HIGH")
            else "Recorded correlated suspicious activity and alerted the security administrator."
        ),
        "what_admin_should_do": (
            "Review correlated timeline and evidence. Keep IP blocked or escalate if persistent; mark False Positive with reason if authorized."
            if status not in ("Resolved", "Closed", "False Positive")
            else f"Incident status is '{status}'. Review resolution notes for closure verification."
        ),
    }


def correlate_events_for_org(db: DBWrapper, *, org_id: int, window_minutes: int = 30) -> dict[str, Any]:
    """
    Group strictly related unlinked security events into evidence-backed incidents.
    Rules:
    - Never group 'None' / normal traffic or single isolated routine events.
    - Group only when >=2 events share (source_ip, target_host) within window_minutes,
      OR share non-local source_ip across distinct threat phases (e.g. socket probe + WAF payload)
      within window_minutes.
    """
    candidates = db.fetchall(
        """
        SELECT * FROM security_events
        WHERE org_id = ? AND (incident_id IS NULL OR incident_id = 0)
          AND attack_type != 'None'
          AND matched_rule != 'WEB-CONTROL'
        ORDER BY id ASC
        """,
        (org_id,),
    )
    if not candidates:
        return {"created_incidents": 0, "linked_events": 0}

    window = timedelta(minutes=window_minutes)
    clusters: list[list[dict[str, Any]]] = []
    # Pair/cluster candidates strictly by evidence
    for ev in candidates:
        ev_ts = _parse_ts(ev.get("created_at"))
        ev_src = str(ev.get("source_ip") or "").strip()
        ev_tgt = str(ev.get("destination_ip") or ev.get("website_domain") or "").strip()
        ev_rule = str(ev.get("matched_rule") or "")
        is_local = ev_src in _LOCAL_IPS

        matched_cluster = None
        for cl in reversed(clusters):
            anchor = cl[-1]
            a_ts = _parse_ts(anchor.get("created_at"))
            if abs((ev_ts - a_ts).total_seconds()) > window.total_seconds():
                continue
            a_src = str(anchor.get("source_ip") or "").strip()
            a_tgt = str(anchor.get("destination_ip") or anchor.get("website_domain") or "").strip()
            a_rule = str(anchor.get("matched_rule") or "")
            if ev_src != a_src:
                continue
            # Localhost source (proxy outbound) must match the same target host & same threat family
            if is_local and ev_tgt != a_tgt:
                continue
            same_target = bool(ev_tgt and ev_tgt == a_tgt)
            multi_stage = (a_rule.startswith("SYS-") and not ev_rule.startswith("SYS-")) or (
                not a_rule.startswith("SYS-") and ev_rule.startswith("SYS-")
            )
            if same_target or (not is_local and multi_stage):
                matched_cluster = cl
                break

        if matched_cluster is not None:
            matched_cluster.append(ev)
        else:
            clusters.append([ev])

    created = 0
    linked = 0
    for cl in clusters:
        # Require >=2 correlated events (or single CRITICAL confirmed WAF RCE/SQLi exploit)
        top_sev = max((str(e.get("risk_level") or "low").upper() for e in cl), key=lambda s: _SEV_RANK.get(s, 0))
        top_score = max(float(e.get("risk_score") or 0) for e in cl)
        is_single_critical = len(cl) == 1 and top_sev == "CRITICAL" and cl[0].get("action_taken") == "blocked"
        if len(cl) < 2 and not is_single_critical:
            continue

        src = str(cl[0].get("source_ip") or "")
        targets = sorted({str(e.get("destination_ip") or e.get("website_domain") or "") for e in cl if (e.get("destination_ip") or e.get("website_domain"))})
        target_host = targets[0] if targets else "monitored-host"
        attack_types = list(dict.fromkeys(str(e.get("attack_type") or "Security Event") for e in cl))
        rules = sorted({str(e.get("matched_rule") or "") for e in cl if e.get("matched_rule")})
        first_seen = str(cl[0].get("created_at") or "")
        last_seen = str(cl[-1].get("created_at") or "")

        if len(cl) == 1:
            reason = f"High-confidence critical blocked attack ({attack_types[0]}) matched {','.join(rules) or 'WAF rule'}."
        elif len(targets) > 1 or any(r.startswith("SYS-") for r in rules):
            reason = (
                f"Source {src} triggered {len(cl)} correlated events across {len(targets) or 1} target(s) "
                f"within {window_minutes}m ({', '.join(attack_types[:3])})."
            )
        else:
            reason = (
                f"Repeated {attack_types[0]} activity from {src} against {target_host} "
                f"({len(cl)} events within {window_minutes}m, rules: {', '.join(rules) or 'threshold'})."
            )

        # Check if an open incident already exists for this source & target within window
        cutoff_str = (_parse_ts(last_seen) - window).strftime("%Y-%m-%d %H:%M:%S")
        existing_inc = db.fetchone(
            """
            SELECT * FROM security_incidents
            WHERE org_id = ? AND source_ip = ? AND target_host = ?
              AND status IN ('New', 'Under Investigation', 'Escalated')
              AND last_seen >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (org_id, src, target_host, cutoff_str),
        )

        confidence = round(min(0.99, max(0.55, top_score / 100.0)), 2)
        if existing_inc:
            inc_id = int(existing_inc["id"])
            new_count = int(existing_inc["event_count"]) + len(cl)
            new_sev = max([str(existing_inc["severity"]).upper(), top_sev], key=lambda s: _SEV_RANK.get(s, 0))
            db.execute(
                """
                UPDATE security_incidents
                SET event_count = ?, severity = ?, last_seen = ?, correlation_reason = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (new_count, new_sev, last_seen, reason, inc_id),
            )
        else:
            inc_code = f"INC-{org_id}-{int(cl[0]['id']):04d}"
            title = f"{attack_types[0]} involving {src} -> {target_host}"
            inc_id = db.insert_returning_id(
                """
                INSERT INTO security_incidents (
                    org_id, incident_code, title, category, severity, confidence,
                    status, source_ip, target_host, correlation_reason,
                    event_count, first_seen, last_seen, evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, 'New', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    org_id,
                    inc_code,
                    title,
                    attack_types[0],
                    top_sev,
                    confidence,
                    src,
                    target_host,
                    reason,
                    len(cl),
                    first_seen,
                    last_seen,
                    json.dumps({"rules": rules, "targets": targets, "attack_types": attack_types}),
                ),
            )
            db.execute(
                """
                INSERT INTO incident_notes (org_id, incident_id, author_email, note_type, content)
                VALUES (?, ?, 'correlation-engine', 'correlation', ?)
                """,
                (org_id, inc_id, reason),
            )
            created += 1

            if top_sev in ("CRITICAL", "HIGH"):
                emit_notification(
                    db,
                    org_id=org_id,
                    trigger_type="incident_critical" if top_sev == "CRITICAL" else "high_severity_event",
                    dedup_key=f"inc:{inc_id}:{top_sev}",
                    title=f"{top_sev} Incident {inc_code}: {attack_types[0]}",
                    message=reason,
                    severity=top_sev,
                )

        for ev in cl:
            db.execute("UPDATE security_events SET incident_id = ? WHERE id = ?", (inc_id, ev["id"]))
            linked += 1

    return {"created_incidents": created, "linked_events": linked}


@router.get("")
def list_incidents(
    status_filter: str = Query(default="all", alias="status"),
    severity: str = Query(default="all"),
    search: str = Query(default=""),
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    """Return correlated security incidents scoped to the organization."""
    org_id = current_user["org_id"]
    with get_db() as db:
        correlate_events_for_org(db, org_id=org_id, window_minutes=30)
        clauses = ["org_id = ?"]
        params: list[Any] = [org_id]
        if status_filter != "all":
            clauses.append("status = ?")
            params.append(status_filter)
        if severity != "all":
            clauses.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if search.strip():
            q = f"%{search.strip().lower()}%"
            clauses.append("(LOWER(title) LIKE ? OR LOWER(source_ip) LIKE ? OR LOWER(target_host) LIKE ? OR LOWER(incident_code) LIKE ?)")
            params.extend([q, q, q, q])
        rows = db.fetchall(
            f"SELECT * FROM security_incidents WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT 200",
            tuple(params),
        )
    for r in rows:
        try:
            r["evidence"] = json.loads(r.get("evidence_json") or "{}")
        except Exception:
            r["evidence"] = {}
        r["plain_english"] = _incident_plain_english(r)
    return {"incidents": rows}


@router.post("/correlate")
def trigger_correlation(
    payload: CorrelateRequest,
    current_user: dict[str, Any] = Depends(require_permission("investigate_incidents")),
) -> dict[str, Any]:
    """Run evidence-based event correlation with a configurable time window."""
    with get_db() as db:
        result = correlate_events_for_org(db, org_id=current_user["org_id"], window_minutes=payload.window_minutes)
    return result


@router.get("/{incident_id}")
def get_incident_detail(
    incident_id: int,
    current_user: dict[str, Any] = Depends(require_permission("view_events")),
) -> dict[str, Any]:
    org_id = current_user["org_id"]
    with get_db() as db:
        inc = db.fetchone(
            "SELECT * FROM security_incidents WHERE id = ? AND org_id = ?",
            (incident_id, org_id),
        )
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        events = db.fetchall(
            """
            SELECT id, source_ip, destination_ip, source_port, destination_port, protocol,
                   direction, attack_type, risk_level, risk_score, matched_rule, action_taken,
                   detection_status, enforcement_status, sanitized_snippet, created_at
            FROM security_events
            WHERE org_id = ? AND incident_id = ?
            ORDER BY id ASC
            """,
            (org_id, incident_id),
        )
        notes = db.fetchall(
            "SELECT * FROM incident_notes WHERE org_id = ? AND incident_id = ? ORDER BY id ASC",
            (org_id, incident_id),
        )
    try:
        inc["evidence"] = json.loads(inc.get("evidence_json") or "{}")
    except Exception:
        inc["evidence"] = {}
    inc["plain_english"] = _incident_plain_english(inc)
    return {"incident": inc, "related_events": events, "timeline_notes": notes}


@router.patch("/{incident_id}")
def update_incident(
    incident_id: int,
    payload: IncidentUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("investigate_incidents")),
) -> dict[str, Any]:
    org_id = current_user["org_id"]
    # Final closure / False Positive requires manage_incidents (Security Admin+)
    if payload.status in ("Contained", "Resolved", "Closed", "False Positive") and (
        current_user["role"] not in ("admin", "super_admin")
        and "manage_incidents" not in current_user.get("permissions", [])
    ):
        raise HTTPException(status_code=403, detail="Only Security Administrators or Super Administrators can resolve, close, or mark False Positive.")

    if payload.status == "False Positive" and not (payload.false_positive_reason or "").strip():
        raise HTTPException(status_code=400, detail="A reason is required when marking an incident as False Positive.")

    with get_db() as db:
        inc = db.fetchone("SELECT * FROM security_incidents WHERE id = ? AND org_id = ?", (incident_id, org_id))
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")

        new_status = payload.status or inc["status"]
        new_assignee = payload.assigned_to if payload.assigned_to is not None else inc["assigned_to"]
        new_summary = payload.resolution_summary if payload.resolution_summary is not None else inc["resolution_summary"]
        new_fp = payload.false_positive_reason if payload.false_positive_reason is not None else inc["false_positive_reason"]

        db.execute(
            """
            UPDATE security_incidents
            SET status = ?, assigned_to = ?, resolution_summary = ?, false_positive_reason = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND org_id = ?
            """,
            (new_status, new_assignee, new_summary, new_fp, incident_id, org_id),
        )
        note_parts = []
        if payload.status and payload.status != inc["status"]:
            note_parts.append(f"Status changed: {inc['status']} -> {payload.status}")
        if payload.assigned_to is not None and payload.assigned_to != inc["assigned_to"]:
            note_parts.append(f"Assigned to: {payload.assigned_to or 'Unassigned'}")
        if payload.false_positive_reason:
            note_parts.append(f"False positive reason: {payload.false_positive_reason}")
        if payload.resolution_summary:
            note_parts.append(f"Resolution: {payload.resolution_summary}")

        if note_parts:
            db.execute(
                """
                INSERT INTO incident_notes (org_id, incident_id, author_email, note_type, content)
                VALUES (?, ?, ?, 'status_change', ?)
                """,
                (org_id, incident_id, current_user["email"], " | ".join(note_parts)),
            )

        record_audit_log(
            db,
            org_id=org_id,
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="incident_updated",
            resource_type="incident",
            resource_id=str(incident_id),
            details={"status": new_status, "assigned_to": new_assignee, "false_positive_reason": new_fp},
        )
        updated = db.fetchone("SELECT * FROM security_incidents WHERE id = ?", (incident_id,))
    updated["plain_english"] = _incident_plain_english(updated)  # type: ignore[arg-type]
    return {"incident": updated}


@router.post("/{incident_id}/notes", status_code=201)
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("investigate_incidents")),
) -> dict[str, Any]:
    org_id = current_user["org_id"]
    with get_db() as db:
        inc = db.fetchone("SELECT id FROM security_incidents WHERE id = ? AND org_id = ?", (incident_id, org_id))
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        nid = db.insert_returning_id(
            """
            INSERT INTO incident_notes (org_id, incident_id, author_email, note_type, content)
            VALUES (?, ?, ?, 'note', ?)
            """,
            (org_id, incident_id, current_user["email"], payload.content.strip()),
        )
        note = db.fetchone("SELECT * FROM incident_notes WHERE id = ?", (nid,))
    return {"note": note}
