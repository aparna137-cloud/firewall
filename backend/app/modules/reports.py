"""Module B (Dashboard) & E (Reports): Dashboard Overview and Daily/Weekly/Monthly Security Reports + PDF Export."""

from collections import defaultdict
import csv
from datetime import datetime, timedelta, timezone
import io
import textwrap
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
import matplotlib

matplotlib.use("Agg")
from matplotlib.backends.backend_pdf import PdfPages
import matplotlib.pyplot as plt

from app.config import get_settings
from app.core.rbac import record_audit_log
from app.db.database import get_db
from app.modules.ai_assistant import ATTACK_KNOWLEDGE
from app.modules.auth import get_current_user, require_permission
from app.modules.system_health import compute_system_health


router = APIRouter(prefix="/api", tags=["Dashboard & Security Reports"])

IST = timezone(timedelta(hours=5, minutes=30))


def _parse_ts(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    s = str(raw or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(s[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def _format_ist(raw: Any) -> str:
    dt = _parse_ts(raw).astimezone(IST)
    return dt.strftime("%d %b %Y, %I:%M %p IST")


@router.get("/dashboard/summary")
def get_dashboard_summary(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return overall security KPIs, recent alerts, and activity timeline for the Main Dashboard."""
    org_id = current_user["org_id"]
    settings = get_settings()

    with get_db() as db:
        websites = db.fetchall("SELECT * FROM websites WHERE org_id = ?", (org_id,))
        events = db.fetchall(
            """
            SELECT id, website_domain, source_ip, method, endpoint, attack_type,
                   risk_level, risk_score, ml_anomaly_score, matched_rule,
                   action_taken, false_positive_mitigated, created_at
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 500
            """,
            (org_id,),
        )
        cfg = db.fetchone("SELECT mode, ml_sensitivity FROM firewall_configs WHERE org_id = ?", (org_id,))
        pending_recs = db.fetchone(
            "SELECT COUNT(*) AS cnt FROM rule_recommendations WHERE org_id = ? AND status = 'pending'",
            (org_id,),
        )

    total_websites = len(websites)
    protected_websites = sum(1 for w in websites if w["protection_enabled"])
    blocked_requests = sum(1 for e in events if e["action_taken"] in ("blocked", "rate_limited"))
    allowed_requests = sum(1 for e in events if e["action_taken"] == "allowed")
    monitored_requests = sum(1 for e in events if e["action_taken"] == "monitored")
    total_attacks = sum(1 for e in events if e["attack_type"] != "None" or e["action_taken"] != "allowed")

    recent_alerts = [e for e in events if e["attack_type"] != "None" or e["action_taken"] != "allowed"][:8]

    by_type: dict[str, int] = defaultdict(int)
    for e in events:
        if e["attack_type"] != "None":
            by_type[str(e["attack_type"])] += 1
        elif e["action_taken"] == "rate_limited":
            by_type["Rate Limit"] += 1

    buckets: dict[str, dict[str, int]] = {}
    today = datetime.now(IST).date()
    for offset in range(6, -1, -1):
        d = (today - timedelta(days=offset)).isoformat()
        buckets[d] = {"label": d[5:], "allowed": 0, "blocked": 0, "attacks": 0}

    for e in events:
        dt = _parse_ts(e.get("created_at")).astimezone(IST).date().isoformat()
        if dt in buckets:
            if e["action_taken"] == "allowed":
                buckets[dt]["allowed"] += 1
            elif e["action_taken"] in ("blocked", "rate_limited"):
                buckets[dt]["blocked"] += 1
            if e["attack_type"] != "None" or e["action_taken"] != "allowed":
                buckets[dt]["attacks"] += 1

    return {
        "kpis": {
            "total_websites": total_websites,
            "protected_websites": protected_websites,
            "total_attacks_detected": total_attacks,
            "blocked_requests": blocked_requests,
            "allowed_requests": allowed_requests,
            "monitored_requests": monitored_requests,
            "pending_recommendations": int(pending_recs["cnt"]) if pending_recs else 0,
        },
        "firewall_mode": cfg["mode"] if cfg else "blocking",
        "deployment_mode": settings.deployment_mode,
        "recent_alerts": recent_alerts,
        "attack_breakdown": [{"type": k, "count": v} for k, v in sorted(by_type.items(), key=lambda x: -x[1])],
        "activity_series": list(buckets.values()),
    }


def _build_report_data(
    org_id: int,
    period: str,
    report_type: str = "summary",
    start_date: str = "",
    end_date: str = "",
    severity_filter: str = "all",
) -> dict[str, Any]:
    days = {"daily": 1, "weekly": 7, "monthly": 30}.get(period, 7)
    now_utc = datetime.now(timezone.utc)
    cutoff = now_utc - timedelta(days=days)
    upper_cutoff: datetime | None = None
    if start_date.strip():
        try:
            cutoff = datetime.fromisoformat(start_date.strip()).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if end_date.strip():
        try:
            upper_cutoff = datetime.fromisoformat(end_date.strip()).replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
        except ValueError:
            upper_cutoff = None

    with get_db() as db:
        events = db.fetchall(
            """
            SELECT id, website_domain, source_ip, destination_ip, protocol, direction,
                   method, endpoint, attack_type, risk_level, risk_score, matched_rule,
                   action_taken, detection_status, enforcement_status,
                   false_positive_mitigated, created_at
            FROM security_events
            WHERE org_id = ?
            ORDER BY id DESC
            LIMIT 2500
            """,
            (org_id,),
        )
        incidents = db.fetchall(
            "SELECT id, incident_code, title, category, severity, status, source_ip, target_host, event_count, first_seen, last_seen FROM security_incidents WHERE org_id = ? ORDER BY id DESC LIMIT 100",
            (org_id,),
        )
        websites = db.fetchall("SELECT id, protection_enabled FROM websites WHERE org_id = ?", (org_id,))
        cfg = db.fetchone("SELECT mode FROM firewall_configs WHERE org_id = ?", (org_id,))

    filtered = []
    for e in events:
        ts = _parse_ts(e.get("created_at"))
        if ts < cutoff:
            continue
        if upper_cutoff is not None and ts > upper_cutoff:
            continue
        if severity_filter != "all" and str(e.get("risk_level") or "").lower() != severity_filter.lower():
            continue
        if report_type == "blocked_traffic" and e.get("action_taken") not in ("blocked", "rate_limited"):
            continue
        if report_type == "suspicious_activity" and e.get("detection_status") not in ("Suspicious Activity", "Potential Attack") and e.get("action_taken") != "monitored":
            continue
        if report_type == "attack_detection" and e.get("attack_type") == "None":
            continue
        filtered.append(e)

    total_requests = len(filtered)
    blocked = [e for e in filtered if e["action_taken"] in ("blocked", "rate_limited")]
    allowed = [e for e in filtered if e["action_taken"] == "allowed"]
    monitored = [e for e in filtered if e["action_taken"] == "monitored"]
    confirmed_attacks = [
        e
        for e in filtered
        if e.get("attack_type") != "None"
        and (e.get("detection_status") == "Confirmed Attack" or e.get("action_taken") == "blocked")
        and e.get("matched_rule") != "WEB-CONTROL"
    ]
    suspicious_events = [
        e
        for e in filtered
        if e.get("detection_status") in ("Suspicious Activity", "Potential Attack", "Blocked Policy Connection")
        or e.get("action_taken") == "monitored"
    ]
    fp_mitigated = sum(1 for e in filtered if e["false_positive_mitigated"])

    attack_counts: dict[str, int] = defaultdict(int)
    ip_counts: dict[str, int] = defaultdict(int)
    site_counts: dict[str, int] = defaultdict(int)
    proto_counts: dict[str, int] = defaultdict(int)
    risk_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for e in filtered:
        rk = str(e.get("risk_level", "low")).lower()
        if rk in risk_counts:
            risk_counts[rk] = risk_counts.get(rk, 0) + 1
        proto_counts[str(e.get("protocol") or "HTTP").upper()] += 1
        if e["attack_type"] != "None" or e["action_taken"] != "allowed":
            atype = e["attack_type"] if e["attack_type"] != "None" else "Rate Limit"
            attack_counts[str(atype)] += 1
            ip_counts[str(e["source_ip"])] += 1
            site_counts[str(e["website_domain"] or "unknown")] += 1

    timeline_buckets: dict[str, dict[str, Any]] = {}
    if period == "daily":
        now_ist = datetime.now(IST)
        for h in range(23, -1, -1):
            slot = (now_ist - timedelta(hours=h)).strftime("%I %p")
            timeline_buckets[slot] = {"label": slot, "blocked": 0, "allowed": 0}
        for e in filtered:
            slot = _parse_ts(e.get("created_at")).astimezone(IST).strftime("%I %p")
            if slot in timeline_buckets:
                if e["action_taken"] in ("blocked", "rate_limited"):
                    timeline_buckets[slot]["blocked"] += 1
                else:
                    timeline_buckets[slot]["allowed"] += 1
    else:
        today_ist = datetime.now(IST).date()
        for offset in range(days - 1, -1, -1):
            d = (today_ist - timedelta(days=offset)).isoformat()
            timeline_buckets[d] = {"label": d[5:], "blocked": 0, "allowed": 0}
        for e in filtered:
            d = _parse_ts(e.get("created_at")).astimezone(IST).date().isoformat()
            if d in timeline_buckets:
                if e["action_taken"] in ("blocked", "rate_limited"):
                    timeline_buckets[d]["blocked"] += 1
                else:
                    timeline_buckets[d]["allowed"] += 1

    health_snapshot = compute_system_health(org_id) if report_type == "firewall_health" else None

    return {
        "period": period,
        "report_type": report_type,
        "window_days": days,
        "generated_at": datetime.now(IST).isoformat(),
        "generated_at_ist": datetime.now(IST).strftime("%d %b %Y, %I:%M %p IST"),
        "firewall_mode": cfg["mode"] if cfg else "blocking",
        "total_websites": len(websites),
        "protected_websites": sum(1 for w in websites if w["protection_enabled"]),
        "summary": {
            "total_requests": total_requests,
            "confirmed_attacks": len(confirmed_attacks),
            "suspicious_events": len(suspicious_events),
            "blocked_requests": len(blocked),
            "allowed_requests": len(allowed),
            "monitored_requests": len(monitored),
            "false_positives_mitigated": fp_mitigated,
            "block_rate_percent": round((len(blocked) / total_requests) * 100, 1) if total_requests else 0.0,
        },
        "attack_statistics": [
            {"attack_type": k, "count": v}
            for k, v in sorted(attack_counts.items(), key=lambda x: -x[1])
        ],
        "protocol_statistics": [
            {"protocol": k, "count": v}
            for k, v in sorted(proto_counts.items(), key=lambda x: -x[1])
        ],
        "top_attacker_ips": [
            {"source_ip": k, "count": v}
            for k, v in sorted(ip_counts.items(), key=lambda x: -x[1])[:10]
        ],
        "affected_websites": [
            {"website_domain": k, "count": v}
            for k, v in sorted(site_counts.items(), key=lambda x: -x[1])
        ],
        "risk_distribution": risk_counts,
        "timeline": list(timeline_buckets.values()),
        "blocked_traffic": blocked[:100],
        "filtered_events": filtered[:500],
        "important_incidents": incidents[:25],
        "health_snapshot": health_snapshot,
        "monitoring_limitations": [
            "SYN/UDP/ICMP floods, DNS tunneling, and SSH/FTP brute-force telemetry are unmonitored without raw packet capture (Npcap/scapy) or OS authentication log forwarders.",
            "Host socket telemetry observes active OS sockets passively and generates alerts without kernel-level packet dropping.",
        ],
        "recommendations": [
            "Review pending correlated incidents and escalate repeated malicious source IPs.",
            "Verify Web Control categories and custom WAF rules align with current application endpoints.",
            "Keep firewall in Blocking Mode for active HTTP/HTTPS proxy & WAF enforcement.",
        ],
        "data_origin": "Live database security_events and correlated security_incidents (no synthetic traffic generated).",
    }


def _render_report_pdf(report: dict[str, Any], org_name: str) -> bytes:
    """Render a multi-page visual PDF report with charts and plain-English explanations."""
    s = report["summary"]
    period_title = report["period"].capitalize()
    top_attack = report["attack_statistics"][0]["attack_type"] if report["attack_statistics"] else "None"
    top_attack_count = report["attack_statistics"][0]["count"] if report["attack_statistics"] else 0

    if s["blocked_requests"] == 0:
        plain_english = (
            f"Over the last {report['window_days']} day(s), SentinelWAF checked {s['total_requests']} request(s) "
            f"for {org_name} across {report['protected_websites']} protected website(s). "
            f"No cyberattacks were blocked during this period — all traffic looked safe and normal."
        )
    else:
        attack_kb = ATTACK_KNOWLEDGE.get(top_attack, ATTACK_KNOWLEDGE["Anomalous Traffic"])
        plain_english = (
            f"Over the last {report['window_days']} day(s), SentinelWAF inspected {s['total_requests']} total request(s) "
            f"for {org_name} in {report['firewall_mode'].upper()} mode. It safely allowed {s['allowed_requests']} legitimate "
            f"visitor request(s) and automatically stopped {s['blocked_requests']} malicious or excessive request(s) "
            f"({s['block_rate_percent']}% block rate). "
            f"The most common threat was {top_attack} ({top_attack_count} hit(s)): {attack_kb['summary']} "
            f"Recommended tip: {attack_kb['advice']}"
        )

    buf = io.BytesIO()
    with PdfPages(buf) as pdf:
        # ---- PAGE 1: Executive Summary + KPI Chart + Risk Pie + Traffic Timeline ----
        fig = plt.figure(figsize=(8.5, 11), facecolor="#ffffff")
        fig.suptitle(
            f"SentinelWAF {period_title} Security Report",
            fontsize=18,
            fontweight="bold",
            color="#1e1b4b",
            y=0.96,
        )
        fig.text(
            0.5,
            0.925,
            f"Organization: {org_name}   |   Generated: {report['generated_at_ist']}   |   Mode: {report['firewall_mode'].upper()}",
            ha="center",
            fontsize=9.5,
            color="#475569",
        )

        # Plain English summary box
        ax_text = fig.add_axes([0.07, 0.72, 0.86, 0.17])
        ax_text.axis("off")
        ax_text.add_patch(
            plt.Rectangle((0, 0), 1, 1, facecolor="#eef2ff", edgecolor="#6366f1", linewidth=1.2, transform=ax_text.transAxes)
        )
        ax_text.text(0.02, 0.84, "Executive Summary (In Simple English)", fontsize=11, fontweight="bold", color="#312e81")
        wrapped = textwrap.fill(plain_english, width=96)
        ax_text.text(0.02, 0.72, wrapped, fontsize=9.3, color="#1e293b", va="top", linespacing=1.4)

        # Chart 1: Traffic Outcome Bar Chart
        ax1 = fig.add_axes([0.08, 0.42, 0.38, 0.23])
        outcomes = ["Allowed", "Blocked", "Monitored", "FP Saved"]
        outcome_vals = [
            s["allowed_requests"],
            s["blocked_requests"],
            s["monitored_requests"],
            s["false_positives_mitigated"],
        ]
        outcome_colors = ["#10b981", "#e11d48", "#f59e0b", "#6366f1"]
        bars1 = ax1.bar(outcomes, outcome_vals, color=outcome_colors, width=0.55)
        ax1.set_title("Traffic Outcomes Summary", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)
        ax1.set_ylabel("Requests", fontsize=8.5, color="#475569")
        ax1.tick_params(axis="both", labelsize=8)
        ax1.grid(axis="y", linestyle="--", alpha=0.3)
        ax1.set_axisbelow(True)
        for b in bars1:
            h = b.get_height()
            ax1.text(b.get_x() + b.get_width() / 2, h + 0.1, f"{int(h)}", ha="center", va="bottom", fontsize=8, fontweight="bold")

        # Chart 2: Risk Level Distribution Donut / Bar
        ax2 = fig.add_axes([0.55, 0.42, 0.38, 0.23])
        risk_labels = ["Critical", "High", "Medium", "Low"]
        risk_vals = [
            report["risk_distribution"].get("critical", 0),
            report["risk_distribution"].get("high", 0),
            report["risk_distribution"].get("medium", 0),
            report["risk_distribution"].get("low", 0),
        ]
        risk_colors = ["#be123c", "#ea580c", "#d97706", "#64748b"]
        if sum(risk_vals) > 0:
            non_zero = [(lbl, val, col) for lbl, val, col in zip(risk_labels, risk_vals, risk_colors) if val > 0]
            ax2.pie(
                [v for _, v, _ in non_zero],
                labels=[f"{l} ({v})" for l, v, _ in non_zero],
                colors=[c for _, _, c in non_zero],
                autopct="%1.0f%%",
                startangle=140,
                textprops={"fontsize": 8},
                wedgeprops={"width": 0.48, "edgecolor": "white"},
            )
        else:
            ax2.text(0.5, 0.5, "No events yet", ha="center", va="center", fontsize=9, color="#64748b")
            ax2.axis("off")
        ax2.set_title("Risk Severity Breakdown", fontsize=10.5, fontweight="bold", color="#0f172a", pad=10)

        # Chart 3: Allowed vs Blocked Timeline
        ax3 = fig.add_axes([0.08, 0.10, 0.85, 0.24])
        tl = report["timeline"]
        if report["period"] == "daily" and len(tl) > 12:
            tl = tl[-12:]
        labels = [t["label"] for t in tl]
        allowed_series = [t["allowed"] for t in tl]
        blocked_series = [t["blocked"] for t in tl]
        x = list(range(len(labels)))
        ax3.bar(x, allowed_series, label="Allowed (Safe)", color="#10b981", width=0.6)
        ax3.bar(x, blocked_series, bottom=allowed_series, label="Blocked / Rate-Limited", color="#e11d48", width=0.6)
        ax3.set_title("Allowed vs Blocked Traffic Timeline (IST)", fontsize=10.5, fontweight="bold", color="#0f172a", pad=8)
        ax3.set_xticks(x)
        ax3.set_xticklabels(labels, rotation=35, ha="right", fontsize=7.5)
        ax3.tick_params(axis="y", labelsize=8)
        ax3.legend(fontsize=8, loc="upper left")
        ax3.grid(axis="y", linestyle="--", alpha=0.3)
        ax3.set_axisbelow(True)

        fig.text(0.5, 0.02, "SentinelWAF Intelligent Web Application Firewall — Page 1 of 2", ha="center", fontsize=8, color="#94a3b8")
        pdf.savefig(fig)
        plt.close(fig)

        # ---- PAGE 2: Attack Types, Top IPs, & Simple-English Event Log ----
        fig2 = plt.figure(figsize=(8.5, 11), facecolor="#ffffff")
        fig2.suptitle(
            "Threat Breakdown & Blocked Activity Details",
            fontsize=16,
            fontweight="bold",
            color="#1e1b4b",
            y=0.96,
        )

        # Chart 4: Attack Types Horizontal Bar
        ax4 = fig2.add_axes([0.20, 0.68, 0.32, 0.21])
        atk = report["attack_statistics"][:6]
        if atk:
            names = [a["attack_type"] for a in reversed(atk)]
            cnts = [a["count"] for a in reversed(atk)]
            ax4.barh(names, cnts, color="#4f46e5", height=0.55)
            ax4.tick_params(axis="both", labelsize=8)
            ax4.grid(axis="x", linestyle="--", alpha=0.3)
        else:
            ax4.text(0.5, 0.5, "No attacks recorded", ha="center", va="center", fontsize=9, color="#64748b")
            ax4.axis("off")
        ax4.set_title("Attacks by Type", fontsize=10, fontweight="bold", color="#0f172a")

        # Chart 5: Top Attacker IPs Horizontal Bar
        ax5 = fig2.add_axes([0.65, 0.68, 0.28, 0.21])
        ips = report["top_attacker_ips"][:6]
        if ips:
            ip_names = [i["source_ip"] for i in reversed(ips)]
            ip_cnts = [i["count"] for i in reversed(ips)]
            ax5.barh(ip_names, ip_cnts, color="#e11d48", height=0.55)
            ax5.tick_params(axis="both", labelsize=8)
            ax5.grid(axis="x", linestyle="--", alpha=0.3)
        else:
            ax5.text(0.5, 0.5, "No attacker IPs", ha="center", va="center", fontsize=9, color="#64748b")
            ax5.axis("off")
        ax5.set_title("Top Source IPs", fontsize=10, fontweight="bold", color="#0f172a")

        # Plain-English Attack Explanations + Recent Blocked Events
        ax_log = fig2.add_axes([0.07, 0.08, 0.86, 0.54])
        ax_log.axis("off")
        ax_log.text(0.0, 0.97, "What These Attacks Mean (Simple English Guide)", fontsize=11, fontweight="bold", color="#312e81")

        y = 0.91
        if atk:
            for item in atk[:4]:
                atype = item["attack_type"]
                kb = ATTACK_KNOWLEDGE.get(atype, ATTACK_KNOWLEDGE["Anomalous Traffic"])
                line = f"• {atype} ({item['count']}x): {kb['summary']}"
                for wrapped_line in textwrap.wrap(line, width=98):
                    ax_log.text(0.01, y, wrapped_line, fontsize=8.5, color="#1e293b")
                    y -= 0.033
                y -= 0.01
        else:
            ax_log.text(0.01, y, "• No attacks were detected in this report period.", fontsize=9, color="#334155")
            y -= 0.05

        y -= 0.02
        ax_log.text(0.0, y, "Recent Blocked / Rate-Limited Events (IST)", fontsize=11, fontweight="bold", color="#312e81")
        y -= 0.04

        blocked_rows = report["blocked_traffic"][:10]
        if blocked_rows:
            ax_log.text(0.0, y, "Time (IST)                 Attack Type          Source IP         Endpoint", fontsize=8.2, fontweight="bold", color="#475569", family="monospace")
            y -= 0.025
            for ev in blocked_rows:
                t_str = _format_ist(ev.get("created_at"))[:24].ljust(25)
                a_str = str(ev.get("attack_type") or "Rate Limit")[:19].ljust(20)
                ip_str = str(ev.get("source_ip"))[:16].ljust(17)
                ep_str = str(ev.get("endpoint"))[:30]
                ax_log.text(0.0, y, f"{t_str}  {a_str} {ip_str} {ep_str}", fontsize=7.6, color="#0f172a", family="monospace")
                y -= 0.032
                if y < 0.04:
                    break
        else:
            ax_log.text(0.01, y, "No blocked traffic recorded in this time window.", fontsize=8.8, color="#64748b")

        fig2.text(0.5, 0.02, "SentinelWAF Intelligent Web Application Firewall — Page 2 of 2", ha="center", fontsize=8, color="#94a3b8")
        pdf.savefig(fig2)
        plt.close(fig2)

    buf.seek(0)
    return buf.read()


@router.get("/reports")
def get_security_reports(
    period: str = Query(default="daily", pattern="^(daily|weekly|monthly)$"),
    report_type: str = Query(default="summary"),
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    severity: str = Query(default="all"),
    current_user: dict[str, Any] = Depends(require_permission("view_reports")),
) -> dict[str, Any]:
    """Generate enterprise security statistics, incidents, and protocol reports."""
    data = _build_report_data(
        current_user["org_id"],
        period,
        report_type=report_type,
        start_date=start_date,
        end_date=end_date,
        severity_filter=severity,
    )
    data.pop("filtered_events", None)
    return data


@router.get("/reports/csv")
def download_security_report_csv(
    period: str = Query(default="daily", pattern="^(daily|weekly|monthly)$"),
    report_type: str = Query(default="summary"),
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    severity: str = Query(default="all"),
    current_user: dict[str, Any] = Depends(require_permission("view_reports")),
) -> Response:
    """Export filtered security events report to RFC 4180 CSV."""
    report = _build_report_data(
        current_user["org_id"],
        period,
        report_type=report_type,
        start_date=start_date,
        end_date=end_date,
        severity_filter=severity,
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Event ID", "Timestamp", "Source IP", "Destination", "Protocol",
        "Direction", "Attack Type", "Severity", "Detection Status",
        "Firewall Action", "Matched Rule", "Endpoint",
    ])
    for r in report.get("filtered_events", []):
        writer.writerow([
            r["id"],
            r["created_at"],
            r["source_ip"],
            r.get("destination_ip") or r.get("website_domain") or "",
            r.get("protocol") or "HTTP",
            r.get("direction") or "inbound",
            r["attack_type"],
            str(r["risk_level"]).upper(),
            r.get("detection_status") or "",
            r.get("enforcement_status") or "",
            r["matched_rule"],
            r["endpoint"],
        ])
    with get_db() as db:
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="report_exported_csv",
            resource_type="report",
            resource_id=f"{period}:{report_type}",
            details={"period": period, "report_type": report_type, "rows": len(report.get("filtered_events", []))},
        )
    filename = f"sentinelwaf-{period}-{report_type}-report.csv"
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/reports/pdf")
def download_security_report_pdf(
    period: str = Query(default="daily", pattern="^(daily|weekly|monthly)$"),
    report_type: str = Query(default="summary"),
    start_date: str = Query(default=""),
    end_date: str = Query(default=""),
    severity: str = Query(default="all"),
    current_user: dict[str, Any] = Depends(require_permission("view_reports")),
) -> Response:
    """Generate and download a visual PDF security report with charts and plain-English explanations."""
    report = _build_report_data(
        current_user["org_id"],
        period,
        report_type=report_type,
        start_date=start_date,
        end_date=end_date,
        severity_filter=severity,
    )
    with get_db() as db:
        record_audit_log(
            db,
            org_id=current_user["org_id"],
            actor_user_id=current_user["id"],
            actor_email=current_user["email"],
            actor_role=current_user["role"],
            action="report_exported_pdf",
            resource_type="report",
            resource_id=f"{period}:{report_type}",
            details={"period": period, "report_type": report_type},
        )
    org_name = current_user.get("organization", {}).get("name", "My Organization")
    pdf_bytes = _render_report_pdf(report, org_name)
    filename = f"sentinelwaf-{period}-{report_type}-report.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
