from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ActivityEvent, Alert, DLPPolicy


def get_event_classification(event: ActivityEvent) -> str:
    """Read the event classification using supported fields."""
    if event.data_classification and event.data_classification.strip():
        return event.data_classification.strip().lower()

    details = event.event_details or {}
    classification = details.get("classification")
    if classification is None or not str(classification).strip():
        classification = details.get("data_classification", "")

    return str(classification or "").strip().lower()


def normalize_destination(event: ActivityEvent) -> str | None:
    """Map event data to a supported policy destination type."""
    details = event.event_details or {}
    destination = str(event.destination or "").strip().lower()

    destination_aliases = {
        "usb": "usb",
        "removable_usb": "removable_usb",
        "removable media": "usb",
        "removable_media": "usb",
        "email": "email",
        "e-mail": "email",
        "cloud": "cloud_storage",
        "cloud storage": "cloud_storage",
        "cloud_storage": "cloud_storage",
        "web upload": "web_upload",
        "web_upload": "web_upload",
        "browser_upload": "browser_upload",
        "clipboard": "clipboard",
        "print": "print",
        "internal": "internal",
        "internal network": "internal",
        "external": "external",
        "external network": "external",
    }

    if destination in destination_aliases:
        return destination_aliases[destination]

    transfer_method = str(details.get("transfer_method", "")).strip().lower()
    if transfer_method in {"removable_media", "usb"}:
        return "usb"

    return None


def calculate_risk_score(event: ActivityEvent) -> int:
    """Calculate a prototype risk score from event characteristics."""
    details = event.event_details or {}
    classification = get_event_classification(event)
    destination_type = normalize_destination(event)

    score = 0
    if classification in {"confidential", "restricted", "confidential_pii", "pci_financial", "source_code"}:
        score += 30
    if destination_type in {"usb", "removable_usb"}:
        score += 25
    if destination_type in {"external", "browser_upload", "web_upload"}:
        score += 20
    if details.get("after_hours") is True:
        score += 10
    if details.get("repeated_violation") is True:
        score += 15

    return min(score, 100)


def severity_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def evaluate_event(db: Session, event: ActivityEvent) -> list[Alert]:
    """Match an event against enabled policies and create alerts."""
    classification = get_event_classification(event)
    destination_type = normalize_destination(event)
    risk_score = calculate_risk_score(event)

    if not classification or not destination_type:
        return []

    dest_candidates = {destination_type}
    if destination_type in {"usb", "removable_usb"}:
        dest_candidates.update({"usb", "removable_usb"})
    if destination_type in {"web_upload", "browser_upload"}:
        dest_candidates.update({"web_upload", "browser_upload"})

    policies = db.scalars(
        select(DLPPolicy).where(
            DLPPolicy.organization_id == event.organization_id,
            DLPPolicy.is_enabled.is_(True),
            DLPPolicy.destination_type.in_(dest_candidates),
        )
    ).all()

    matched_policies = [
        p
        for p in policies
        if p.data_classification.lower() == classification
        or any(str(c).lower() == classification for c in (p.data_classifications or []))
    ]

    created_alerts: list[Alert] = []
    for policy in matched_policies:
        existing_alert = db.scalar(
            select(Alert).where(
                Alert.organization_id == event.organization_id,
                Alert.event_id == event.id,
                Alert.policy_id == policy.id,
            )
        )
        if existing_alert is not None:
            created_alerts.append(existing_alert)
            continue

        if policy.action == "allow":
            event.policy_decision = "allowed"
            event.matched_policy_id = policy.id
            event.matched_policy_name = policy.name
            continue

        event.policy_decision = "blocked" if policy.action == "block" else "alerted"
        event.matched_policy_id = policy.id
        event.matched_policy_name = policy.name
        event.risk_score = risk_score

        alert = Alert(
            organization_id=event.organization_id,
            event_id=event.id,
            policy_id=policy.id,
            endpoint_id=event.endpoint_id,
            hostname=event.hostname,
            username=event.username,
            matched_policy_name=policy.name,
            title=f"Policy violation: {policy.name}",
            severity=severity_from_score(risk_score),
            status="open",
            risk_score=risk_score,
            description=policy.description or f"Matched policy {policy.name}",
            recommendation="Inspect event details and verify endpoint enforcement.",
        )

        db.add(alert)
        db.flush()
        event.alert_id = alert.id
        created_alerts.append(alert)

    if created_alerts or matched_policies:
        db.commit()
        for alert in created_alerts:
            db.refresh(alert)

    return created_alerts
