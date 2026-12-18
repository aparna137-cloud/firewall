
from datetime import datetime, timedelta, timezone
from sqlalchemy.exc import IntegrityError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models


FAILED_LOGIN_EVENT = "login_failure"
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW = timedelta(minutes=5)
FAILED_LOGIN_RISK_SCORE = 60


def _normalize_timestamp(value: datetime) -> datetime:
    """Normalize timestamps to UTC, including naive SQLite timestamps."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def find_repeated_failed_logins(
    db: Session,
    organization_id: int,
    username: str,
    as_of: datetime | None = None,
) -> list[models.ActivityEvent]:
    """Find failed-login events for one user in the inclusive five-minute window."""
    normalized_username = username.strip().casefold()
    if not normalized_username:
        return []

    end_time = _normalize_timestamp(as_of or datetime.now(timezone.utc))
    start_time = end_time - FAILED_LOGIN_WINDOW

    statement = (
        select(models.ActivityEvent)
        .where(
            models.ActivityEvent.organization_id == organization_id,
            models.ActivityEvent.event_type == FAILED_LOGIN_EVENT,
        )
        .order_by(
            models.ActivityEvent.occurred_at.asc(),
            models.ActivityEvent.id.asc(),
        )
    )

    events = db.scalars(statement).all()

    return [
        event
        for event in events
        if event.username
        and event.username.strip().casefold() == normalized_username
        and start_time
        <= _normalize_timestamp(event.occurred_at)
        <= end_time
    ]


def detect_repeated_failed_logins(
    db: Session,
    organization_id: int,
    username: str,
    as_of: datetime | None = None,
) -> models.Alert | None:
    """Create a high-severity alert for repeated failed logins."""
    normalized_username = username.strip().casefold()
    if not normalized_username:
        return None

    events = find_repeated_failed_logins(
        db=db,
        organization_id=organization_id,
        username=normalized_username,
        as_of=as_of,
    )

    if len(events) < FAILED_LOGIN_THRESHOLD:
        return None

    detection_key = f"repeated_failed_logins:{normalized_username}"

    existing_state = db.scalar(
        select(models.UAMDetectionState).where(
            models.UAMDetectionState.organization_id == organization_id,
            models.UAMDetectionState.detection_key == detection_key,
        )
    )

    if existing_state is not None:
        return None

    alert = models.Alert(
        organization_id=organization_id,
        event_id=None,
        policy_id=None,
        title=f"Repeated failed logins for user {normalized_username}",
        severity="high",
        status="open",
        risk_score=FAILED_LOGIN_RISK_SCORE,
    )

    try:
        with db.begin_nested():
            db.add(alert)
            db.flush()

            detection_state = models.UAMDetectionState(
                organization_id=organization_id,
                detection_key=detection_key,
                alert_id=alert.id,
            )
            db.add(detection_state)
            db.flush()

    except IntegrityError:
        # The savepoint rolls back only this alert/state insertion.
        existing_state = db.scalar(
            select(models.UAMDetectionState).where(
                models.UAMDetectionState.organization_id == organization_id,
                models.UAMDetectionState.detection_key == detection_key,
            )
        )

        if existing_state is not None:
            return None

        raise

    db.commit()
    db.refresh(alert)
    return alert



def evaluate_uam_rules(
    db: Session,
    event: models.ActivityEvent,
) -> list[models.Alert]:
    """Evaluate enabled generic UAM rules against a triggering event."""
    rules = db.scalars(
        select(models.UAMDetectionRule).where(
            models.UAMDetectionRule.organization_id == event.organization_id,
            models.UAMDetectionRule.event_type == event.event_type,
            models.UAMDetectionRule.is_enabled.is_(True),
        )
    ).all()

    created_alerts: list[models.Alert] = []
    event_time = _normalize_timestamp(event.occurred_at)

    for rule in rules:
        window_start = event_time - timedelta(minutes=rule.window_minutes)

        statement = (
            select(models.ActivityEvent)
            .where(
                models.ActivityEvent.organization_id == event.organization_id,
                models.ActivityEvent.event_type == rule.event_type,
            )
            .order_by(
                models.ActivityEvent.occurred_at.asc(),
                models.ActivityEvent.id.asc(),
            )
        )
        candidates = db.scalars(statement).all()
        matching_events = []

        for candidate in candidates:
            candidate_time = _normalize_timestamp(candidate.occurred_at)

            if not window_start <= candidate_time <= event_time:
                continue

            if event.username and event.username.strip():
                if (
                    not candidate.username
                    or candidate.username.strip().casefold()
                    != event.username.strip().casefold()
                ):
                    continue
            elif event.endpoint_id is not None:
                if candidate.endpoint_id != event.endpoint_id:
                    continue

            matching_events.append(candidate)

        if len(matching_events) < rule.threshold:
            continue

        if event.username and event.username.strip():
            actor_key = f"user:{event.username.strip().casefold()}"
        elif event.endpoint_id is not None:
            actor_key = f"endpoint:{event.endpoint_id}"
        else:
            actor_key = "organization"

        bucket_seconds = rule.window_minutes * 60
        bucket = int(event_time.timestamp()) // bucket_seconds
        detection_key = f"uam_rule:{rule.id}:{actor_key}:{bucket}"

        existing_state = db.scalar(
            select(models.UAMDetectionState).where(
                models.UAMDetectionState.organization_id
                == event.organization_id,
                models.UAMDetectionState.detection_key == detection_key,
            )
        )
        if existing_state is not None:
            continue

        alert = models.Alert(
            organization_id=event.organization_id,
            event_id=event.id,
            policy_id=None,
            title=f"UAM rule triggered: {rule.name}",
            severity=rule.severity,
            status="open",
            risk_score=rule.risk_score,
        )

        try:
            with db.begin_nested():
                db.add(alert)
                db.flush()

                db.add(
                    models.UAMDetectionState(
                        organization_id=event.organization_id,
                        detection_key=detection_key,
                        alert_id=alert.id,
                    )
                )
                db.flush()

        except IntegrityError:
            # The savepoint preserves the caller's outer transaction.
            existing_state = db.scalar(
                select(models.UAMDetectionState).where(
                    models.UAMDetectionState.organization_id
                    == event.organization_id,
                    models.UAMDetectionState.detection_key == detection_key,
                )
            )
            if existing_state is not None:
                continue
            raise

        db.commit()
        db.refresh(alert)
        created_alerts.append(alert)

    return created_alerts