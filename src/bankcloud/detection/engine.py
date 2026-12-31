
import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from bankcloud.database.models import SecurityEvent, SecurityAlert
from bankcloud.detection.rules import (
    detect_brute_force,
    detect_unknown_username_brute_force,
)


def generate_alert_fingerprint(alert: dict) -> str:
    """
    Generate a deterministic SHA-256 fingerprint
    for a security incident.
    """
    identity = (
        f"{alert['rule_id']}:"
        f"{alert['account_id']}:"
        f"{alert['first_seen'].isoformat()}"
    )

    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def run_brute_force_detection(
    db: Session,
    threshold: int = 5,
    window_minutes: int = 5,
) -> list[dict]:

    now = datetime.now(timezone.utc)
    cutoff_time = now - timedelta(minutes=window_minutes)

    # Retrieve recent failed login events.
    events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.event_type == "login_failed",
            SecurityEvent.occurred_at >= cutoff_time,
            SecurityEvent.occurred_at <= now,
        )
        .all()
    )

    # Rule 1: Brute-force attempts against known accounts.
    detected_alerts = detect_brute_force(
        events=events,
        threshold=threshold,
        window_minutes=window_minutes,
        now=now,
    )

    # Rule 2: Unknown-username attempts grouped by source IP.
    detected_alerts.extend(
        detect_unknown_username_brute_force(
            events=events,
            threshold=threshold,
            window_minutes=window_minutes,
            now=now,
        )
    )

    persisted_alerts = []

    try:
        for alert in detected_alerts:

            fingerprint = generate_alert_fingerprint(alert)

            existing_alert = (
                db.query(SecurityAlert)
                .filter(
                    SecurityAlert.fingerprint == fingerprint
                )
                .first()
            )

            if existing_alert:

                # Update an existing incident.
                existing_alert.failed_attempts = alert["failed_attempts"]
                existing_alert.threshold = alert["threshold"]
                existing_alert.window_minutes = alert["window_minutes"]
                existing_alert.source_ips = alert["source_ips"]
                existing_alert.last_seen = alert["last_seen"]
                existing_alert.severity = alert["severity"]

                db.flush()

                persisted_alerts.append({
                    "id": existing_alert.id,
                    "fingerprint": existing_alert.fingerprint,
                    "rule_id": existing_alert.rule_id,
                    "account_id": existing_alert.account_id,
                    "failed_attempts": existing_alert.failed_attempts,
                    "severity": existing_alert.severity,
                })

            else:

                # Create a new incident.
                new_alert = SecurityAlert(
                    **alert,
                    fingerprint=fingerprint,
                )

                db.add(new_alert)
                db.flush()

                persisted_alerts.append({
                    "id": new_alert.id,
                    "fingerprint": new_alert.fingerprint,
                    "rule_id": new_alert.rule_id,
                    "account_id": new_alert.account_id,
                    "failed_attempts": new_alert.failed_attempts,
                    "severity": new_alert.severity,
                })

        db.commit()

    except Exception:
        db.rollback()
        raise

    return persisted_alerts
