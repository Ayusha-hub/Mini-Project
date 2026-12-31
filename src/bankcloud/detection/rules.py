from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable

from bankcloud.database.models import SecurityEvent


def detect_brute_force(
    events: Iterable[SecurityEvent],
    threshold: int = 5,
    window_minutes: int = 5,
    now: datetime | None = None,
) -> list[dict]:

    current_time = now or datetime.now(timezone.utc)
    cutoff_time = current_time - timedelta(minutes=window_minutes)

    account_events = defaultdict(list)

    for event in events:
        if event.event_type != "login_failed":
            continue

        if not cutoff_time <= event.occurred_at <= current_time:
            continue

        account_id = event.event_data.get("account_id")

        if not account_id:
            continue

        account_events[account_id].append(event)

    alerts = []

    for account_id, failed_events in account_events.items():
        if len(failed_events) >= threshold:
            alerts.append({
                "rule_id": "BRUTE_FORCE_001",
                "event_type": "brute_force_detected",
                "account_id": account_id,
                "failed_attempts": len(failed_events),
                "threshold": threshold,
                "window_minutes": window_minutes,
                "severity": "high",
                "source_ips": list({
                    event.event_data.get("source_ip")
                    for event in failed_events
                    if event.event_data.get("source_ip")
                }),
                "first_seen": min(
                    event.occurred_at for event in failed_events
                ),
                "last_seen": max(
                    event.occurred_at for event in failed_events
                ),
            })

    return alerts


def detect_unknown_username_brute_force(
    events: Iterable[SecurityEvent],
    threshold: int = 5,
    window_minutes: int = 5,
    now: datetime | None = None,
) -> list[dict]:

    current_time = now or datetime.now(timezone.utc)
    cutoff_time = current_time - timedelta(minutes=window_minutes)

    ip_events = defaultdict(list)

    for event in events:
        if event.event_type != "login_failed":
            continue

        if not cutoff_time <= event.occurred_at <= current_time:
            continue

        # Missing account_id identifies an unknown username attempt
        # in the current banking authentication implementation.
        if event.event_data.get("account_id"):
            continue

        source_ip = event.event_data.get("source_ip")

        if not source_ip:
            continue

        ip_events[source_ip].append(event)

    alerts = []

    for source_ip, failed_events in ip_events.items():
        if len(failed_events) >= threshold:
            alerts.append({
                "rule_id": "BRUTE_FORCE_002",
                "event_type": "unknown_username_brute_force_detected",
                "account_id": f"UNKNOWN_USER@{source_ip}",
                "failed_attempts": len(failed_events),
                "threshold": threshold,
                "window_minutes": window_minutes,
                "severity": "high",
                "source_ips": [source_ip],
                "first_seen": min(
                    event.occurred_at for event in failed_events
                ),
                "last_seen": max(
                    event.occurred_at for event in failed_events
                ),
            })

    return alerts
