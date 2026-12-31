from bankcloud.detection.rules import detect_unknown_username_brute_force
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from bankcloud.detection.rules import detect_brute_force


def create_event(account_id, occurred_at, source_ip="192.0.2.10"):
    return SimpleNamespace(
        event_type="login_failed",
        occurred_at=occurred_at,
        event_data={
            "account_id": account_id,
            "source_ip": source_ip,
        },
    )


def test_brute_force_detected_after_five_failed_attempts():
    now = datetime.now(timezone.utc)

    events = [
        create_event(
            "TEST-ACC-001",
            now - timedelta(minutes=i),
        )
        for i in range(5)
    ]

    alerts = detect_brute_force(events, now=now)

    assert len(alerts) == 1
    assert alerts[0]["event_type"] == "brute_force_detected"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["failed_attempts"] == 5


def test_no_alert_below_threshold():
    now = datetime.now(timezone.utc)

    events = [
        create_event(
            "TEST-ACC-001",
            now - timedelta(minutes=i),
        )
        for i in range(4)
    ]

    alerts = detect_brute_force(events, now=now)

    assert len(alerts) == 0


def test_no_alert_for_events_outside_time_window():
    now = datetime.now(timezone.utc)

    events = [
        create_event(
            "TEST-ACC-001",
            now - timedelta(minutes=10 + i),
        )
        for i in range(5)
    ]

    alerts = detect_brute_force(events, now=now)

    assert len(alerts) == 0
def create_unknown_user_event(occurred_at, source_ip="192.0.2.50"):
    return SimpleNamespace(
        event_type="login_failed",
        occurred_at=occurred_at,
        event_data={
            "account_id": None,
            "source_ip": source_ip,
        },
    )


def test_unknown_username_brute_force_detected_by_source_ip():
    now = datetime.now(timezone.utc)

    events = [
        create_unknown_user_event(
            now - timedelta(seconds=i * 10)
        )
        for i in range(5)
    ]

    alerts = detect_unknown_username_brute_force(
        events,
        now=now,
    )

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "BRUTE_FORCE_002"
    assert alerts[0]["failed_attempts"] == 5
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["source_ips"] == ["192.0.2.50"]


def test_unknown_username_attempts_below_threshold_do_not_alert():
    now = datetime.now(timezone.utc)

    events = [
        create_unknown_user_event(
            now - timedelta(seconds=i * 10)
        )
        for i in range(4)
    ]

    alerts = detect_unknown_username_brute_force(
        events,
        now=now,
    )

    assert len(alerts) == 0
