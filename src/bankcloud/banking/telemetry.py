import logging
from datetime import datetime, timezone

import httpx


logger = logging.getLogger(__name__)

MONITOR_EVENTS_URL = "http://127.0.0.1:8000/api/v1/events/"


def emit_auth_event(
    event_type: str,
    account_id: str | None,
    source_ip: str,
    description: str,
    severity: str,
) -> None:
    event_data = {
        "source_ip": source_ip,
    }

    if account_id:
        event_data["account_id"] = account_id

    payload = {
        "event_type": event_type,
        "source": "banking_auth_service",
        "severity": severity,
        "description": description,
        "event_data": event_data,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        with httpx.Client(timeout=2.0) as client:
            response = client.post(
                MONITOR_EVENTS_URL,
                json=payload,
            )
            response.raise_for_status()

    except httpx.HTTPError as exc:
        logger.warning(
            "Security telemetry delivery failed: %s",
            type(exc).__name__,
        )
