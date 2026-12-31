import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from bankcloud.database.session import get_db
from bankcloud.database.models import SecurityEvent
from bankcloud.api.schemas import SecurityEventCreate, SecurityEventResponse
from bankcloud.detection.engine import run_brute_force_detection

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/events",
    tags=["Security Events"],
)


@router.post(
    "/",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_security_event(
    event: SecurityEventCreate,
    db: Session = Depends(get_db),
):
    try:
        db_event = SecurityEvent(
            event_type=event.event_type,
            source=event.source,
            severity=event.severity,
            description=event.description,
            event_data=event.event_data,
            occurred_at=event.occurred_at,
            received_at=datetime.now(timezone.utc),
        )

        db.add(db_event)
        db.commit()
        db.refresh(db_event)

    except Exception:
        db.rollback()
        logger.exception("Failed to store security event.")

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to store security event.",
        )

    # Run detection only after the event has been persisted.
    if event.event_type == "login_failed":
        try:
            run_brute_force_detection(
                db=db,
                threshold=5,
                window_minutes=5,
            )

        except Exception:
            # The event is already stored.
            # Detection failure must not discard the event.
            logger.exception(
                "Automatic brute-force detection failed."
            )

    return db_event


@router.get(
    "/",
    response_model=list[SecurityEventResponse],
)
def get_security_events(
    db: Session = Depends(get_db),
):
    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.received_at.desc())
        .all()
    )

    return events
