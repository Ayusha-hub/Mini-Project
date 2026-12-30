from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from bankcloud.database.session import get_db
from bankcloud.database.models import SecurityEvent
from bankcloud.api.schemas import SecurityEventCreate, SecurityEventResponse
from bankcloud.database.models import SecurityAlert
from bankcloud.api.schemas import SecurityAlertResponse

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

        return db_event

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to store security event.",
        )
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
