
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from bankcloud.database.session import get_db
from bankcloud.database.models import SecurityAlert
from bankcloud.api.schemas import SecurityAlertResponse


router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["Security Alerts"],
)


@router.get(
    "/",
    response_model=list[SecurityAlertResponse],
)
def get_security_alerts(
    db: Session = Depends(get_db),
):
    alerts = (
        db.query(SecurityAlert)
        .order_by(SecurityAlert.detected_at.desc())
        .all()
    )

    return alerts
