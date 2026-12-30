from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, ConfigDict


class SecurityEventCreate(BaseModel):
    event_type: str = Field(min_length=1, max_length=100)
    source: str = Field(min_length=1, max_length=100)
    severity: str = Field(default="low", max_length=20)
    description: str = Field(min_length=1)
    event_data: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime


class SecurityEventResponse(SecurityEventCreate):
    id: int
    received_at: datetime

    model_config = ConfigDict(from_attributes=True)

class SecurityAlertResponse(BaseModel):
    id: int
    rule_id: str
    event_type: str
    account_id: str
    severity: str
    failed_attempts: int
    threshold: int
    window_minutes: int
    source_ips: list[str]
    first_seen: datetime
    last_seen: datetime
    detected_at: datetime
    fingerprint: str

    model_config = ConfigDict(from_attributes=True)
