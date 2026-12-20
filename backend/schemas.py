from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class SecurityEventCreate(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        validate_by_name=True
    )

    timestamp: str = Field(..., min_length=1)
    source: str = Field(..., min_length=1, max_length=150)
    host: str = Field(..., min_length=1, max_length=255)
    event_type: str = Field(..., min_length=1, max_length=100)
    severity: str = Field(..., min_length=1, max_length=30)
    raw_log: str = Field(..., min_length=1)

    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = Field(default=None, max_length=100)

    event_metadata: dict = Field(
        default_factory=dict,
        alias="metadata"
    )
class DetectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: int = Field(..., gt=0)
    rule_id: str = Field(..., min_length=1, max_length=100)
    title: str = Field(..., min_length=1, max_length=255)
    description: str = Field(..., min_length=1)
    severity: str = Field(..., pattern="^(low|medium|high|critical)$")
    risk_score: int = Field(..., ge=0, le=100)
    mitre_technique: str | None = Field(default=None, max_length=50)
    evidence: dict = Field(default_factory=dict)
from datetime import datetime
class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: int
    rule_id: str | None
    title: str
    description: str | None
    severity: str
    risk_score: int
    status: str
    mitre_technique: str | None
    evidence: dict
    created_at: datetime


class AlertListResponse(BaseModel):
    count: int
    limit: int
    offset: int
    alerts: list[AlertResponse]
class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal[
        "open",
        "acknowledged",
        "resolved",
        "closed",
    ]