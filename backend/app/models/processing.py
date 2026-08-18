from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from app.models.events import Indicator, ObservationEvent


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Finding(BaseModel):
    """A risk-assessed, enriched indicator ready for persistence."""

    indicator: Indicator
    enrichment: dict[str, Any] = Field(default_factory=dict)
    risk_score: float = Field(ge=0, le=1)
    severity: str = "low"
    reason: str = ""
    created_at: datetime = Field(default_factory=_utcnow)


class ProcessedEvent(BaseModel):
    """Carries an observation through the processing pipeline stages.

    Each Celery stage transforms this payload (extraction, normalization,
    enrichment, scoring) and hands it to the next stage in the chain.
    """

    event: ObservationEvent
    findings: list[Finding] = Field(default_factory=list)
    event_risk_score: float = Field(ge=0, le=1, default=0.0)
    event_severity: str = "low"
    enrichment: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=_utcnow)

    @property
    def indicator_values(self) -> set[str]:
        return {f.indicator.value for f in self.findings}


__all__ = ["Finding", "ProcessedEvent"]