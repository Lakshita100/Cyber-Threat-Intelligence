from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Indicator(BaseModel):
    type: str
    value: str
    confidence: float = Field(ge=0, le=1)
    defanged: bool = True

class ObservationEvent(BaseModel):
    schema_version: str = "1.0"
    event_id: str
    source: dict[str, Any]
    collected_at: datetime
    record: dict[str, Any]
    indicators: list[Indicator] = Field(default_factory=list)
    content_hash: str
    collector_version: str = "0.1.0"
