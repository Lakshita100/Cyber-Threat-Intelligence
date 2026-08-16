from datetime import datetime

from pydantic import BaseModel, Field

from app.models.events import Indicator

CLEARWEB_SOURCE_NAME = "clearweb"
CLEARWEB_SOURCE_TYPE = "clearweb"


class WebPageRecord(BaseModel):
    """Structured data extracted from a clear-web HTML page."""

    record_id: str
    title: str = ""
    author: str = ""
    published_at: datetime | None = None
    description: str = ""
    source_url: str
    canonical_url: str = ""
    content: str
    links: list[str] = Field(default_factory=list)
    raw_content: str | None = None
    indicators: list[Indicator] = Field(default_factory=list)


__all__ = [
    "CLEARWEB_SOURCE_NAME",
    "CLEARWEB_SOURCE_TYPE",
    "WebPageRecord",
]
