from datetime import datetime

from pydantic import BaseModel, Field, HttpUrl

from app.models.events import Indicator

PASTE_SOURCE_NAME = "darknet_paste"
PASTE_SOURCE_TYPE = "darknet"


class PasteSite(BaseModel):
    """A configured darknet paste site seed."""

    name: str
    seed_url: HttpUrl
    enabled: bool = True


class PasteRecord(BaseModel):
    """Structured paste extracted from a darknet source by the parser."""

    record_id: str
    title: str = ""
    author: str = ""
    published_at: datetime | None = None
    source_url: str
    content: str
    raw_content: str | None = None
    indicators: list[Indicator] = Field(default_factory=list)


class NormalizedPaste(BaseModel):
    """Sanitized and defanged paste ready to be published as an event."""

    record: PasteRecord
    content_hash: str
    collected_at: datetime


__all__ = [
    "PASTE_SOURCE_NAME",
    "PASTE_SOURCE_TYPE",
    "NormalizedPaste",
    "PasteRecord",
    "PasteSite",
]