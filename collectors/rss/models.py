from datetime import datetime

from pydantic import BaseModel, Field

from app.models.events import Indicator

RSS_SOURCE_NAME = "rss"
RSS_SOURCE_TYPE = "rss"


class ArticleRecord(BaseModel):
    """Structured data extracted from a single RSS/Atom entry."""

    record_id: str
    title: str = ""
    description: str = ""
    source_url: str
    feed_url: str = ""
    source_name: str = ""
    author: str = ""
    published_at: datetime | None = None
    content: str = ""
    indicators: list[Indicator] = Field(default_factory=list)


__all__ = ["RSS_SOURCE_NAME", "RSS_SOURCE_TYPE", "ArticleRecord"]