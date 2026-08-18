from datetime import datetime

from pydantic import BaseModel, Field

from app.models.events import Indicator

FORUM_SOURCE_NAME = "darknet_forum"
FORUM_SOURCE_TYPE = "darknet"


class ForumPost(BaseModel):
    """A single post extracted from a forum page."""

    record_id: str
    thread_title: str = ""
    author: str = ""
    published_at: datetime | None = None
    content: str
    post_url: str
    page_url: str
    forum_name: str = ""
    forum_url: str = ""
    indicators: list[Indicator] = Field(default_factory=list)


class ForumPage(BaseModel):
    """Structured representation of a parsed forum listing page."""

    page_url: str
    thread_title: str = ""
    posts: list[ForumPost] = Field(default_factory=list)
    next_url: str | None = None


__all__ = [
    "FORUM_SOURCE_NAME",
    "FORUM_SOURCE_TYPE",
    "ForumPage",
    "ForumPost",
]