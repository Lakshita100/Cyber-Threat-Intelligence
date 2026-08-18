from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import redis

from app.models.events import ObservationEvent

from .config import DarknetForumSettings
from .errors import PublishError
from .models import FORUM_SOURCE_NAME, FORUM_SOURCE_TYPE, ForumPost


def build_event(
    *,
    post: ForumPost,
    content_hash: str,
    fetched_at: datetime | None = None,
) -> ObservationEvent:
    """Build a shared ``ObservationEvent`` from a normalized forum post."""
    record_payload: dict[str, Any] = {
        "record_id": post.record_id,
        "title": post.thread_title,
        "author": post.author,
        "published_at": post.published_at.isoformat() if post.published_at else None,
        "source_url": post.post_url,
        "page_url": post.page_url,
        "forum_name": post.forum_name,
        "forum_url": post.forum_url,
        "content": post.content,
    }

    return ObservationEvent(
        schema_version="1.0",
        event_id=str(uuid4()),
        source={
            "name": post.forum_name or FORUM_SOURCE_NAME,
            "type": FORUM_SOURCE_TYPE,
            "url": post.forum_url or post.page_url,
        },
        collected_at=fetched_at or datetime.now(UTC),
        record=record_payload,
        indicators=post.indicators,
        content_hash=f"sha256:{content_hash}",
        collector_version="0.1.0",
    )


class ForumPublisher:
    """Publishes normalized forum events to the shared ingestion queue."""

    def __init__(
        self,
        settings: DarknetForumSettings,
        client: redis.Redis | None = None,
    ) -> None:
        self.settings = settings
        self._client = client or redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            decode_responses=True,
            socket_connect_timeout=settings.redis_connect_timeout_seconds,
            socket_timeout=settings.redis_timeout_seconds,
        )

    def publish(self, event: ObservationEvent) -> None:
        payload = event.model_dump_json()
        try:
            self._client.rpush(self.settings.redis_queue, payload)
        except (redis.RedisError, OSError) as exc:
            raise PublishError(f"failed to publish event {event.event_id!r}") from exc


__all__ = ["ForumPublisher", "build_event"]