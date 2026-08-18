from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import redis

from app.models.events import ObservationEvent

from .config import RssSettings
from .errors import PublishError
from .models import RSS_SOURCE_NAME, RSS_SOURCE_TYPE, ArticleRecord


def build_event(
    *,
    record: ArticleRecord,
    content_hash: str,
    fetched_at: datetime | None = None,
) -> ObservationEvent:
    """Build a shared ``ObservationEvent`` from a normalized RSS article."""
    record_payload: dict[str, Any] = {
        "record_id": record.record_id,
        "title": record.title,
        "author": record.author,
        "published_at": record.published_at.isoformat() if record.published_at else None,
        "description": record.description,
        "source_url": record.source_url,
        "feed_url": record.feed_url,
        "feed_name": record.source_name,
        "content": record.content,
    }

    return ObservationEvent(
        schema_version="1.0",
        event_id=str(uuid4()),
        source={
            "name": record.source_name or RSS_SOURCE_NAME,
            "type": RSS_SOURCE_TYPE,
            "url": record.feed_url or record.source_url,
        },
        collected_at=fetched_at or datetime.now(UTC),
        record=record_payload,
        indicators=record.indicators,
        content_hash=f"sha256:{content_hash}",
        collector_version="0.1.0",
    )


class RssPublisher:
    """Publishes normalized events to the shared ingestion queue."""

    def __init__(self, settings: RssSettings, client: redis.Redis | None = None) -> None:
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


__all__ = ["RssPublisher", "build_event"]