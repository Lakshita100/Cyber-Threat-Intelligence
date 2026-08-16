from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import redis

from app.models.events import ObservationEvent

from .config import DarknetPasteSettings
from .errors import PublishError
from .models import (
    PASTE_SOURCE_NAME,
    PASTE_SOURCE_TYPE,
    PasteRecord,
)


def build_event(
    *,
    paste: PasteRecord,
    content_hash: str,
    fetched_at: datetime | None = None,
) -> ObservationEvent:
    """Build a shared ``ObservationEvent`` from a normalized paste record."""
    record_payload: dict[str, Any] = {
        "record_id": paste.record_id,
        "title": paste.title,
        "author": paste.author,
        "published_at": paste.published_at.isoformat() if paste.published_at else None,
        "source_url": paste.source_url,
        "content": paste.content,
    }

    return ObservationEvent(
        schema_version="1.0",
        event_id=str(uuid4()),
        source={
            "name": PASTE_SOURCE_NAME,
            "type": PASTE_SOURCE_TYPE,
            "url": paste.source_url,
        },
        collected_at=fetched_at or datetime.now(UTC),
        record=record_payload,
        indicators=paste.indicators,
        content_hash=f"sha256:{content_hash}",
        collector_version="0.1.0",
    )


class RedisPublisher:
    """Publishes normalized events to the shared ingestion queue."""

    def __init__(self, settings: DarknetPasteSettings, client: redis.Redis | None = None) -> None:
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


__all__ = ["RedisPublisher", "build_event"]