from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import redis

from app.models.events import Indicator, ObservationEvent

from .config import FeodoSettings
from .errors import PublishError

FEODO_SOURCE_NAME = "feodo_tracker"
FEODO_SOURCE_TYPE = "clearweb"


def build_event(
    *,
    record: dict[str, Any],
    indicators: list[Indicator],
    content_hash: str,
    collected_at: datetime | None = None,
) -> ObservationEvent:
    """Build a shared ``ObservationEvent`` from a normalized Feodo record."""
    record_payload: dict[str, Any] = {
        "record_id": record["record_id"],
        "title": record["title"],
        "content_clean": record.get("content_clean") or "",
        "published_at": record.get("published_at"),
        "author": record.get("author") or "",
        "source_url": record.get("source_url") or "",
        "raw_metadata": record.get("raw_metadata") or {},
    }

    return ObservationEvent(
        schema_version="1.0",
        event_id=str(uuid4()),
        source={
            "name": FEODO_SOURCE_NAME,
            "type": FEODO_SOURCE_TYPE,
            "url": record.get("source_url") or "",
        },
        collected_at=collected_at or datetime.now(UTC),
        record=record_payload,
        indicators=indicators,
        content_hash=f"sha256:{content_hash}",
        collector_version="0.1.0",
    )


class FeodoPublisher:
    """Publishes normalized events to the shared ingestion queue."""

    def __init__(self, settings: FeodoSettings, client: redis.Redis | None = None) -> None:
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


__all__ = ["FeodoPublisher", "build_event"]