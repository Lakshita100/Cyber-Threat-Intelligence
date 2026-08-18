from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import redis

from app.models.events import ObservationEvent

from .config import OtxSettings
from .errors import PublishError

OTX_SOURCE_NAME = "otx"
OTX_SOURCE_TYPE = "clearweb"
OTX_PULSE_URL_TEMPLATE = "https://otx.alienvault.com/pulse/{pulse_id}"


def build_event(
    *,
    pulse: dict[str, Any],
    indicators: list,
    content_hash: str,
    collected_at: datetime | None = None,
) -> ObservationEvent:
    """Build a shared ``ObservationEvent`` from a normalized OTX pulse."""
    pulse_id = str(pulse.get("id") or "")
    record_payload: dict[str, Any] = {
        "record_id": f"otx_{pulse_id}",
        "title": str(pulse.get("name") or "untitled"),
        "author": str(pulse.get("author_name") or ""),
        "published_at": pulse.get("modified"),
        "description": str(pulse.get("description") or ""),
        "source_url": OTX_PULSE_URL_TEMPLATE.format(pulse_id=pulse_id),
        "content": str(pulse.get("description") or ""),
        "tags": pulse.get("tags") or [],
        "raw_metadata": {k: v for k, v in pulse.items() if k != "indicators"},
    }

    return ObservationEvent(
        schema_version="1.0",
        event_id=str(uuid4()),
        source={
            "name": OTX_SOURCE_NAME,
            "type": OTX_SOURCE_TYPE,
            "url": OTX_PULSE_URL_TEMPLATE.format(pulse_id=pulse_id),
        },
        collected_at=collected_at or datetime.now(UTC),
        record=record_payload,
        indicators=indicators,
        content_hash=f"sha256:{content_hash}",
        collector_version="0.1.0",
    )


class OtxPublisher:
    """Publishes normalized events to the shared ingestion queue."""

    def __init__(self, settings: OtxSettings, client: redis.Redis | None = None) -> None:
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


__all__ = ["OtxPublisher", "build_event"]