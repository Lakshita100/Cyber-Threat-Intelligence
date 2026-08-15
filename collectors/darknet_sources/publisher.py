"""Publish normalized source documents into the shared CTI pipeline.

Reuses the collector's proven ``build_event`` + ``RedisPublisher`` so every
darknet document flows through the exact same schema (ObservationEvent v1.0)
and the same queue the ingestion worker already consumes.
"""


from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_paste.models import (
    PasteRecord,
)
from collectors.darknet_paste.publisher import RedisPublisher as DarknetPastePublisher
from collectors.darknet_paste.publisher import build_event

from .config import DarknetSourcesSettings
from .errors import PublishError
from .models.document import SourceDocument


class SourceEventPublisher:
    """Publishes a source document as an ObservationEvent to ingestion."""

    def __init__(
        self,
        settings: DarknetSourcesSettings,
        publisher: DarknetPastePublisher | None = None,
    ) -> None:
        self._settings = settings
        if publisher is None:
            publisher = DarknetPastePublisher(
                DarknetPasteSettings(
                    redis_host=settings.redis_host,
                    redis_port=settings.redis_port,
                    redis_queue=settings.redis_queue,
                    redis_connect_timeout_seconds=settings.redis_connect_timeout_seconds,
                    redis_timeout_seconds=settings.redis_timeout_seconds,
                )
            )
        self._publisher = publisher

    def publish(self, document: SourceDocument) -> str:
        from app.models.events import Indicator

        record = PasteRecord(
            record_id=document.document_id,
            title=document.title,
            author=document.author,
            published_at=document.published_at,
            source_url=document.source_url,
            content=document.content_clean,
            indicators=[
                Indicator(
                    type=indicator.type,
                    value=indicator.normalized_value,
                    defanged=True,
                    confidence=indicator.confidence,
                )
                for indicator in document.indicators
            ],
        )
        event = build_event(
            paste=record,
            content_hash=document.content_hash,
            fetched_at=document.collected_at,
        )
        try:
            self._publisher.publish(event)
        except PublishError:
            raise
        except Exception as exc:
            raise PublishError(f"failed to publish event for {document.document_id!r}") from exc
        return event.event_id


__all__ = ["SourceEventPublisher"]