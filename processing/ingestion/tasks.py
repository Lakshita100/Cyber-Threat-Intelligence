import redis
import structlog

from app.models.events import ObservationEvent

from .celery_app import celery_app
from .config import IngestionSettings

logger = structlog.get_logger(__name__)


@celery_app.task(name="processing.ingestion.tasks.ingest_event")
def ingest_event(payload: str) -> str:
    """Validate an incoming observation event and hand it to processing.

    This is the entry point of the processing layer. The event is validated
    against the shared contract and then chained into the processing
    pipeline (extraction -> normalization -> enrichment -> scoring).
    """
    event = ObservationEvent.model_validate_json(payload)
    logger.info(
        "event_ingested",
        event_id=event.event_id,
        source=event.source.get("name"),
        indicator_count=len(event.indicators),
    )
    _enqueue_pipeline(payload)
    return event.event_id


def _enqueue_pipeline(payload: str) -> None:
    """Schedule the processing pipeline for a validated event payload."""
    from celery import chain

    from ..persistence.tasks import persist_event
    from .pipeline import process_event

    chain(process_event.s(payload), persist_event.s()).apply_async()


@celery_app.task(name="processing.ingestion.tasks.dispatch_ingestion_queue")
def dispatch_ingestion_queue() -> int:
    """Move raw events from the collector queue into the Celery queue.

    Scheduled by Celery Beat. Pulls each event published by collectors
    (``RPUSH``) and hands it to ``ingest_event`` on the processing writer.
    """
    settings = IngestionSettings()
    client = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        decode_responses=True,
    )

    dispatched = 0
    while payload := client.lpop(settings.source_queue):
        ingest_event.delay(payload)
        dispatched += 1

    if dispatched:
        logger.info("ingestion_queue_dispatched", count=dispatched)

    client.close()
    return dispatched
