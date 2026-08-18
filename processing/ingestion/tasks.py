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
    """Schedule the processing pipeline for a validated event payload.

    The pipeline is chained (process -> persist) and an ``on_error`` callback
    moves the payload to a dead-letter queue if processing permanently fails,
    so a dequeued event is never silently lost.
    """
    from celery import chain

    from ..persistence.tasks import persist_event
    from .pipeline import process_event

    chain(process_event.s(payload), persist_event.s()).on_error(
        dead_letter_event.s(payload)
    ).apply_async()


@celery_app.task(name="processing.ingestion.tasks.dead_letter_event")
def dead_letter_event(payload: str, *_args) -> None:
    """Move a permanently-failed payload into the dead-letter queue.

    ``_args`` absorbs the ``(request, exc, traceback)`` arguments Celery
    appends to the error callback. Dead-lettering itself is best-effort: if
    the queue cannot be reached the failure is logged rather than raised, so
    the error handler never masks the original processing failure.
    """
    settings = IngestionSettings()
    client = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        db=settings.redis_db,
        decode_responses=True,
        socket_connect_timeout=settings.redis_connect_timeout_seconds,
        socket_timeout=settings.redis_timeout_seconds,
    )
    try:
        client.rpush(settings.dead_letter_queue, payload)
        logger.error(
            "event_dead_lettered",
            queue=settings.dead_letter_queue,
        )
    except redis.RedisError:
        logger.exception(
            "dead_letter_push_failed",
            queue=settings.dead_letter_queue,
        )
    finally:
        client.close()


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
        socket_connect_timeout=settings.redis_connect_timeout_seconds,
        socket_timeout=settings.redis_timeout_seconds,
    )

    dispatched = 0
    while payload := client.lpop(settings.source_queue):
        ingest_event.delay(payload)
        dispatched += 1

    if dispatched:
        logger.info("ingestion_queue_dispatched", count=dispatched)

    client.close()
    return dispatched
