"""Celery task that runs the Generic Clear Web collector on a beat schedule."""

import structlog

from collectors.darknet_paste.dedupe import RedisDeduplicator

from .collector import ClearwebCollector
from .config import ClearwebSettings

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.clearweb.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_clearweb")
def collect_clearweb() -> int:
    """Fetch, deduplicate and publish configured clear-web seed pages."""
    settings = ClearwebSettings()
    if not settings.enabled:
        logger.info("clearweb_collect_skipped", reason="disabled")
        return 0
    collector = ClearwebCollector(settings, deduplicator=RedisDeduplicator(settings))
    count = collector.run()
    logger.info("clearweb_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_clearweb"]