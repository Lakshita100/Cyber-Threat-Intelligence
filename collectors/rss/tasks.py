"""Celery task that runs the RSS collector on a beat schedule."""

import structlog

from collectors.common.utils import run_collector
from collectors.darknet_paste.dedupe import RedisDeduplicator

from .collector import RssCollector
from .config import RssSettings
from .errors import CollectorError

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.rss.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_rss")
def collect_rss() -> int:
    """Fetch, deduplicate and publish articles from configured RSS feeds."""
    settings = RssSettings()
    if not settings.enabled:
        logger.info("rss_collect_skipped", reason="disabled")
        return 0
    collector = RssCollector(settings, deduplicator=RedisDeduplicator(settings))
    count = run_collector(
        collector,
        logger=logger,
        task_name=collect_rss.name,
        collector_name=collector.name,
        expected_error=CollectorError,
    )
    logger.info("rss_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_rss"]