"""Scheduled execution for the configured darknet-paste collector."""

import structlog

from collectors.common.utils import run_collector

from .collector import DarknetPasteCollector
from .config import DarknetPasteSettings
from .dedupe import RedisDeduplicator
from .errors import CollectorError

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.darknet_paste.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_darknet_paste")
def collect_darknet_paste() -> int:
    """Collect only explicitly configured paste sources through Tor."""
    settings = DarknetPasteSettings()
    if not settings.enabled or not settings.seed_urls:
        logger.info("darknet_paste_collect_skipped", reason="disabled_or_no_seed_urls")
        return 0
    collector = DarknetPasteCollector(settings, deduplicator=RedisDeduplicator(settings))
    count = run_collector(
        collector,
        logger=logger,
        task_name=collect_darknet_paste.name,
        collector_name=collector.name,
        expected_error=CollectorError,
    )
    logger.info("darknet_paste_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_darknet_paste"]
