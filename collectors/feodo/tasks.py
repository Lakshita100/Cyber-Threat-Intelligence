"""Celery task that runs the Feodo Tracker collector on a beat schedule."""

import structlog

from collectors.common.utils import run_collector
from collectors.darknet_paste.dedupe import RedisDeduplicator

from .collector import FeodoCollector
from .config import FeodoSettings
from .errors import CollectorError

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.feodo.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_feodo")
def collect_feodo() -> int:
    """Fetch, deduplicate and publish Feodo Tracker C2 indicators."""
    settings = FeodoSettings()
    if not settings.enabled:
        logger.info("feodo_collect_skipped", reason="disabled")
        return 0
    collector = FeodoCollector(settings, deduplicator=RedisDeduplicator(settings))
    count = run_collector(
        collector,
        logger=logger,
        task_name=collect_feodo.name,
        collector_name=collector.name,
        expected_error=CollectorError,
    )
    logger.info("feodo_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_feodo"]