"""Celery task that runs the AlienVault OTX collector on a beat schedule."""

import structlog

from collectors.common.utils import run_collector
from collectors.darknet_paste.dedupe import RedisDeduplicator

from .collector import OtxCollector
from .config import OtxSettings
from .errors import CollectorError

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.otx.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_otx")
def collect_otx() -> int:
    """Fetch, deduplicate and publish subscribed OTX pulses.

    Without a configured API key the run is skipped rather than failing the
    beat task.
    """
    settings = OtxSettings()
    if not settings.enabled:
        logger.info("otx_collect_skipped", reason="disabled")
        return 0
    if not settings.api_key:
        logger.info("otx_collect_skipped", reason="no_api_key")
        return 0
    collector = OtxCollector(settings, deduplicator=RedisDeduplicator(settings))
    count = run_collector(
        collector,
        logger=logger,
        task_name=collect_otx.name,
        collector_name=collector.name,
        expected_error=CollectorError,
    )
    logger.info("otx_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_otx"]