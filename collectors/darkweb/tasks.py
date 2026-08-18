"""Celery task that runs the Dark Web Search collector on a beat schedule."""

import structlog

from collectors.common.utils import run_collector

from .collector import DarkwebCollector
from .config import DarkwebSettings
from .errors import CollectorError

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.darkweb.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_darkweb")
def collect_darkweb() -> int:
    """Search onion engines, scrape results and publish observation events.

    Without a configured search query the run is skipped rather than failing
    the beat task.
    """
    settings = DarkwebSettings()
    if not settings.enabled:
        logger.info("darkweb_collect_skipped", reason="disabled")
        return 0
    if not settings.search_query:
        logger.info("darkweb_collect_skipped", reason="no_search_query")
        return 0
    collector = DarkwebCollector(settings)
    count = run_collector(
        collector,
        logger=logger,
        task_name=collect_darkweb.name,
        collector_name=collector.name,
        expected_error=CollectorError,
    )
    logger.info("darkweb_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_darkweb"]