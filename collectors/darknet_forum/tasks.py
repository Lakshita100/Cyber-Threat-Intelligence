import structlog

from collectors.common.utils import run_collector

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

from .collector import DarknetForumCollector
from .config import DarknetForumSettings
from .errors import CollectorError

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.darknet_forum.tasks"


@celery_app.task(name=f"{TASK_NAME_PREFIX}.collect_darknet_forum")
def collect_darknet_forum() -> int:
    """Harvest, deduplicate and publish posts from configured onion forums."""
    settings = DarknetForumSettings()
    if not settings.enabled:
        logger.info("darknet_forum_collect_skipped", reason="disabled")
        return 0
    collector = DarknetForumCollector(settings)
    count = run_collector(
        collector,
        logger=logger,
        task_name=collect_darknet_forum.name,
        collector_name=collector.name,
        expected_error=CollectorError,
    )
    logger.info("darknet_forum_collect_run", processed=count)
    return count


__all__ = ["TASK_NAME_PREFIX", "collect_darknet_forum"]