"""Celery tasks for the resilient Darknet Paste source subsystem.

Tasks are registered on the shared ``cti`` Celery app so a single worker
runs discovery, crawling, health and migration alongside existing ingestion.
All tasks are idempotent, carry retries with backoff, and never re-enqueue
work blindly.
"""

from datetime import UTC

import structlog

from .config import DarknetSourcesSettings
from .discovery.providers import DiscoveryService
from .health.lifecycle import SourceHealth
from .models.registry import SourceRecord, SourceStatus
from .registry.repository import SourceRegistry
from .service import DarknetSourceCrawler
from .transport.tor import FakeTransport, TorTransport

try:
    from processing.ingestion.celery_app import celery_app
except ImportError:  # pragma: no cover - standalone test import
    from celery import Celery

    celery_app = Celery("cti")

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "collectors.darknet_sources.tasks"


def _settings() -> DarknetSourcesSettings:
    return DarknetSourcesSettings()


def _registry() -> SourceRegistry:
    return SourceRegistry(_settings().postgres_url)


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.discover_sources",
    bind=True,
    max_retries=3,
    default_retry_delay=60,
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=300,
)
def discover_sources(self) -> int:
    """Run enabled discovery providers and record new candidates.

    Discovery proposes candidates; when ``auto_activate_seed_sources`` is
    enabled, candidates from trusted seed providers are promoted straight to
    ACTIVE so the crawl loop can pick them up without operator action.
    """
    settings = _settings()
    registry = _registry()
    service = DiscoveryService(settings)
    candidates = service.discover()

    new_count = 0
    for candidate in candidates:
        existing = registry.get_source(candidate.candidate_id)
        if existing:
            continue
        from datetime import datetime

        status = SourceStatus.DISCOVERED
        if settings.auto_activate_seed_sources and candidate.discovery_method in (
            "configured",
            "seed_file",
        ):
            status = SourceStatus.ACTIVE

        record = SourceRecord(
            source_id=candidate.candidate_id,
            source_type=candidate.source_type_hint,
            current_url=candidate.normalized_url,
            normalized_url=candidate.normalized_url,
            parser_type=candidate.parser_type_hint,
            status=status,
            discovery_method=candidate.discovery_method,
            confidence=candidate.discovery_confidence,
            first_seen=candidate.discovered_at,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        registry.upsert_source(record)
        new_count += 1

    logger.info("sources_discovered", candidates=len(candidates), new=new_count)
    return new_count


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.crawl_source",
    bind=True,
    max_retries=3,
    default_retry_delay=30,
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=300,
)
def crawl_source(self, source_id: str) -> str:
    """Crawl one registry source through the full pipeline."""
    settings = _settings()
    registry = _registry()
    source = registry.get_source(source_id)
    if source is None:
        logger.warning("crawl_skipped", reason="unknown_source", source_id=source_id)
        return "skipped"

    if source.status in (SourceStatus.BLOCKED, SourceStatus.DISABLED):
        logger.info("crawl_skipped", reason="disabled_or_blocked", source_id=source_id)
        return "skipped"

    transport = _build_transport(settings)
    crawler = DarknetSourceCrawler(registry, settings, transport)
    document = crawler.crawl(source)
    if document is None:
        return "failed"

    logger.info(
        "crawl_success",
        source_id=source_id,
        document_id=document.document_id,
        indicator_count=len(document.indicators),
    )
    return document.document_id


def _build_transport(settings: DarknetSourcesSettings):
    """Return the Tor transport, or a fake when a flag enables offline mode."""
    if settings.tor_socks_url == "__offline__":
        return FakeTransport()
    return TorTransport(settings)


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.crawl_active_sources",
    bind=True,
    max_retries=3,
    default_retry_delay=60,
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=300,
)
def crawl_active_sources(self) -> int:
    """Dispatch a crawl for every ACTIVE source in the registry.

    Scheduled by Celery Beat; this is what keeps the pipeline fed without
    operator intervention. Each ACTIVE source is crawled on its own schedule
    by dispatching ``crawl_source``.
    """
    registry = _registry()
    active = registry.list_sources(SourceStatus.ACTIVE)
    for source in active:
        crawl_source.delay(source_id=source.source_id)

    logger.info("active_sources_crawl_dispatched", count=len(active))
    return len(active)


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.health_check_source",
    bind=True,
    max_retries=3,
    default_retry_delay=30,
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=300,
)
def health_check_source(self, source_id: str) -> str:
    """Probe a source and update its health status without publishing."""
    settings = _settings()
    registry = _registry()
    source = registry.get_source(source_id)
    if source is None:
        return "skipped"
    if source.status in (SourceStatus.BLOCKED, SourceStatus.DISABLED):
        logger.info("health_check_skipped", reason="disabled_or_blocked", source_id=source_id)
        return "skipped"
    transport = _build_transport(settings)
    health = SourceHealth(registry, settings)

    try:
        transport.fetch(source.current_url)
    except Exception as exc:  # noqa: BLE001 - transport errors come in many forms
        health.record_failure(source, error_category="transport", error_message=str(exc))
        return "failed"

    health.record_success(source)
    return "healthy"


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.health_check_active_sources",
    bind=True,
    max_retries=3,
    default_retry_delay=60,
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=300,
)
def health_check_active_sources(self) -> int:
    """Dispatch a health probe for every ACTIVE source in the registry.

    Scheduled by Celery Beat as ``darknet-health-check``. The beat entry
    cannot pass a ``source_id`` (it changes over time), so this dispatches
    one ``health_check_source`` per ACTIVE source instead.
    """
    registry = _registry()
    active = registry.list_sources(SourceStatus.ACTIVE)
    for source in active:
        health_check_source.delay(source_id=source.source_id)

    logger.info("active_sources_health_dispatched", count=len(active))
    return len(active)


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.investigate_migration",
    bind=True,
    max_retries=2,
    default_retry_delay=60,
)
def investigate_migration(self) -> int:
    """List pending migration candidates for operator review."""
    registry = _registry()
    pending = [
        (c["candidate_id"], c["old_source_id"], c["new_url"], c["confidence"])
        for c in registry.migration_candidates(status="PENDING")
    ]
    logger.info("migration_candidates_pending", count=len(pending), candidates=pending)
    return len(pending)


__all__ = [
    "TASK_NAME_PREFIX",
    "crawl_active_sources",
    "crawl_source",
    "discover_sources",
    "health_check_source",
    "investigate_migration",
]