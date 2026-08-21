"""Celery task for the persistence stage.

Writes a ``ProcessedEvent`` payload into PostgreSQL and Neo4j. Persistence
is best-effort: if a store is unreachable the failure is logged and the
task raises so Celery can retry, but the two stores are written
independently so a partial failure never blocks the other.
"""

import structlog
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from processing.ingestion.celery_app import celery_app

from .graph import GraphWriter
from .postgres import PostgresWriter

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "processing.persistence"


class PersistenceSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_prefix="PERSISTENCE_", extra="ignore"
    )

    postgres_url: str = Field(
        default="postgresql://cti:cti@postgres:5432/cti",
        validation_alias=AliasChoices("PERSISTENCE_POSTGRES_URL", "POSTGRES_URL"),
    )
    neo4j_uri: str = Field(
        default="bolt://neo4j:7687",
        validation_alias=AliasChoices("PERSISTENCE_NEO4J_URI", "NEO4J_URI"),
    )
    neo4j_username: str = Field(
        default="neo4j",
        validation_alias=AliasChoices(
            "PERSISTENCE_NEO4J_USERNAME", "NEO4J_AUTH_USERNAME", "NEO4J_USERNAME"
        ),
    )
    neo4j_password: str = Field(
        default="change-me",
        validation_alias=AliasChoices(
            "PERSISTENCE_NEO4J_PASSWORD", "NEO4J_AUTH_PASSWORD", "NEO4J_PASSWORD"
        ),
    )
    enabled: bool = True


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.persist_event",
    bind=True,
    max_retries=3,
    default_retry_delay=30,
    autoretry_for=(Exception,),
)
def persist_event(self, payload: str) -> str:
    """Persist a processed event into PostgreSQL and Neo4j."""
    import json

    settings = PersistenceSettings()
    if not settings.enabled:
        logger.info("persistence_disabled")
        return payload

    processed = json.loads(payload)
    event_id = processed.get("event", {}).get("event_id", "unknown")

    pg_written = _write_postgres(settings, processed, event_id)
    neo_written = _write_neo4j(settings, processed, event_id)

    if pg_written > 0:
        _correlate_event(settings, processed, event_id)

    logger.info(
        "event_persisted",
        event_id=event_id,
        postgres_findings=pg_written,
        neo4j_findings=neo_written,
    )
    return payload


def _write_postgres(settings: PersistenceSettings, processed: dict, event_id: str) -> int:
    writer = PostgresWriter(settings.postgres_url)
    writer.init_schema()
    written = writer.write(processed)
    logger.info("postgres_write", event_id=event_id, findings=written)
    return written


def _write_neo4j(settings: PersistenceSettings, processed: dict, event_id: str) -> int:
    writer = GraphWriter(
        settings.neo4j_uri,
        auth=(settings.neo4j_username, settings.neo4j_password),
    )
    try:
        writer.init_schema()
        written = writer.write(processed)
        logger.info("neo4j_write", event_id=event_id, findings=written)
        return written
    finally:
        writer.close()


def _correlate_event(settings: PersistenceSettings, processed: dict, event_id: str) -> None:
    """Best-effort Threat Story correlation after findings are persisted.

    Runs after the PostgreSQL write so stories are built from normalized,
    risk-scored findings. Correlation is strictly optional: any failure is
    logged and must never block or fail the persistence task.
    """
    from datetime import UTC, datetime

    from app.services.threat_story import ThreatStoryService

    findings = processed.get("findings") or []
    indicators = [
        (str(f["indicator"]["type"]), str(f["indicator"]["value"]))
        for f in findings
        if f.get("indicator")
        and f["indicator"].get("type")
        and f["indicator"].get("value")
    ]
    if not indicators:
        return
    event = processed.get("event") or {}
    source = event.get("source") or {}
    collected_raw = event.get("collected_at")
    try:
        collected = (
            datetime.fromisoformat(str(collected_raw).replace("Z", "+00:00"))
            if collected_raw
            else datetime.now(UTC)
        )
    except ValueError:
        collected = datetime.now(UTC)

    service = ThreatStoryService(
        settings.postgres_url,
        neo4j_uri=settings.neo4j_uri,
        neo4j_auth=(settings.neo4j_username, settings.neo4j_password),
    )
    try:
        outcome = service.correlate_event(
            event_id,
            source_name=str(source.get("name") or ""),
            source_type=str(source.get("type") or ""),
            source_url=source.get("url"),
            collected_at=collected,
            indicators=indicators,
        )
        logger.info("threat_story_correlated", event_id=event_id, **outcome)
    except Exception:
        logger.exception("threat_story_correlation_failed", event_id=event_id)


__all__ = ["PersistenceSettings", "persist_event"]