"""Tests for source health lifecycle and migration detection."""

from datetime import datetime, timezone

from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darknet_sources.health.lifecycle import SourceHealth
from collectors.darknet_sources.migration.lifecycle import MigrationService
from collectors.darknet_sources.models.registry import (
    SourceRecord,
    SourceStatus,
    SourceType,
)
from collectors.darknet_sources.registry.repository import SourceRegistry


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _make_source(source_id: str, url: str) -> SourceRecord:
    return SourceRecord(
        source_id=source_id,
        source_type=SourceType.PASTE,
        current_url=url,
        normalized_url=url,
        onion_address=url.split("//")[1].split("/")[0],
        status=SourceStatus.ACTIVE,
        discovery_method="test",
        first_seen=_now(),
        created_at=_now(),
        updated_at=_now(),
    )


def test_health_degrades_then_offlines(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    settings = DarknetSourcesSettings(
        degrade_after_failures=2,
        offline_after_failures=4,
        migration_confidence_threshold=0.0,
    )
    health = SourceHealth(registry, settings)
    source = registry.upsert_source(_make_source("src-1", "http://a.onion/"))

    source = health.record_failure(source, error_category="transport", error_message="down")
    assert source.status == SourceStatus.ACTIVE
    source = health.record_failure(source, error_category="transport", error_message="down")
    assert source.status == SourceStatus.DEGRADED
    source = health.record_failure(source, error_category="transport", error_message="down")
    assert source.status == SourceStatus.DEGRADED
    source = health.record_failure(source, error_category="transport", error_message="down")
    assert source.status == SourceStatus.OFFLINE

    obs = registry.recent_observations("src-1")
    assert len(obs) == 4


def test_success_resets_to_active(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    settings = DarknetSourcesSettings(degrade_after_failures=1, offline_after_failures=2)
    health = SourceHealth(registry, settings)
    source = registry.upsert_source(_make_source("src-1", "http://a.onion/"))

    source = health.record_failure(source, error_category="transport", error_message="x")
    source = health.record_failure(source, error_category="transport", error_message="x")
    assert source.status == SourceStatus.OFFLINE

    source = health.record_success(source, content_hash="abc")
    assert source.status == SourceStatus.ACTIVE
    assert source.consecutive_failures == 0


def test_migration_confirm_marks_old_migrated(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    settings = DarknetSourcesSettings()
    old = registry.upsert_source(_make_source("old", "http://old.onion/"))
    registry.upsert_source(_make_source("new", "http://new.onion/"))

    service = MigrationService(registry, settings)
    candidate_id = service.record_candidate(
        old_source=old, new_url="http://new.onion/", confidence=0.9, evidence="match"
    )
    pending = service.pending()
    assert len(pending) == 1

    updated = service.confirm(candidate_id)
    assert updated.status == SourceStatus.MIGRATED
    assert len(registry.list_addresses("old")) == 1
    assert service.pending() == []


def test_migration_reject_keeps_source(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    settings = DarknetSourcesSettings()
    old = registry.upsert_source(_make_source("old", "http://old.onion/"))

    service = MigrationService(registry, settings)
    candidate_id = service.record_candidate(
        old_source=old, new_url="http://new.onion/", confidence=0.5, evidence="weak"
    )
    service.reject(candidate_id)

    assert registry.get_source("old").status == SourceStatus.ACTIVE
    assert service.pending() == []
