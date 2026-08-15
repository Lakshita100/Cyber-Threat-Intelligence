"""Tests for the source registry persistence layer."""

from datetime import datetime, timezone

from collectors.darknet_sources.models.registry import (
    SourceRecord,
    SourceStatus,
    SourceType,
)
from collectors.darknet_sources.registry.repository import SourceRegistry


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _make_source(source_id: str = "src-1", url: str = "http://x.onion/") -> SourceRecord:
    return SourceRecord(
        source_id=source_id,
        source_type=SourceType.PASTE,
        current_url=url,
        normalized_url=url,
        onion_address="x.onion",
        parser_type="generic_paste",
        status=SourceStatus.DISCOVERED,
        discovery_method="test",
        confidence=0.5,
        first_seen=_now(),
        created_at=_now(),
        updated_at=_now(),
    )


def test_upsert_and_get(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    source = _make_source()
    registry.upsert_source(source)

    loaded = registry.get_source("src-1")
    assert loaded is not None
    assert loaded.source_id == "src-1"
    assert loaded.current_url == "http://x.onion/"
    assert loaded.status == SourceStatus.DISCOVERED


def test_upsert_updates_existing(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source())

    updated = _make_source()
    updated = updated.model_copy(update={"status": SourceStatus.ACTIVE})
    registry.upsert_source(updated)

    loaded = registry.get_source("src-1")
    assert loaded is not None
    assert loaded.status == SourceStatus.ACTIVE


def test_list_filters_by_status(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    a = _make_source("src-a")
    b = _make_source("src-b").model_copy(
        update={"status": SourceStatus.ACTIVE}
    )
    registry.upsert_source(a)
    registry.upsert_source(b)

    assert len(registry.list_sources()) == 2
    assert len(registry.list_sources(SourceStatus.ACTIVE)) == 1
    assert len(registry.list_sources(SourceStatus.DISCOVERED)) == 1


def test_update_source_status(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source())

    updated = registry.update_source_status("src-1", SourceStatus.DEGRADED)
    assert updated is not None
    assert updated.status == SourceStatus.DEGRADED


def test_documents_and_dedup(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source())

    assert not registry.has_document("abc")
    registry.record_document(
        document_id="doc-1",
        source_id="src-1",
        source_url="http://x.onion/",
        collected_at=_now(),
        content_hash="abc",
    )
    assert registry.has_document("abc")


def test_observations(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source())

    registry.record_observation(
        source_id="src-1", success=True, status_code=200, content_hash="abc"
    )
    registry.record_observation(
        source_id="src-1", success=False, error_category="transport"
    )

    obs = registry.recent_observations("src-1")
    assert len(obs) == 2
    assert obs[0]["success"] == 0  # most recent first
    assert obs[1]["success"] == 1


def test_address_history(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source())

    registry.add_address("src-1", "http://old.onion/", status="retired")
    registry.add_address("src-1", "http://new.onion/", status="current")

    addresses = registry.list_addresses("src-1")
    assert len(addresses) == 2
