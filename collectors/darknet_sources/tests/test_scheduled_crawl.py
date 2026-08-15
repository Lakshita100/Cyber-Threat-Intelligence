"""Tests for scheduled crawl + auto-activation task behavior."""

from datetime import datetime, timezone

from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darknet_sources.models.registry import (
    SourceRecord,
    SourceStatus,
    SourceType,
)
from collectors.darknet_sources.registry.repository import SourceRegistry
from collectors.darknet_sources.tasks import (
    crawl_active_sources,
    discover_sources,
    health_check_active_sources,
)


def _settings(auto_activate: bool, seed_urls: list[str]) -> DarknetSourcesSettings:
    return DarknetSourcesSettings(
        seed_urls=seed_urls,
        enabled_discovery_providers=["configured"],
        auto_activate_seed_sources=auto_activate,
    )


def _activate_source(registry: SourceRegistry, source_id: str, url: str) -> None:
    now = datetime.now(timezone.utc)
    registry.upsert_source(
        SourceRecord(
            source_id=source_id,
            source_type=SourceType.PASTE,
            current_url=url,
            normalized_url=url,
            onion_address=url.replace("http://", "").replace("/", ""),
            parser_type="generic_paste",
            status=SourceStatus.ACTIVE,
            discovery_method="test",
            confidence=0.5,
            first_seen=now,
            created_at=now,
            updated_at=now,
        )
    )


def test_discover_keeps_candidates_pending_by_default(monkeypatch, tmp_db: str) -> None:
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks._settings",
        lambda: _settings(auto_activate=False, seed_urls=["http://a.onion/"]),
    )
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks._registry",
        lambda: SourceRegistry(tmp_db),
    )

    discover_sources.run()

    registry = SourceRegistry(tmp_db)
    source = registry.get_source("cfg-0")
    assert source is not None
    assert source.status == SourceStatus.DISCOVERED


def test_discover_auto_activates_seed_sources(monkeypatch, tmp_db: str) -> None:
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks._settings",
        lambda: _settings(auto_activate=True, seed_urls=["http://b.onion/"]),
    )
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks._registry",
        lambda: SourceRegistry(tmp_db),
    )

    discover_sources.run()

    registry = SourceRegistry(tmp_db)
    source = registry.get_source("cfg-0")
    assert source is not None
    assert source.status == SourceStatus.ACTIVE


def test_crawl_active_sources_dispatches_only_active(monkeypatch, tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    _activate_source(registry, "active-1", "http://x.onion/")
    now = datetime.now(timezone.utc)
    registry.upsert_source(
        SourceRecord(
            source_id="disabled-1",
            source_type=SourceType.PASTE,
            current_url="http://y.onion/",
            normalized_url="http://y.onion/",
            onion_address="y.onion",
            parser_type="generic_paste",
            status=SourceStatus.DISABLED,
            discovery_method="test",
            confidence=0.5,
            first_seen=now,
            created_at=now,
            updated_at=now,
        )
    )

    dispatched: list[str] = []

    def fake_delay(source_id: str) -> None:
        dispatched.append(source_id)

    monkeypatch.setattr("collectors.darknet_sources.tasks._registry", lambda: registry)
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks.crawl_source",
        type("FakeTask", (), {"delay": staticmethod(fake_delay)})(),
    )

    count = crawl_active_sources.run()

    assert count == 1
    assert dispatched == ["active-1"]


def test_crawl_active_sources_empty_registry(monkeypatch, tmp_db: str) -> None:
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks._registry",
        lambda: SourceRegistry(tmp_db),
    )
    assert crawl_active_sources.run() == 0


def test_health_check_active_sources_dispatches_per_active(monkeypatch, tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    _activate_source(registry, "active-1", "http://x.onion/")
    _activate_source(registry, "active-2", "http://y.onion/")
    now = datetime.now(timezone.utc)
    registry.upsert_source(
        SourceRecord(
            source_id="offline-1",
            source_type=SourceType.PASTE,
            current_url="http://z.onion/",
            normalized_url="http://z.onion/",
            onion_address="z.onion",
            parser_type="generic_paste",
            status=SourceStatus.OFFLINE,
            discovery_method="test",
            confidence=0.5,
            first_seen=now,
            created_at=now,
            updated_at=now,
        )
    )

    dispatched: list[str] = []

    def fake_delay(source_id: str) -> None:
        dispatched.append(source_id)

    monkeypatch.setattr("collectors.darknet_sources.tasks._registry", lambda: registry)
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks.health_check_source",
        type("FakeTask", (), {"delay": staticmethod(fake_delay)})(),
    )

    count = health_check_active_sources.run()

    assert count == 2
    assert sorted(dispatched) == ["active-1", "active-2"]


def test_health_check_active_sources_empty_registry(monkeypatch, tmp_db: str) -> None:
    monkeypatch.setattr(
        "collectors.darknet_sources.tasks._registry",
        lambda: SourceRegistry(tmp_db),
    )
    assert health_check_active_sources.run() == 0