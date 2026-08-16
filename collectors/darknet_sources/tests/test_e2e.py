"""End-to-end acceptance test of the crawl pipeline in offline fixture mode.

Uses the FakeTransport so the entire pipeline — crawl, sanitize, parse,
extract, deduplicate, health and migration — runs without a live Tor
connection, matching the offline fixture mode required by the spec.
"""

from datetime import UTC, datetime

from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darknet_sources.models.registry import (
    SourceRecord,
    SourceStatus,
    SourceType,
)
from collectors.darknet_sources.registry.repository import SourceRegistry
from collectors.darknet_sources.service import DarknetSourceCrawler
from collectors.darknet_sources.transport.tor import FakeTransport, FetchResult


def _make_source(source_id: str, url: str, status: SourceStatus = SourceStatus.ACTIVE) -> SourceRecord:
    now = datetime.now(UTC)
    return SourceRecord(
        source_id=source_id,
        source_type=SourceType.PASTE,
        current_url=url,
        normalized_url=url,
        onion_address=url.split("//")[1].split("/")[0],
        parser_type="generic_paste",
        status=status,
        discovery_method="test",
        first_seen=now,
        created_at=now,
        updated_at=now,
    )


def _make_crawler(tmp_db: str, responses: dict[str, str], source_id: str, url: str) -> tuple[DarknetSourceCrawler, SourceRegistry, SourceRecord]:

    settings = DarknetSourcesSettings(
        tor_socks_url="__offline__",
        postgres_url=tmp_db,
    )
    registry = SourceRegistry(tmp_db)
    source = registry.upsert_source(_make_source(source_id, url))

    transport = FakeTransport()
    for target, body in responses.items():
        transport.register(target, FetchResult(url=target, body=body, status_code=200))

    class _NullPublisher:
        def publish(self, document) -> str:
            return "noop"

    crawler = DarknetSourceCrawler(
        registry=registry,
        settings=settings,
        transport=transport,
        publisher=_NullPublisher(),
    )
    return crawler, registry, source


def test_offline_crawl_publishes_and_records_document(tmp_db: str, fixture_content) -> None:
    url = "http://fixture.onion/paste1"
    crawler, registry, source = _make_crawler(
        tmp_db,
        {url: fixture_content("paste_basic.html")},
        "src-1",
        url,
    )

    document = crawler.crawl(source)
    assert document is not None
    assert document.content_hash
    assert any(i.type == "ipv4" for i in document.indicators)
    assert any(i.type == "onion" for i in document.indicators)
    assert any(i.type == "sha256" for i in document.indicators)

    # health: success recorded
    refreshed = registry.get_source("src-1")
    assert refreshed is not None
    assert refreshed.status == SourceStatus.ACTIVE
    assert refreshed.consecutive_failures == 0

    # document persisted
    assert registry.has_document(document.content_hash)


def test_offline_crawl_deduplicates_repeat_content(tmp_db: str, fixture_content) -> None:
    url = "http://fixture.onion/paste1"
    crawler, _registry, source = _make_crawler(
        tmp_db,
        {url: fixture_content("paste_basic.html")},
        "src-1",
        url,
    )

    first = crawler.crawl(source)
    second = crawler.crawl(source)

    assert first is not None
    assert second is not None
    assert first.content_hash == second.content_hash


def test_offline_crawl_handles_malicious_payload(tmp_db: str, fixture_content) -> None:
    url = "http://fixture.onion/paste-malicious"
    crawler, _registry, source = _make_crawler(
        tmp_db,
        {url: fixture_content("paste_malicious_html.html")},
        "src-1",
        url,
    )

    document = crawler.crawl(source)
    assert document is not None
    assert "<script" not in document.content_clean
    assert "document.write" not in document.content_clean
    assert any(i.type == "email" for i in document.indicators)


def test_offline_crawl_degrades_on_transport_failure(tmp_db: str) -> None:
    url = "http://fixture.onion/paste-broken"
    settings = DarknetSourcesSettings(
        tor_socks_url="__offline__",
        postgres_url=tmp_db,
        degrade_after_failures=1,
        offline_after_failures=2,
    )
    registry = SourceRegistry(tmp_db)
    source = registry.upsert_source(_make_source("src-1", url))

    transport = FakeTransport()  # no fixture registered -> transport failure
    crawler = DarknetSourceCrawler(
        registry=registry,
        settings=settings,
        transport=transport,
    )

    document = crawler.crawl(source)
    assert document is None

    refreshed = registry.get_source("src-1")
    assert refreshed is not None
    assert refreshed.status == SourceStatus.DEGRADED
    assert refreshed.consecutive_failures == 1


def test_update_migration_candidate_rejects_unknown_field(tmp_db: str) -> None:
    """Caller-supplied column keys are rejected (SQL-injection hardening)."""
    import pytest

    from collectors.darknet_sources.errors import RegistryError

    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source("src-1", "http://x.onion/"))
    candidate_id = registry.add_migration_candidate(
        old_source_id="src-1",
        new_url="http://y.onion/",
        confidence=0.9,
        evidence="title + fingerprint match",
    )

    with pytest.raises(
        RegistryError, match="unsupported migration candidate field"
    ):
        registry.update_migration_candidate(
            candidate_id, status="CONFIRMED", evil_column="DROP TABLE sources"
        )

    still_pending = registry.migration_candidates(status="PENDING")
    assert any(c["candidate_id"] == candidate_id for c in still_pending)


def test_update_migration_candidate_allows_known_field(tmp_db: str) -> None:
    registry = SourceRegistry(tmp_db)
    registry.upsert_source(_make_source("src-1", "http://x.onion/"))
    candidate_id = registry.add_migration_candidate(
        old_source_id="src-1",
        new_url="http://y.onion/",
        confidence=0.9,
        evidence="sig",
    )

    registry.update_migration_candidate(
        candidate_id, status="REJECTED", resolved_at="2026-01-01T00:00:00+00:00"
    )

    rows = registry.migration_candidates()
    row = next(c for c in rows if c["candidate_id"] == candidate_id)
    assert row["status"] == "REJECTED"


def test_source_event_publisher_builds_redis_publisher_from_source_settings() -> None:
    """Default (non-injected) publisher must accept DarknetSourcesSettings."""
    from collectors.darknet_sources.publisher import SourceEventPublisher

    settings = DarknetSourcesSettings(
        tor_socks_url="__offline__",
        postgres_url="sqlite:///:memory:",
    )
    publisher = SourceEventPublisher(settings)
    assert publisher._publisher._client is not None
    assert publisher._publisher.settings.redis_queue == "cti:ingestion:events"


def test_e2e_migration_lifecycle(tmp_db: str, fixture_content) -> None:
    """Full migration acceptance: old source -> migrated to new address."""
    old_url = "http://oldservice.onion/paste"
    new_url = "http://newservice.onion/paste"
    crawler, _registry, old_source = _make_crawler(
        tmp_db,
        {old_url: fixture_content("migrated_source_old.html")},
        "old",
        old_url,
    )

    document = crawler.crawl(old_source)
    assert document is not None

    # register a new address that carries the same source's signature
    crawler2, registry2, new_source = _make_crawler(
        tmp_db,
        {new_url: fixture_content("migrated_source_new.html")},
        "new",
        new_url,
    )
    new_doc = crawler2.crawl(new_source)
    assert new_doc is not None

    # migration candidates should now include old -> new
    candidates = registry2.migration_candidates()
    assert any(
        c["old_source_id"] == "old" and c["new_url"] == new_url
        for c in candidates
    )
