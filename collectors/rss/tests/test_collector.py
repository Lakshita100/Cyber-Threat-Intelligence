from unittest.mock import MagicMock

from app.models.events import Indicator, ObservationEvent
from collectors.darknet_paste.dedupe import Deduplicator
from collectors.rss.collector import RssCollector
from collectors.rss.config import RssSettings
from collectors.rss.errors import FetchError

FIXTURE_DIR = __file__.rsplit("\\", 1)[0] + "\\fixtures"

FEED_URL = "https://blog.example.com/rss"


def _fixture_xml(name="test_feed.xml") -> str:
    with open(f"{FIXTURE_DIR}\\{name}", encoding="utf-8") as fh:
        return fh.read()


class FakePublisher:
    def __init__(self) -> None:
        self.published: list[ObservationEvent] = []

    def publish(self, event: ObservationEvent) -> None:
        self.published.append(event)


def _collector(
    *,
    settings: RssSettings | None = None,
    fetcher=None,
    shared_dedupe: Deduplicator | None = None,
) -> tuple[RssCollector, FakePublisher]:
    settings = settings or RssSettings(feed_urls=[FEED_URL])
    publisher = FakePublisher()
    collector = RssCollector(
        settings,
        deduplicator=shared_dedupe or Deduplicator(),
        publisher=publisher,
    )
    if fetcher is not None:
        collector.fetcher = fetcher
    return collector, publisher


def test_collect_emits_observation_events():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _fixture_xml()
    collector, publisher = _collector(fetcher=fetcher)

    events = collector.collect()
    assert len(events) == 2
    event = events[0]
    assert isinstance(event, ObservationEvent)
    assert event.source["name"] == "blog.example.com"
    assert event.source["type"] == "rss"
    assert event.source["url"] == FEED_URL
    assert event.record["feed_name"] == "blog.example.com"
    assert event.record["source_url"] == "https://blog.example.com/2024/cve-2024-3094"
    assert len(publisher.published) == 2


def test_collect_extracts_and_defangs_indicators():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _fixture_xml()
    collector, _ = _collector(fetcher=fetcher)

    events = collector.collect()
    all_indicators = [i for e in events for i in e.indicators]
    types = {i.type for i in all_indicators}
    assert "ipv4" in types
    assert "domain" in types
    assert "cve" in types
    assert "md5" in types
    for indicator in all_indicators:
        assert indicator.defanged is True


def test_collect_defangs_ipv4_and_domain():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _fixture_xml()
    collector, _ = _collector(fetcher=fetcher)

    events = collector.collect()
    indicators = [i for e in events for i in e.indicators]
    ipv4s = [i for i in indicators if i.type == "ipv4"]
    domains = [i for i in indicators if i.type == "domain"]
    assert "192[.]168[.]1[.]100" in {i.value for i in ipv4s}
    assert "evil[.]example[.]com" in {i.value for i in domains}


def test_collect_uses_named_feeds():
    settings = RssSettings(
        feeds=[{"name": "The Hacker News", "url": "https://blog.example.com/rss"}]
    )
    fetcher = MagicMock()
    fetcher.fetch.return_value = _fixture_xml()
    collector, _ = _collector(settings=settings, fetcher=fetcher)

    events = collector.collect()
    assert events[0].source["name"] == "The Hacker News"


def test_collect_skips_duplicate_across_runs_with_shared_store():
    shared = Deduplicator()
    fetcher = MagicMock()
    fetcher.fetch.return_value = _fixture_xml()
    first, first_pub = _collector(fetcher=fetcher, shared_dedupe=shared)
    second, second_pub = _collector(fetcher=fetcher, shared_dedupe=shared)

    assert len(first.collect()) == 2
    assert second.collect() == []
    assert len(first_pub.published) == 2
    assert len(second_pub.published) == 0


def test_collect_isolates_feed_fetch_failure():
    good = MagicMock()
    good.fetch.return_value = _fixture_xml()
    bad = MagicMock()
    bad.fetch.side_effect = FetchError("feed down")
    settings = RssSettings(
        feeds=[
            {"name": "bad", "url": "https://bad.example.com/rss"},
            {"name": "good", "url": "https://good.example.com/rss"},
        ]
    )
    collector, publisher = _collector(settings=settings)
    collector.fetcher = bad
    collector.fetcher.fetch.side_effect = FetchError("feed down")

    # patch per-feed fetch: first feed fails, second succeeds
    real_fetch = MagicMock()
    real_fetch.fetch.side_effect = [FetchError("feed down"), _fixture_xml()]
    collector.fetcher = real_fetch

    events = collector.collect()
    assert len(events) == 2
    assert len(publisher.published) == 2


def test_collect_handles_empty_feed():
    fetcher = MagicMock()
    fetcher.fetch.return_value = (
        '<?xml version="1.0"?><rss version="2.0"><channel><title>empty</title></channel></rss>'
    )
    collector, publisher = _collector(fetcher=fetcher)
    assert collector.collect() == []
    assert len(publisher.published) == 0


def test_collect_handles_malformed_feed():
    fetcher = MagicMock()
    fetcher.fetch.return_value = "<rss><channel><broken"
    collector, publisher = _collector(fetcher=fetcher)
    events = collector.collect()
    assert events == []
    assert len(publisher.published) == 0


def test_events_conform_to_observation_event_schema():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _fixture_xml()
    collector, _ = _collector(fetcher=fetcher)

    raw = collector.collect()[0].model_dump(mode="json")
    restored = ObservationEvent.model_validate(raw)
    assert isinstance(restored.indicators[0], Indicator)
    assert restored.schema_version == "1.0"
    assert restored.content_hash.startswith("sha256:")