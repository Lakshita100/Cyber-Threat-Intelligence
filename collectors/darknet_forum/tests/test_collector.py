from pathlib import Path
from unittest.mock import MagicMock

from app.models.events import Indicator, ObservationEvent
from collectors.darknet_forum.collector import DarknetForumCollector
from collectors.darknet_forum.config import DarknetForumSettings
from collectors.darknet_forum.errors import FetchError, TorUnavailableError
from collectors.darknet_paste.dedupe import Deduplicator

FIXTURE_DIR = Path(__file__).parent / "fixtures"

FORUM_URL = "http://forum.onion/threads/selling-account-dumps"


def _page_html(name="forum_page.html") -> str:
    return (FIXTURE_DIR / name).read_text(encoding="utf-8")


class FakePublisher:
    def __init__(self) -> None:
        self.published: list[ObservationEvent] = []

    def publish(self, event: ObservationEvent) -> None:
        self.published.append(event)


def _collector(
    *,
    settings: DarknetForumSettings | None = None,
    fetcher=None,
    shared_dedupe: Deduplicator | None = None,
) -> tuple[DarknetForumCollector, FakePublisher]:
    settings = settings or DarknetForumSettings(forum_urls=[FORUM_URL])
    publisher = FakePublisher()
    collector = DarknetForumCollector(
        settings,
        deduplicator=shared_dedupe or Deduplicator(),
    )
    collector.publisher = publisher
    collector._ensure_tor = lambda: None
    if fetcher is not None:
        collector.fetcher = fetcher
    return collector, publisher


def test_collect_emits_observation_events():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    collector, publisher = _collector(fetcher=fetcher)

    events = collector.collect()
    assert len(events) == 3
    event = events[0]
    assert isinstance(event, ObservationEvent)
    assert event.source["name"] == "forum.onion"
    assert event.source["type"] == "darknet"
    assert event.source["url"] == FORUM_URL
    assert event.record["title"] == "Marketplace Discussion - Selling account dumps"
    assert event.record["record_id"].startswith("df-")
    assert len(publisher.published) == 3


def test_collect_extracts_and_defangs_indicators():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    collector, _ = _collector(fetcher=fetcher)

    events = collector.collect()
    all_indicators = [i for e in events for i in e.indicators]
    types = {i.type for i in all_indicators}
    assert "ipv4" in types
    assert "domain" in types
    assert "md5" in types
    for indicator in all_indicators:
        assert indicator.defanged is True


def test_collect_defangs_ipv4_and_domain():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    collector, _ = _collector(fetcher=fetcher)

    indicators = [i for e in collector.collect() for i in e.indicators]
    ipv4s = [i for i in indicators if i.type == "ipv4"]
    domains = [i for i in indicators if i.type == "domain"]
    assert "192[.]168[.]1[.]100" in {i.value for i in ipv4s}
    assert "evil[.]example[.]com" in {i.value for i in domains}


def test_collect_uses_configured_forum_name():
    settings = DarknetForumSettings(
        forums=[{"name": "Shadow Market", "url": FORUM_URL}]
    )
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    collector, _ = _collector(settings=settings, fetcher=fetcher)

    events = collector.collect()
    assert events[0].source["name"] == "Shadow Market"


def test_collect_skips_duplicates_across_runs_with_shared_store():
    shared = Deduplicator()
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    first, first_pub = _collector(fetcher=fetcher, shared_dedupe=shared)
    second, second_pub = _collector(fetcher=fetcher, shared_dedupe=shared)

    assert len(first.collect()) == 3
    assert second.collect() == []
    assert len(first_pub.published) == 3
    assert len(second_pub.published) == 0


def test_collect_isolates_forum_fetch_failure():
    fetcher = MagicMock()
    fetcher.fetch.side_effect = FetchError("forum down")
    settings = DarknetForumSettings(
        forums=[
            {"name": "bad", "url": "http://bad.onion/threads/x"},
            {"name": "good", "url": "http://good.onion/threads/y"},
        ]
    )
    collector, _ = _collector(settings=settings, fetcher=fetcher)
    events = collector.collect()
    assert events == []


def test_collect_follows_pagination_within_host_and_bounded():
    page1 = _page_html()
    page2 = (
        '<html><head><title>p2</title></head><body><div class="thread">'
        '<article class="forum-post"><span class="username">u1</span>'
        '<div class="post-content">new content 8a7b6c5d indicator 10.0.0.5 here</div>'
        "</article></div></body></html>"
    )
    fetcher = MagicMock()
    fetcher.fetch.side_effect = [page1, page2]
    settings = DarknetForumSettings(forum_urls=[FORUM_URL], max_pages_per_forum=2)
    collector, _ = _collector(settings=settings, fetcher=fetcher)

    events = collector.collect()
    assert fetcher.fetch.call_count == 2
    assert len(events) == 4


def test_collect_blocks_cross_host_pagination():
    page1 = _page_html()
    page2 = _page_html()
    fetcher = MagicMock()
    fetcher.fetch.side_effect = [page1, page2]
    settings = DarknetForumSettings(forum_urls=[FORUM_URL], max_pages_per_forum=2)
    collector, _ = _collector(settings=settings, fetcher=fetcher)

    # next_url on page1 points to forum.onion; force cross-host to be safe
    collector.parser.parse = lambda html, url, **kw: __import__(
        "collectors.darknet_forum.models", fromlist=["ForumPage"]
    ).ForumPage(
        page_url=url,
        thread_title="t",
        posts=[],
        next_url="http://other.onion/threads/y",
    )
    events = collector.collect()
    assert events == []
    assert fetcher.fetch.call_count == 1


def test_collect_empty_page_yields_no_events():
    fetcher = MagicMock()
    fetcher.fetch.return_value = "<html><body><p>no posts here</p></body></html>"
    collector, publisher = _collector(fetcher=fetcher)

    assert collector.collect() == []
    assert len(publisher.published) == 0


def test_collect_discovers_forums_when_no_urls_configured():
    settings = DarknetForumSettings(search_query="forum", forum_urls=[])
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    publisher = FakePublisher()
    collector = DarknetForumCollector(
        settings,
        deduplicator=Deduplicator(),
        searcher=lambda q: [FORUM_URL],
    )
    collector.publisher = publisher
    collector._ensure_tor = lambda: None
    collector.fetcher = fetcher

    events = collector.collect()
    assert len(events) == 3
    assert events[0].source["name"] == "forum.onion"
    assert events[0].source["url"] == FORUM_URL
    assert len(publisher.published) == 3


def test_collect_discovery_bounds_results_and_dedupes():
    settings = DarknetForumSettings(
        search_query="forum", forum_urls=[], max_discovered_pages=2, max_pages_per_forum=1
    )
    page2 = (
        '<html><head><title>t2</title></head><body>'
        '<article class="forum-post"><span class="username">u2</span>'
        '<div class="post-content">unique content a1b2c3 indicator 10.1.1.1 here</div>'
        "</article></body></html>"
    )
    fetcher = MagicMock()
    fetcher.fetch.side_effect = [_page_html(), page2]
    publisher = FakePublisher()
    collector = DarknetForumCollector(
        settings,
        deduplicator=Deduplicator(),
        searcher=lambda q: [FORUM_URL, FORUM_URL, "http://other.onion/threads/y"],
    )
    collector.publisher = publisher
    collector._ensure_tor = lambda: None
    collector.fetcher = fetcher

    events = collector.collect()
    # Duplicate discovered link is dropped, remaining two are each fetched once.
    assert fetcher.fetch.call_count == 2
    assert len(events) == 4
    assert len(publisher.published) == 4


def test_collect_without_forums_or_search_returns_empty():
    settings = DarknetForumSettings(forum_urls=[], forums=[])
    collector = DarknetForumCollector(settings, deduplicator=Deduplicator())
    collector._ensure_tor = lambda: None

    assert collector.collect() == []


def test_collect_fails_closed_when_tor_unavailable():
    import pytest


    fetcher = MagicMock()
    settings = DarknetForumSettings(forum_urls=[FORUM_URL])
    collector = DarknetForumCollector(settings, deduplicator=Deduplicator())
    collector.fetcher = fetcher

    def _raise_tor() -> None:
        raise TorUnavailableError("tor down")

    collector._ensure_tor = _raise_tor
    with pytest.raises(TorUnavailableError):
        collector.collect()
    fetcher.fetch.assert_not_called()


def test_events_conform_to_observation_event_schema():
    fetcher = MagicMock()
    fetcher.fetch.return_value = _page_html()
    collector, _ = _collector(fetcher=fetcher)

    raw = collector.collect()[0].model_dump(mode="json")
    restored = ObservationEvent.model_validate(raw)
    assert isinstance(restored.indicators[0], Indicator)
    assert restored.schema_version == "1.0"
    assert restored.content_hash.startswith("sha256:")