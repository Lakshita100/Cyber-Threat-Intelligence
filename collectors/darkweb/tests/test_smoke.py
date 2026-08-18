"""Smoke tests for the Dark Web Search collector."""

from unittest.mock import MagicMock, patch

import pytest

from app.models.events import ObservationEvent
from collectors.clearweb.sanitizer import ClearwebSanitizer
from collectors.darknet_paste.dedupe import Deduplicator, content_hash
from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.errors import TorUnavailableError as DarknetTorUnavailableError
from collectors.darknet_paste.ioc_extractor import IocExtractor
from collectors.darkweb.collector import DarkwebCollector
from collectors.darkweb.config import DarkwebSettings
from collectors.darkweb.errors import InvalidUrlError, TorUnavailableError
from collectors.darkweb.fetcher import TorFetcher
from collectors.darkweb.models import OnionPageRecord, SearchEngine, SearchResult
from collectors.darkweb.publisher import build_event
from collectors.darkweb.search import OnionSearchParser, SearchEngineClient

SEARCH_HTML = """
<html>
<body>
<a href="http://abc.onion/page1">Result One</a>
<a href="http://def.onion/p2">Result Two</a>
<a href="http://abc.onion/page1">Duplicated Result</a>
<a href="http://search.onion/search?q=1">Self link</a>
<a href="/relative/path">Relative link</a>
<a href="https://clearweb.example.com/x">Non-onion link</a>
</body>
</html>
"""

PAGE_HTML = """
<html>
<head><title>Onion Page</title></head>
<body>
<article>
<h1>Onion Page</h1>
<p>Suspicious IP 192.168.1.100 and domain evil.example.com</p>
<p>Contact researcher@example.com</p>
<p>Malware hash d41d8cd98f00b204e9800998ecf8427e</p>
</article>
</body>
</html>
"""


def test_search_parser_extracts_onion_links():
    parser = OnionSearchParser()
    links = parser.parse_results(SEARCH_HTML, engine_hostname="search.onion", limit=25)
    assert "http://abc.onion/page1" in links
    assert "http://def.onion/p2" in links
    assert len(links) == 2


def test_search_parser_deduplicates():
    parser = OnionSearchParser()
    links = parser.parse_results(SEARCH_HTML, engine_hostname="search.onion", limit=25)
    assert links.count("http://abc.onion/page1") == 1


def test_search_parser_respects_limit():
    parser = OnionSearchParser()
    links = parser.parse_results(SEARCH_HTML, engine_hostname="search.onion", limit=1)
    assert len(links) == 1


def test_search_parser_skips_dangerous_schemes():
    html = """
    <html><body>
    <a href="javascript:alert(1)">x</a>
    <a href="http://ok.onion/good">ok</a>
    </body></html>
    """
    parser = OnionSearchParser()
    links = parser.parse_results(html, engine_hostname="eng.onion", limit=25)
    assert links == ["http://ok.onion/good"]


def test_search_client_returns_deduped_results():
    fetcher = MagicMock(spec=TorFetcher)
    fetcher.fetch.return_value = SEARCH_HTML
    settings = DarkwebSettings(search_query="test", max_search_results=50)
    client = SearchEngineClient(settings, fetcher=fetcher)
    results = client.search(
        [
            SearchEngine(name="eng-one", url="http://one.onion/search?q={query}"),
            SearchEngine(name="eng-two", url="http://two.onion/search?q={query}"),
        ],
        "test",
    )
    links = [r.link for r in results]
    assert "http://abc.onion/page1" in links
    assert "http://def.onion/p2" in links
    assert links.count("http://abc.onion/page1") == 1
    assert len(links) == 3


def test_fetcher_rejects_non_onion_url():
    settings = DarkwebSettings()
    fetcher = TorFetcher(settings)
    with pytest.raises(InvalidUrlError):
        fetcher.fetch("http://example.com/not-onion")


def test_sanitizer_produces_safe_text():
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(PAGE_HTML)
    assert "192.168.1.100" in safe_text
    assert "evil.example.com" in safe_text
    assert "researcher@example.com" in safe_text
    assert "d41d8cd98f00b204e9800998ecf8427e" in safe_text


def test_ioc_extraction_from_safe_text():
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(PAGE_HTML)
    extractor = IocExtractor()
    defender = Defender()
    indicators = extractor.extract(safe_text)
    indicators = defender.defang_many(indicators)
    types = {i.type for i in indicators}
    assert "ipv4" in types
    assert "domain" in types
    assert "email" in types
    assert "md5" in types
    for ind in indicators:
        assert ind.defanged is True


def test_build_event_matches_schema():
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(PAGE_HTML)
    digest = content_hash(safe_text)
    extractor = IocExtractor()
    defender = Defender()
    indicators = extractor.extract(safe_text)
    indicators = defender.defang_many(indicators)

    record = OnionPageRecord(
        record_id=f"dw-{digest[:16]}",
        title="Onion Page",
        query="test",
        engine="eng",
        source_url="http://abc.onion/page1",
        content=safe_text,
        indicators=indicators,
    )

    event = build_event(record=record, content_hash=digest)
    assert isinstance(event, ObservationEvent)
    assert event.schema_version == "1.0"
    assert event.source["name"] == "darkweb"
    assert event.source["type"] == "darkweb"
    assert event.source["url"] == "http://abc.onion/page1"
    assert event.content_hash.startswith("sha256:")
    assert event.collector_version == "0.1.0"
    assert len(event.indicators) > 0


def test_deduplication_works():
    dedup = Deduplicator()
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(PAGE_HTML)
    assert dedup.is_duplicate(safe_text) is False
    dedup.mark(safe_text)
    assert dedup.is_duplicate(safe_text) is True


def _collector(settings: DarkwebSettings) -> DarkwebCollector:
    collector = DarkwebCollector(settings, deduplicator=Deduplicator())
    collector._ensure_tor = MagicMock()
    return collector


def test_collector_orchestration():
    settings = DarkwebSettings(
        search_query="test query",
        search_engines=[{"name": "eng", "url": "http://eng.onion/search?q={query}"}],
    )
    collector = _collector(settings)
    collector.search_client.search = MagicMock(
        return_value=[
            SearchResult(title="t", link="http://abc.onion/page1", engine="eng", query="test query")
        ]
    )
    collector.fetcher.fetch = MagicMock(return_value=PAGE_HTML)
    collector.publisher = MagicMock()

    events = collector.collect()
    assert len(events) == 1
    event = events[0]
    assert isinstance(event, ObservationEvent)
    assert event.source["name"] == "darkweb"
    assert event.record["engine"] == "eng"
    assert event.record["query"] == "test query"
    collector.publisher.publish.assert_called_once_with(event)


def test_collector_skips_empty_content():
    settings = DarkwebSettings(search_query="test query")
    collector = _collector(settings)
    collector.search_client.search = MagicMock(
        return_value=[SearchResult(link="http://abc.onion/page1", engine="eng")]
    )
    collector.fetcher.fetch = MagicMock(return_value="<html><body></body></html>")
    collector.publisher = MagicMock()

    events = collector.collect()
    assert len(events) == 0
    collector.publisher.publish.assert_not_called()


def test_collector_skips_duplicate_content():
    settings = DarkwebSettings(search_query="test query")
    collector = _collector(settings)
    collector.search_client.search = MagicMock(
        return_value=[
            SearchResult(link="http://abc.onion/page1", engine="eng"),
            SearchResult(link="http://def.onion/page2", engine="eng"),
        ]
    )
    collector.fetcher.fetch = MagicMock(return_value=PAGE_HTML)
    collector.publisher = MagicMock()

    events = collector.collect()
    assert len(events) == 1
    assert collector.publisher.publish.call_count == 1


def test_collector_skips_duplicate_across_runs_with_shared_store():
    shared = Deduplicator()
    settings = DarkwebSettings(search_query="test query")
    first = DarkwebCollector(settings, deduplicator=shared)
    first._ensure_tor = MagicMock()
    first.search_client.search = MagicMock(
        return_value=[SearchResult(link="http://abc.onion/page1", engine="eng")]
    )
    first.fetcher.fetch = MagicMock(return_value=PAGE_HTML)
    first.publisher = MagicMock()
    second = DarkwebCollector(settings, deduplicator=shared)
    second._ensure_tor = MagicMock()
    second.search_client.search = MagicMock(
        return_value=[SearchResult(link="http://abc.onion/page1", engine="eng")]
    )
    second.fetcher.fetch = MagicMock(return_value=PAGE_HTML)
    second.publisher = MagicMock()

    assert len(first.collect()) == 1
    assert second.collect() == []
    second.publisher.publish.assert_not_called()


def test_collector_propagates_tor_unavailable():
    settings = DarkwebSettings(search_query="test query")
    collector = DarkwebCollector(settings, deduplicator=Deduplicator())
    with patch("collectors.darkweb.collector.check_tor") as check:
        check.side_effect = DarknetTorUnavailableError("tor down")
        with pytest.raises(TorUnavailableError):
            collector.collect()


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-v"]))