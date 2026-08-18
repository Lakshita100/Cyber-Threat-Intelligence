"""Smoke tests for the Generic Clear Web Collector."""

from unittest.mock import MagicMock

from app.models.events import ObservationEvent
from collectors.clearweb.collector import ClearwebCollector
from collectors.clearweb.config import ClearwebSettings
from collectors.clearweb.parser import ClearwebParser
from collectors.clearweb.publisher import build_event
from collectors.clearweb.sanitizer import ClearwebSanitizer
from collectors.darknet_paste.dedupe import Deduplicator, content_hash
from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.ioc_extractor import IocExtractor

TEST_HTML = """
<html>
<head>
<title>Test Security Article</title>
<meta name="author" content="Security Researcher">
<meta property="og:title" content="CVE-2024-1234 Analysis">
</head>
<body>
<article>
<h1>CVE-2024-1234 Analysis</h1>
<p>Published: 2024-01-15</p>
<p>Author: Security Researcher</p>
<p>This vulnerability affects IP 192.168.1.100 and evil.example.com</p>
<p>Contact: researcher@example.com</p>
<p>Malware hash: d41d8cd98f00b204e9800998ecf8427e</p>
</article>
</body>
</html>
"""

TEST_URL = "http://example.com/test"


def test_parser_extracts_metadata():
    parser = ClearwebParser()
    record = parser.parse(TEST_HTML, TEST_URL)
    assert record.record_id.startswith("cw-")
    assert record.title == "CVE-2024-1234 Analysis"
    assert record.author == "Security Researcher"
    assert record.source_url == TEST_URL
    assert len(record.content) > 0


def test_sanitizer_produces_safe_text():
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(TEST_HTML)
    assert "192.168.1.100" in safe_text
    assert "evil.example.com" in safe_text
    assert "researcher@example.com" in safe_text
    assert "CVE-2024-1234" in safe_text
    assert "d41d8cd98f00b204e9800998ecf8427e" in safe_text


def test_ioc_extraction_from_safe_text():
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(TEST_HTML)
    extractor = IocExtractor()
    defender = Defender()
    indicators = extractor.extract(safe_text)
    indicators = defender.defang_many(indicators)
    types = {i.type for i in indicators}
    assert "ipv4" in types
    assert "domain" in types
    assert "email" in types
    assert "cve" in types
    assert "md5" in types
    for ind in indicators:
        assert ind.defanged is True


def test_build_event_matches_schema():
    parser = ClearwebParser()
    sanitizer = ClearwebSanitizer()
    extractor = IocExtractor()
    defender = Defender()

    record = parser.parse(TEST_HTML, TEST_URL)
    safe_text = sanitizer.sanitize(TEST_HTML)
    digest = content_hash(safe_text)
    record.content = safe_text
    indicators = extractor.extract(safe_text)
    indicators = defender.defang_many(indicators)
    record.indicators = indicators

    event = build_event(record=record, content_hash=digest)
    assert isinstance(event, ObservationEvent)
    assert event.schema_version == "1.0"
    assert event.source["name"] == "clearweb"
    assert event.source["type"] == "clearweb"
    assert event.source["url"] == TEST_URL
    assert event.content_hash.startswith("sha256:")
    assert event.collector_version == "0.1.0"
    assert len(event.indicators) > 0


def test_deduplication_works():
    dedup = Deduplicator()
    sanitizer = ClearwebSanitizer()
    safe_text = sanitizer.sanitize(TEST_HTML)
    assert dedup.is_duplicate(safe_text) is False
    dedup.mark(safe_text)
    assert dedup.is_duplicate(safe_text) is True


def test_collector_orchestration():
    settings = ClearwebSettings(seed_urls=[TEST_URL])
    collector = ClearwebCollector(settings)

    # Mock the fetcher
    collector.fetcher = MagicMock()
    collector.fetcher.fetch.return_value = TEST_HTML

    # Mock the publisher
    collector.publisher = MagicMock()
    collector.publisher.publish.side_effect = None

    events = collector.collect()
    assert len(events) == 1
    event = events[0]
    assert isinstance(event, ObservationEvent)
    assert event.source["name"] == "clearweb"
    collector.publisher.publish.assert_called_once_with(event)


def test_collector_skips_empty_content():
    settings = ClearwebSettings(seed_urls=[TEST_URL])
    collector = ClearwebCollector(settings)
    collector.fetcher = MagicMock()
    collector.fetcher.fetch.return_value = "<html><body></body></html>"
    collector.publisher = MagicMock()

    events = collector.collect()
    assert len(events) == 0
    collector.publisher.publish.assert_not_called()


def test_collector_skips_duplicate_content():
    settings = ClearwebSettings(seed_urls=[TEST_URL, TEST_URL])
    collector = ClearwebCollector(settings)
    collector.fetcher = MagicMock()
    collector.fetcher.fetch.return_value = TEST_HTML
    collector.publisher = MagicMock()

    events = collector.collect()
    assert len(events) == 1
    assert collector.publisher.publish.call_count == 1


def test_collector_skips_duplicate_across_runs_with_shared_store():
    shared = Deduplicator()
    settings = ClearwebSettings(seed_urls=[TEST_URL])
    first = ClearwebCollector(settings, deduplicator=shared)
    first.fetcher = MagicMock()
    first.fetcher.fetch.return_value = TEST_HTML
    first.publisher = MagicMock()
    second = ClearwebCollector(settings, deduplicator=shared)
    second.fetcher = MagicMock()
    second.fetcher.fetch.return_value = TEST_HTML
    second.publisher = MagicMock()

    assert len(first.collect()) == 1
    assert second.collect() == []
    second.publisher.publish.assert_not_called()


def test_empty_input_returns_empty():
    assert ClearwebSanitizer().sanitize("") == ""


def test_parser_empty_input():
    record = ClearwebParser().parse("", "http://empty.test")
    assert record.title == ""
    assert record.content == ""


def test_record_id_is_stable():
    parser = ClearwebParser()
    r1 = parser.parse(TEST_HTML, TEST_URL)
    r2 = parser.parse(TEST_HTML, TEST_URL)
    assert r1.record_id == r2.record_id


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
