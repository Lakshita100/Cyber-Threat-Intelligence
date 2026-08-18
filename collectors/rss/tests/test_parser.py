from datetime import UTC, datetime

import feedparser

from collectors.rss.models import ArticleRecord
from collectors.rss.parser import RssParser

FIXTURE_DIR = __file__.rsplit("\\", 1)[0] + "\\fixtures"

_parser = RssParser()


def _feed(name: str):
    with open(f"{FIXTURE_DIR}\\{name}", encoding="utf-8") as fh:
        return feedparser.parse(fh.read())


def test_parse_extracts_entries():
    records = _parser.parse(_feed("test_feed.xml"), "Security Research Blog", "https://blog.example.com/rss")
    assert len(records) == 2
    first = records[0]
    assert isinstance(first, ArticleRecord)
    assert first.title == "CVE-2024-3094 Analysis"
    assert first.source_url == "https://blog.example.com/2024/cve-2024-3094"
    assert first.feed_url == "https://blog.example.com/rss"
    assert first.source_name == "Security Research Blog"
    assert first.author == "researcher@example.com"
    assert "192.168.1.100" in first.description


def test_parse_published_at_is_utc_datetime():
    records = _parser.parse(_feed("test_feed.xml"), "n", "u")
    assert records[0].published_at == datetime(2026, 8, 1, 10, 0, 0, tzinfo=UTC)


def test_parse_skips_entry_without_link():
    raw = """<?xml version="1.0"?><rss version="2.0"><channel>
      <item><title>no link</title></item>
    </channel></rss>"""
    feed = feedparser.parse(raw)
    assert _parser.parse(feed, "n", "u") == []


def test_record_id_is_stable_and_scoped_to_feed_and_link():
    a = _parser.parse(_feed("test_feed.xml"), "n", "u")[0]
    b = _parser.parse(_feed("test_feed.xml"), "n", "u")[0]
    assert a.record_id == b.record_id
    assert a.record_id.startswith("rss-")


def test_parse_empty_feed():
    raw = """<?xml version="1.0"?><rss version="2.0"><channel><title>empty</title></channel></rss>"""
    feed = feedparser.parse(raw)
    assert _parser.parse(feed, "n", "u") == []