"""Multi-source E2E: each collector -> shared ObservationEvent -> processing pipeline.

Every collector (clearweb, feodo, otx, darknet_paste, rss, darknet_forum)
produces events that must survive the shared contract round-trip and flow
through the full processing chain (extraction -> normalization -> enrichment
-> scoring) into a ``ProcessedEvent`` with valid findings. This is a
fixture-based end-to-end test: collectors run against controlled fixture
content with in-memory dedup and publishers, no live services required.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock

from app.models.events import Indicator, ObservationEvent
from app.models.processing import ProcessedEvent
from processing.ingestion.pipeline import process_event

FIXTURE_DIR = Path(__file__).parent.parent.parent / "collectors"


class FakePublisher:
    def __init__(self) -> None:
        self.published: list[ObservationEvent] = []

    def publish(self, event: ObservationEvent) -> None:
        self.published.append(event)


def _process(payloads: list[str]) -> list[dict]:
    results = []
    for payload in payloads:
        results.append(json.loads(process_event.run(payload)))
    return results


def _assert_valid_processed(results: list[dict], *, min_findings: int = 0) -> None:
    assert results, "expected at least one processed event"
    for result in results:
        assert result["event"]["schema_version"] == "1.0"
        assert result["event_severity"] in ("low", "medium", "high")
        assert 0 <= result["event_risk_score"] <= 1
        assert "source_reliability" in result["enrichment"]
        assert len(result["findings"]) >= min_findings
        for finding in result["findings"]:
            assert 0 <= finding["risk_score"] <= 1
            assert finding["severity"] in ("low", "medium", "high", "critical", "none")
            assert finding["indicator"]["defanged"] is True


def _assert_contract_roundtrip(events: list[ObservationEvent]) -> None:
    assert events, "expected events"
    for event in events:
        raw = event.model_dump(mode="json")
        restored = ObservationEvent.model_validate(raw)
        assert isinstance(restored.indicators[0], Indicator)


def test_clearweb_collector_flows_through_pipeline():
    from collectors.clearweb.collector import ClearwebCollector
    from collectors.clearweb.config import ClearwebSettings
    from collectors.darknet_paste.dedupe import Deduplicator

    html = (FIXTURE_DIR / "clearweb" / "test_smoke.py").read_text(encoding="utf-8")
    html = html.split('TEST_HTML = """')[1].split('"""')[0]

    fetcher = MagicMock()
    fetcher.fetch.return_value = html
    collector = ClearwebCollector(
        ClearwebSettings(seed_urls=["http://example.com/test"]),
        deduplicator=Deduplicator(),
    )
    collector.publisher = FakePublisher()
    collector.fetcher = fetcher

    events = collector.collect()
    assert events
    _assert_contract_roundtrip(events)
    results = _process([e.model_dump_json() for e in events])
    _assert_valid_processed(results, min_findings=1)
    assert results[0]["event"]["source"]["type"] == "clearweb"


def test_feodo_collector_flows_through_pipeline():
    from collectors.darknet_paste.dedupe import Deduplicator
    from collectors.feodo.collector import FeodoCollector
    from collectors.feodo.config import FeodoSettings

    record = {
        "ip_address": "185.130.5.66",
        "port": 443,
        "status": "online",
        "hostname": "c2.example.com",
        "malware": "QakBot",
        "as_name": "Example-AS",
        "as_number": 64512,
        "first_seen": "2026-08-01 12:00:00",
    }
    collector = FeodoCollector(
        FeodoSettings(_env_file=None),
        deduplicator=Deduplicator(),
        publisher=FakePublisher(),
    )
    collector.fetch_feed = lambda: [record]

    events = collector.collect()
    _assert_contract_roundtrip(events)
    results = _process([e.model_dump_json() for e in events])
    _assert_valid_processed(results, min_findings=1)
    assert results[0]["event"]["source"]["type"] == "clearweb"


def test_otx_collector_flows_through_pipeline():
    from collectors.darknet_paste.dedupe import Deduplicator
    from collectors.otx.collector import OtxCollector
    from collectors.otx.config import OtxSettings

    pulse = {
        "id": "pulse-001",
        "name": "Malware Campaign Alpha",
        "description": "Campaign using C2 at 185.130.5.66 and evil.example.com",
        "author_name": "researcher",
        "modified": "2026-08-01T12:00:00",
        "tags": ["botnet", "c2"],
        "indicators": [
            {"type": "IPv4", "indicator": "185.130.5.66"},
            {"type": "domain", "indicator": "evil.example.com"},
            {"type": "FileHash-SHA256", "indicator": "a" * 64},
        ],
    }
    collector = OtxCollector(
        OtxSettings(_env_file=None, api_key="test-key"),
        deduplicator=Deduplicator(),
        publisher=FakePublisher(),
    )
    collector.fetch_pulses = lambda: [pulse]

    events = collector.collect()
    _assert_contract_roundtrip(events)
    results = _process([e.model_dump_json() for e in events])
    _assert_valid_processed(results, min_findings=1)
    assert results[0]["event"]["source"]["type"] == "clearweb"


def test_darknet_paste_collector_flows_through_pipeline(monkeypatch):
    import collectors.darknet_paste.collector as paste_module
    from collectors.darknet_paste.collector import DarknetPasteCollector
    from collectors.darknet_paste.config import DarknetPasteSettings
    from collectors.darknet_paste.dedupe import Deduplicator

    monkeypatch.setattr(paste_module, "ensure_tor", lambda settings: None)

    html = "<html><body><p>leaked creds server 203.0.113.7 CVE-2024-1234</p></body></html>"
    collector = DarknetPasteCollector(
        DarknetPasteSettings(seed_urls=["http://sitename.onion/paste/1"]),
        deduplicator=Deduplicator(),
    )
    collector.fetcher = MagicMock()
    collector.fetcher.fetch.return_value = html
    collector.publisher = MagicMock()

    events = collector.collect()
    _assert_contract_roundtrip(events)
    results = _process([e.model_dump_json() for e in events])
    _assert_valid_processed(results, min_findings=1)
    assert results[0]["event"]["source"]["type"] == "darknet"


def test_rss_collector_flows_through_pipeline():
    from collectors.darknet_paste.dedupe import Deduplicator
    from collectors.rss.collector import RssCollector
    from collectors.rss.config import RssSettings

    feed = (FIXTURE_DIR / "rss" / "tests" / "fixtures" / "test_feed.xml").read_text(
        encoding="utf-8"
    )
    fetcher = MagicMock()
    fetcher.fetch.return_value = feed
    collector = RssCollector(
        RssSettings(feed_urls=["https://blog.example.com/rss"]),
        deduplicator=Deduplicator(),
        publisher=FakePublisher(),
    )
    collector.fetcher = fetcher

    events = collector.collect()
    assert events
    _assert_contract_roundtrip(events)
    results = _process([e.model_dump_json() for e in events])
    _assert_valid_processed(results, min_findings=1)
    assert results[0]["event"]["source"]["type"] == "rss"


def test_darknet_forum_collector_flows_through_pipeline():
    from collectors.darknet_forum.collector import DarknetForumCollector
    from collectors.darknet_forum.config import DarknetForumSettings
    from collectors.darknet_paste.dedupe import Deduplicator

    page = (
        FIXTURE_DIR
        / "darknet_forum"
        / "tests"
        / "fixtures"
        / "forum_page.html"
    ).read_text(encoding="utf-8")
    fetcher = MagicMock()
    fetcher.fetch.return_value = page
    collector = DarknetForumCollector(
        DarknetForumSettings(forum_urls=["http://forum.onion/threads/x"]),
        deduplicator=Deduplicator(),
    )
    collector.fetcher = fetcher
    collector.publisher = FakePublisher()
    collector._ensure_tor = lambda: None

    events = collector.collect()
    assert events
    _assert_contract_roundtrip(events)
    results = _process([e.model_dump_json() for e in events])
    _assert_valid_processed(results, min_findings=1)
    assert results[0]["event"]["source"]["type"] == "darknet"


def test_all_collectors_produce_schema_valid_events():
    """The full multi-source set must validate under the shared contract."""
    payloads = []

    from collectors.darknet_paste.dedupe import Deduplicator
    from collectors.feodo.collector import FeodoCollector
    from collectors.feodo.config import FeodoSettings
    from collectors.otx.collector import OtxCollector
    from collectors.otx.config import OtxSettings

    shared = Deduplicator()

    feodo = FeodoCollector(
        FeodoSettings(_env_file=None),
        deduplicator=shared,
        publisher=FakePublisher(),
    )
    feodo.fetch_feed = lambda: [
        {
            "ip_address": "185.130.5.66",
            "port": 443,
            "status": "online",
            "hostname": "c2.example.com",
            "malware": "QakBot",
            "first_seen": "2026-08-01 12:00:00",
        }
    ]
    payloads.extend(e.model_dump_json() for e in feodo.collect())

    otx = OtxCollector(
        OtxSettings(_env_file=None, api_key="test-key"),
        deduplicator=shared,
        publisher=FakePublisher(),
    )
    otx.fetch_pulses = lambda: [
        {
            "id": "p-1",
            "name": "pulse",
            "description": "c2 185.130.5.66",
            "modified": "2026-08-01T12:00:00",
            "indicators": [{"type": "IPv4", "indicator": "185.130.5.66"}],
        }
    ]
    payloads.extend(e.model_dump_json() for e in otx.collect())

    assert payloads
    results = _process(payloads)
    assert len(results) == len(payloads)
    for result in results:
        ProcessedEvent.model_validate(result)