from unittest.mock import MagicMock

import pytest

import collectors.darknet_paste.collector as collector_module
from app.models.events import ObservationEvent
from collectors.darknet_paste.collector import DarknetPasteCollector
from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_paste.dedupe import Deduplicator
from collectors.darknet_paste.errors import FetchError, TorUnavailableError


@pytest.fixture(autouse=True)
def _no_tor_check(monkeypatch):
    monkeypatch.setattr(collector_module, "ensure_tor", lambda settings: None)


def _settings(seed_urls=None) -> DarknetPasteSettings:
    return DarknetPasteSettings(seed_urls=seed_urls or ["http://sitename.onion/paste/1"])


def _collector(settings, html="<html><body><p>target 203.0.113.7</p></body></html>", dedupe=None):
    collector = DarknetPasteCollector(settings, deduplicator=dedupe or Deduplicator())
    collector.fetcher = MagicMock()
    collector.fetcher.fetch.return_value = html
    collector.publisher = MagicMock()
    collector.publisher.publish.side_effect = None
    return collector


def test_collect_publishes_normalized_event():
    collector = _collector(_settings())
    events = collector.collect()
    assert len(events) == 1
    event = events[0]
    assert isinstance(event, ObservationEvent)
    collector.publisher.publish.assert_called_once_with(event)
    assert event.source["name"] == "darknet_paste"
    assert any(i.type == "ipv4" for i in event.indicators)
    assert all(i.defanged for i in event.indicators)


def test_collect_defangs_indicators():
    collector = _collector(_settings())
    events = collector.collect()
    ipv4s = [i for i in events[0].indicators if i.type == "ipv4"]
    assert ipv4s[0].value == "203[.]0[.]113[.]7"


def test_collect_skips_duplicate_content():
    settings = _settings(seed_urls=["http://sitename.onion/paste/1", "http://sitename.onion/paste/2"])
    collector = _collector(settings)
    events = collector.collect()
    assert len(events) == 1
    assert collector.publisher.publish.call_count == 1


def test_collect_skips_duplicate_content_across_runs_with_shared_store():
    settings = _settings(seed_urls=["http://sitename.onion/paste/1"])
    shared_dedupe = Deduplicator()
    first = _collector(settings, dedupe=shared_dedupe)
    second = _collector(settings, dedupe=shared_dedupe)

    first_events = first.collect()
    second_events = second.collect()

    assert len(first_events) == 1
    assert first.publisher.publish.call_count == 1
    assert second_events == []
    assert second.publisher.publish.call_count == 0


def test_collect_fails_closed_when_tor_unavailable(monkeypatch):
    settings = _settings()
    collector = _collector(settings)

    monkeypatch.setattr(
        collector_module,
        "ensure_tor",
        lambda settings: (_ for _ in ()).throw(TorUnavailableError("tor down")),
    )
    with pytest.raises(TorUnavailableError):
        collector.collect()
    collector.publisher.publish.assert_not_called()


def test_collect_continues_after_fetch_error():
    settings = _settings(
        seed_urls=["http://sitename.onion/paste/bad", "http://sitename.onion/paste/good"]
    )
    collector = _collector(settings)
    collector.fetcher.fetch.side_effect = [
        FetchError("fetch failed"),
        "<html><body><p>ok 203.0.113.9</p></body></html>",
    ]
    events = collector.collect()
    assert len(events) == 1
    assert events[0].record["source_url"] == "http://sitename.onion/paste/good"