import json
import uuid
from datetime import datetime
from unittest.mock import MagicMock

import pytest
import requests

from app.models.events import Indicator, ObservationEvent
from collectors.darknet_paste.dedupe import Deduplicator
from collectors.feodo.collector import FEODO_FEED_URL, FeodoCollector
from collectors.feodo.config import FeodoSettings
from collectors.feodo.errors import FetchError
from collectors.feodo.publisher import FeodoPublisher, build_event

FEED_RECORD = {
    "ip_address": "185.130.5.66",
    "port": 443,
    "status": "online",
    "hostname": "fritzbox.example.com",
    "malware": "QakBot",
    "as_name": "Example-AS",
    "as_number": 64512,
    "first_seen": "2026-08-01 12:00:00",
}


class FakePublisher:
    def __init__(self) -> None:
        self.published: list[ObservationEvent] = []

    def publish(self, event: ObservationEvent) -> None:
        self.published.append(event)


def _collector(records=None, *, settings=None):
    settings = settings or FeodoSettings(_env_file=None)
    publisher = FakePublisher()
    collector = FeodoCollector(settings, deduplicator=Deduplicator(), publisher=publisher)
    if records is not None:
        collector.fetch_feed = lambda: records
    return collector


def test_collect_emits_defanged_ipv4_event():
    collector = _collector([FEED_RECORD])
    events = collector.collect()
    assert len(events) == 1
    event = events[0]
    assert isinstance(event, ObservationEvent)
    assert event.source["name"] == "feodo_tracker"
    assert event.source["type"] == "clearweb"
    ipv4s = [i for i in event.indicators if i.type == "ipv4"]
    assert ipv4s and ipv4s[0].value == "185[.]130[.]5[.]66"
    assert ipv4s[0].defanged is True


def test_collect_detects_ipv6():
    record = {**FEED_RECORD, "ip_address": "2001:db8::1"}
    event = _collector([record]).collect()[0]
    types = {i.type for i in event.indicators}
    assert "ipv6" in types


def test_collect_hostname_typed_onion_or_domain():
    onion = {**FEED_RECORD, "hostname": "c2abuse.onion"}
    domain = {**FEED_RECORD, "hostname": "c2.example.com"}
    onion_types = {i.type for i in _collector([onion]).collect()[0].indicators}
    domain_types = {i.type for i in _collector([domain]).collect()[0].indicators}
    assert "onion" in onion_types
    assert "domain" in domain_types
    domain_ind = next(
        i for i in _collector([domain]).collect()[0].indicators if i.type == "domain"
    )
    assert domain_ind.value == "c2[.]example[.]com"


def test_collect_skips_records_without_ip():
    events = _collector([{**FEED_RECORD, "ip_address": None}]).collect()
    assert events == []


def test_collect_confidence_reflects_status():
    online = _collector([{**FEED_RECORD, "status": "online"}]).collect()[0]
    offline = _collector([{**FEED_RECORD, "status": "offline"}]).collect()[0]
    assert online.indicators[0].confidence == 0.9
    assert offline.indicators[0].confidence == 0.5


def test_collect_records_are_stable():
    first = _collector([{**FEED_RECORD}]).collect()[0]
    second = _collector([{**FEED_RECORD}]).collect()[0]
    assert first.content_hash == second.content_hash
    assert first.record["record_id"] == "feodo_185.130.5.66"
    assert first.content_hash.startswith("sha256:")


def test_events_conform_to_observation_event_schema():
    raw = _collector([FEED_RECORD]).collect()[0].model_dump(mode="json")
    restored = ObservationEvent.model_validate(raw)
    assert isinstance(restored.indicators[0], Indicator)


def test_collect_deduplicates_repeat_records():
    collector = _collector([FEED_RECORD, FEED_RECORD])
    events = collector.collect()
    assert len(events) == 1


def test_collect_skips_duplicate_across_runs_with_shared_store():
    shared = Deduplicator()
    publisher = FakePublisher()
    first = FeodoCollector(
        FeodoSettings(_env_file=None), deduplicator=shared, publisher=publisher
    )
    second = FeodoCollector(
        FeodoSettings(_env_file=None), deduplicator=shared, publisher=publisher
    )
    first.fetch_feed = lambda: [FEED_RECORD]
    second.fetch_feed = lambda: [FEED_RECORD]

    assert len(first.collect()) == 1
    assert second.collect() == []
    assert len(publisher.published) == 1


def test_fetch_feed_rejects_non_list_payload(monkeypatch):
    collector = _collector()

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"not": "a list"}

    monkeypatch.setattr("collectors.feodo.collector.requests.get", lambda *a, **k: FakeResponse())
    with pytest.raises(FetchError):
        collector.fetch_feed()


def test_fetch_feed_raises_on_http_error(monkeypatch):
    collector = _collector()

    def boom(*args, **kwargs):
        raise requests.exceptions.HTTPError("502")

    monkeypatch.setattr("collectors.feodo.collector.requests.get", boom)
    with pytest.raises(requests.exceptions.HTTPError):
        collector.fetch_feed()


def test_publisher_uses_rpush_and_shared_queue():
    settings = FeodoSettings(_env_file=None)
    client = MagicMock()
    publisher = FeodoPublisher(settings, client=client)
    event = build_event(
        record={"record_id": "feodo_1.2.3.4", "title": "t"},
        indicators=[],
        content_hash="abc123",
    )
    publisher.publish(event)
    client.rpush.assert_called_once()
    assert client.rpush.call_args[0][0] == "cti:ingestion:events"


def test_publisher_payload_is_json_string():
    settings = FeodoSettings(_env_file=None)
    client = MagicMock()
    publisher = FeodoPublisher(settings, client=client)
    event = build_event(
        record={"record_id": "feodo_1.2.3.4", "title": "t"},
        indicators=[],
        content_hash="abc123",
    )
    publisher.publish(event)
    payload = client.rpush.call_args[0][1]
    assert isinstance(payload, str)
    assert isinstance(json.loads(payload), dict)


def test_config_matches_darknet_paste_pattern():
    from collectors.darknet_paste.config import DarknetPasteSettings

    feodo = FeodoSettings(_env_file=None)
    darknet = DarknetPasteSettings(_env_file=None)

    assert feodo.redis_host == darknet.redis_host
    assert feodo.redis_port == darknet.redis_port
    assert feodo.redis_queue == darknet.redis_queue
    assert feodo.redis_connect_timeout_seconds == darknet.redis_connect_timeout_seconds
    assert feodo.redis_timeout_seconds == darknet.redis_timeout_seconds
    assert feodo.collector_version == darknet.collector_version


def test_event_id_is_valid_uuid():
    collector = _collector([FEED_RECORD])
    uuid.UUID(collector.collect()[0].event_id)


def test_collected_at_is_datetime():
    collector = _collector([FEED_RECORD])
    assert isinstance(collector.collect()[0].collected_at, datetime)


def test_feed_url_is_abuse_ch_blocklist():
    assert FEODO_FEED_URL == "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))