import json
import uuid
from datetime import datetime
from unittest.mock import MagicMock

import pytest

from app.models.events import Indicator, ObservationEvent
from collectors.darknet_paste.dedupe import Deduplicator
from collectors.otx.collector import OtxCollector
from collectors.otx.config import OtxSettings
from collectors.otx.errors import FetchError, InvalidConfigurationError
from collectors.otx.publisher import OtxPublisher, build_event

PULSE = {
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


class FakePublisher:
    def __init__(self) -> None:
        self.published: list[ObservationEvent] = []

    def publish(self, event: ObservationEvent) -> None:
        self.published.append(event)


def _collector(pulses=None, *, settings=None):
    settings = settings or OtxSettings(_env_file=None, api_key="test-key")
    publisher = FakePublisher()
    collector = OtxCollector(settings, deduplicator=Deduplicator(), publisher=publisher)
    if pulses is not None:
        collector.fetch_pulses = lambda: pulses
    return collector


def test_collect_emits_defanged_event():
    collector = _collector([PULSE])
    events = collector.collect()
    assert len(events) == 1
    event = events[0]
    assert isinstance(event, ObservationEvent)
    assert event.source["name"] == "otx"
    assert event.source["type"] == "clearweb"
    assert event.record["record_id"] == "otx_pulse-001"
    assert event.record["title"] == "Malware Campaign Alpha"
    for indicator in event.indicators:
        assert indicator.defanged is True


def test_indicator_types_map_to_platform_vocabulary():
    collector = _collector([PULSE])
    event = collector.collect()[0]
    types = {i.type for i in event.indicators}
    assert types == {"ipv4", "domain", "sha256"}


def test_indicator_values_are_defanged():
    collector = _collector([PULSE])
    event = collector.collect()[0]
    ipv4 = next(i for i in event.indicators if i.type == "ipv4")
    domain = next(i for i in event.indicators if i.type == "domain")
    assert ipv4.value == "185[.]130[.]5[.]66"
    assert domain.value == "evil[.]example[.]com"


def test_collect_skips_pulse_without_id():
    collector = _collector([{**PULSE, "id": None}, PULSE])
    events = collector.collect()
    assert len(events) == 1


def test_collect_skips_pulse_without_indicators():
    collector = _collector([{**PULSE, "indicators": []}])
    assert collector.collect() == []


def test_collect_deduplicates_repeat_content():
    collector = _collector([PULSE, PULSE])
    events = collector.collect()
    assert len(events) == 1


def test_collect_skips_duplicate_across_runs_with_shared_store():
    shared = Deduplicator()
    publisher = FakePublisher()
    settings = OtxSettings(_env_file=None, api_key="test-key")
    first = OtxCollector(settings, deduplicator=shared, publisher=publisher)
    second = OtxCollector(settings, deduplicator=shared, publisher=publisher)
    first.fetch_pulses = lambda: [PULSE]
    second.fetch_pulses = lambda: [PULSE]

    assert len(first.collect()) == 1
    assert second.collect() == []
    assert len(publisher.published) == 1


def test_events_conform_to_observation_event_schema():
    collector = _collector([PULSE])
    raw = collector.collect()[0].model_dump(mode="json")
    restored = ObservationEvent.model_validate(raw)
    assert isinstance(restored.indicators[0], Indicator)
    assert restored.schema_version == "1.0"
    assert restored.content_hash.startswith("sha256:")


def test_event_id_is_valid_uuid():
    collector = _collector([PULSE])
    uuid.UUID(collector.collect()[0].event_id)


def test_collected_at_is_datetime():
    collector = _collector([PULSE])
    assert isinstance(collector.collect()[0].collected_at, datetime)


def test_publisher_publishes_to_shared_queue():
    collector = _collector([PULSE])
    collector.collect()
    assert len(collector.publisher.published) == 1


def test_fetch_pulses_requires_api_key(monkeypatch):
    collector = _collector()
    collector.settings.api_key = ""
    with pytest.raises(InvalidConfigurationError):
        collector.fetch_pulses()


def test_fetch_pulses_rejects_non_dict_payload(monkeypatch):
    collector = _collector()

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return ["not", "a", "dict"]

    monkeypatch.setattr(
        "collectors.otx.collector.requests.get", lambda *a, **k: FakeResponse()
    )
    with pytest.raises(FetchError):
        collector.fetch_pulses()


def test_fetch_pulses_raises_on_http_error(monkeypatch):
    import requests

    collector = _collector()

    def boom(*args, **kwargs):
        raise requests.exceptions.HTTPError("401")

    monkeypatch.setattr("collectors.otx.collector.requests.get", boom)
    with pytest.raises(requests.exceptions.HTTPError):
        collector.fetch_pulses()


def test_publisher_uses_rpush_and_shared_queue():
    settings = OtxSettings(_env_file=None)
    client = MagicMock()
    publisher = OtxPublisher(settings, client=client)
    event = build_event(pulse=PULSE, indicators=[], content_hash="abc123")
    publisher.publish(event)
    client.rpush.assert_called_once()
    assert client.rpush.call_args[0][0] == "cti:ingestion:events"


def test_publisher_payload_is_json_string():
    settings = OtxSettings(_env_file=None)
    client = MagicMock()
    publisher = OtxPublisher(settings, client=client)
    event = build_event(pulse=PULSE, indicators=[], content_hash="abc123")
    publisher.publish(event)
    payload = client.rpush.call_args[0][1]
    assert isinstance(payload, str)
    assert isinstance(json.loads(payload), dict)


def test_config_matches_darknet_paste_pattern():
    from collectors.darknet_paste.config import DarknetPasteSettings

    otx = OtxSettings(_env_file=None)
    darknet = DarknetPasteSettings(_env_file=None)

    assert otx.redis_host == darknet.redis_host
    assert otx.redis_port == darknet.redis_port
    assert otx.redis_queue == darknet.redis_queue
    assert otx.request_timeout_seconds == darknet.request_timeout_seconds
    assert otx.max_retries == darknet.max_retries
    assert otx.retry_backoff_seconds == darknet.retry_backoff_seconds
    assert otx.collector_version == darknet.collector_version


def test_api_key_reads_from_env_prefix():
    settings = OtxSettings(_env_file=None, api_key="env-key")
    assert settings.api_key == "env-key"
    assert settings.api_base_url.startswith("https://otx.alienvault.com")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))