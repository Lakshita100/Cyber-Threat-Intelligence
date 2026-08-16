"""Verification tests for publisher, CLI, and ObservationEvent compatibility."""

import json
import uuid
from datetime import datetime
from unittest.mock import MagicMock

from app.models.events import ObservationEvent
from collectors.darkweb.config import DarkwebSettings
from collectors.darkweb.models import OnionPageRecord
from collectors.darkweb.publisher import DarkwebPublisher, build_event


def _record() -> OnionPageRecord:
    return OnionPageRecord(
        record_id="dw-test123",
        title="Test",
        query="test query",
        engine="eng",
        source_url="http://abc.onion/page1",
        content="test content",
    )


def test_publisher_uses_correct_queue():
    settings = DarkwebSettings()
    assert settings.redis_queue == "cti:ingestion:events"


def test_publisher_uses_rpush():
    settings = DarkwebSettings()
    client = MagicMock()
    publisher = DarkwebPublisher(settings, client=client)
    event = build_event(record=_record(), content_hash="abc123")
    publisher.publish(event)
    client.rpush.assert_called_once()
    args, _ = client.rpush.call_args
    assert args[0] == "cti:ingestion:events"


def test_publisher_payload_is_json_string():
    settings = DarkwebSettings()
    client = MagicMock()
    publisher = DarkwebPublisher(settings, client=client)
    event = build_event(record=_record(), content_hash="abc123")
    publisher.publish(event)
    payload = client.rpush.call_args[0][1]
    assert isinstance(payload, str)
    parsed = json.loads(payload)
    assert isinstance(parsed, dict)


def test_observation_event_schema_valid():
    event = build_event(record=_record(), content_hash="abc123")
    event_dict = event.model_dump(mode="json")
    validated = ObservationEvent.model_validate(event_dict)
    assert validated.schema_version == "1.0"
    assert validated.source["name"] == "darkweb"
    assert validated.source["type"] == "darkweb"
    assert validated.content_hash.startswith("sha256:")
    assert validated.collector_version == "0.1.0"


def test_event_id_is_valid_uuid():
    event = build_event(record=_record(), content_hash="abc123")
    uuid.UUID(event.event_id)


def test_collected_at_is_datetime():
    event = build_event(record=_record(), content_hash="abc123")
    assert isinstance(event.collected_at, datetime)


def test_record_payload_contains_required_fields():
    event = build_event(record=_record(), content_hash="abc123")
    assert "record_id" in event.record
    assert "title" in event.record
    assert "query" in event.record
    assert "engine" in event.record
    assert "content" in event.record
    assert "source_url" in event.record
    assert "links" in event.record


def test_indicators_attached_to_event():
    from collectors.darknet_paste.defanger import Defender
    from collectors.darknet_paste.ioc_extractor import IocExtractor

    content = "IP 192.168.1.100 and domain evil.example.com"
    extractor = IocExtractor()
    defender = Defender()
    indicators = extractor.extract(content)
    indicators = defender.defang_many(indicators)

    record = OnionPageRecord(
        record_id="dw-test123",
        title="Test",
        source_url="http://abc.onion/page1",
        content=content,
        indicators=indicators,
    )
    event = build_event(record=record, content_hash="abc123")
    assert len(event.indicators) > 0
    for ind in event.indicators:
        assert ind.defanged is True


def test_config_matches_platform_defaults():
    darkweb = DarkwebSettings(_env_file=None)
    from collectors.darknet_paste.config import DarknetPasteSettings

    darknet = DarknetPasteSettings(_env_file=None)

    assert darkweb.tor_socks_url == darknet.tor_socks_url
    assert darkweb.tor_check_timeout_seconds == darknet.tor_check_timeout_seconds
    assert darkweb.redis_host == darknet.redis_host
    assert darkweb.redis_port == darknet.redis_port
    assert darkweb.redis_queue == darknet.redis_queue
    assert darkweb.redis_connect_timeout_seconds == darknet.redis_connect_timeout_seconds
    assert darkweb.redis_timeout_seconds == darknet.redis_timeout_seconds
    assert darkweb.max_response_size_bytes == darknet.max_response_size_bytes
    assert darkweb.max_retries == darknet.max_retries
    assert darkweb.retry_backoff_seconds == darknet.retry_backoff_seconds
    assert darkweb.collector_version == darknet.collector_version


def test_cli_loads_settings():
    settings = DarkwebSettings()
    assert settings.collector_version == "0.1.0"
    assert settings.redis_queue == "cti:ingestion:events"
    assert settings.redis_dedup_key == "cti:dedup:darkweb_hashes"


def test_cli_creates_collector():
    from collectors.darkweb.collector import DarkwebCollector

    settings = DarkwebSettings()
    collector = DarkwebCollector(settings, deduplicator=None)
    assert collector.name == "darkweb"
    assert hasattr(collector, "fetcher")
    assert hasattr(collector, "search_client")
    assert hasattr(collector, "sanitizer")
    assert hasattr(collector, "extractor")
    assert hasattr(collector, "defender")
    assert hasattr(collector, "deduplicator")
    assert hasattr(collector, "publisher")


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-v"]))