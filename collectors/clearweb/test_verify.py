"""Verification tests for publisher, CLI, and ObservationEvent compatibility."""

import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

from app.models.events import ObservationEvent
from collectors.clearweb.config import ClearwebSettings
from collectors.clearweb.models import WebPageRecord
from collectors.clearweb.publisher import ClearwebPublisher, build_event
from collectors.darknet_paste.publisher import RedisPublisher as DarknetRedisPublisher


def test_publisher_uses_correct_queue():
    settings = ClearwebSettings()
    assert settings.redis_queue == "cti:ingestion:events"


def test_publisher_uses_rpush():
    settings = ClearwebSettings()
    client = MagicMock()
    publisher = ClearwebPublisher(settings, client=client)
    record = WebPageRecord(
        record_id="cw-test123",
        title="Test",
        source_url="http://test.com",
        content="test content",
    )
    event = build_event(record=record, content_hash="abc123")
    publisher.publish(event)
    client.rpush.assert_called_once()
    args, _ = client.rpush.call_args
    assert args[0] == "cti:ingestion:events"


def test_publisher_payload_is_json_string():
    settings = ClearwebSettings()
    client = MagicMock()
    publisher = ClearwebPublisher(settings, client=client)
    record = WebPageRecord(
        record_id="cw-test123",
        title="Test",
        source_url="http://test.com",
        content="test content",
    )
    event = build_event(record=record, content_hash="abc123")
    publisher.publish(event)
    _, kwargs = client.rpush.call_args
    payload = client.rpush.call_args[0][1]
    assert isinstance(payload, str)
    parsed = json.loads(payload)
    assert isinstance(parsed, dict)


def test_observation_event_schema_valid():
    record = WebPageRecord(
        record_id="cw-test123",
        title="Test Title",
        author="Author",
        source_url="http://test.com",
        content="test content with 192.168.1.1",
    )
    event = build_event(record=record, content_hash="abc123")
    event_dict = event.model_dump(mode="json")
    validated = ObservationEvent.model_validate(event_dict)
    assert validated.schema_version == "1.0"
    assert validated.source["name"] == "clearweb"
    assert validated.source["type"] == "clearweb"
    assert validated.content_hash.startswith("sha256:")
    assert validated.collector_version == "0.1.0"


def test_event_id_is_valid_uuid():
    record = WebPageRecord(
        record_id="cw-test123",
        title="Test",
        source_url="http://test.com",
        content="content",
    )
    event = build_event(record=record, content_hash="abc123")
    uuid.UUID(event.event_id)


def test_collected_at_is_datetime():
    record = WebPageRecord(
        record_id="cw-test123",
        title="Test",
        source_url="http://test.com",
        content="content",
    )
    event = build_event(record=record, content_hash="abc123")
    assert isinstance(event.collected_at, datetime)


def test_record_payload_contains_required_fields():
    record = WebPageRecord(
        record_id="cw-test123",
        title="Test Title",
        author="Author",
        source_url="http://test.com",
        content="test content",
        description="A test page",
        canonical_url="http://test.com/canonical",
        links=["http://link1.com", "http://link2.com"],
    )
    event = build_event(record=record, content_hash="abc123")
    assert "record_id" in event.record
    assert "title" in event.record
    assert "author" in event.record
    assert "content" in event.record
    assert "source_url" in event.record
    assert "description" in event.record
    assert "canonical_url" in event.record
    assert "links" in event.record


def test_indicators_attached_to_event():
    from collectors.darknet_paste.ioc_extractor import IocExtractor
    from collectors.darknet_paste.defanger import Defender

    content = "IP 192.168.1.100 and domain evil.example.com"
    extractor = IocExtractor()
    defender = Defender()
    indicators = extractor.extract(content)
    indicators = defender.defang_many(indicators)

    record = WebPageRecord(
        record_id="cw-test123",
        title="Test",
        source_url="http://test.com",
        content=content,
        indicators=indicators,
    )
    event = build_event(record=record, content_hash="abc123")
    assert len(event.indicators) > 0
    for ind in event.indicators:
        assert ind.defanged is True


def test_config_matches_darknet_paste_pattern():
    clearweb = ClearwebSettings()
    from collectors.darknet_paste.config import DarknetPasteSettings
    darknet = DarknetPasteSettings()

    assert clearweb.redis_host == darknet.redis_host
    assert clearweb.redis_port == darknet.redis_port
    assert clearweb.redis_queue == darknet.redis_queue
    assert clearweb.request_timeout_seconds == darknet.request_timeout_seconds
    assert clearweb.max_response_size_bytes == darknet.max_response_size_bytes
    assert clearweb.max_retries == darknet.max_retries
    assert clearweb.retry_backoff_seconds == darknet.retry_backoff_seconds
    assert clearweb.collector_version == darknet.collector_version


def test_cli_loads_settings():
    settings = ClearwebSettings()
    assert settings.collector_version == "0.1.0"
    assert settings.redis_queue == "cti:ingestion:events"


def test_cli_creates_collector():
    from collectors.clearweb.collector import ClearwebCollector
    settings = ClearwebSettings()
    collector = ClearwebCollector(settings)
    assert collector.name == "clearweb"
    assert hasattr(collector, "fetcher")
    assert hasattr(collector, "parser")
    assert hasattr(collector, "sanitizer")
    assert hasattr(collector, "extractor")
    assert hasattr(collector, "defender")
    assert hasattr(collector, "deduplicator")
    assert hasattr(collector, "publisher")


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
