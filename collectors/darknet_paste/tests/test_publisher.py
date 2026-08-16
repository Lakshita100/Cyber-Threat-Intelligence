from unittest.mock import MagicMock

import pytest
import redis

from app.models.events import Indicator, ObservationEvent
from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_paste.errors import PublishError
from collectors.darknet_paste.models import PasteRecord
from collectors.darknet_paste.publisher import RedisPublisher, build_event


def _paste() -> PasteRecord:
    return PasteRecord(
        record_id="rec-1",
        title="Sample",
        author="author",
        source_url="http://sitename.onion/paste/1",
        content="body text",
        indicators=[
            Indicator(type="domain", value="example[.]com", confidence=0.9, defanged=True)
        ],
    )


def test_build_event_matches_shared_schema():
    event = build_event(paste=_paste(), content_hash="abcd1234")
    assert isinstance(event, ObservationEvent)
    assert event.schema_version == "1.0"
    assert event.content_hash == "sha256:abcd1234"
    assert event.source["name"] == "darknet_paste"
    assert event.source["type"] == "darknet"
    assert event.source["url"] == "http://sitename.onion/paste/1"
    assert event.collected_at is not None
    assert event.collector_version == "0.1.0"
    for indicator in event.indicators:
        assert indicator.defanged is True


def test_publish_rpush_to_queue():
    settings = DarknetPasteSettings(redis_host="localhost", redis_port=6379)
    client = MagicMock()
    publisher = RedisPublisher(settings, client=client)
    event = build_event(paste=_paste(), content_hash="abcd")

    publisher.publish(event)

    client.rpush.assert_called_once()
    args, _kwargs = client.rpush.call_args
    assert args[0] == "cti:ingestion:events"
    import json

    payload = json.loads(args[1])
    assert payload["event_id"] == event.event_id


def test_publish_error_propagates():
    settings = DarknetPasteSettings()
    client = MagicMock()
    client.rpush.side_effect = redis.ConnectionError("connection refused")
    publisher = RedisPublisher(settings, client=client)
    event = build_event(paste=_paste(), content_hash="abcd")

    with pytest.raises(PublishError):
        publisher.publish(event)