from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from app.models.events import Indicator, ObservationEvent
from pydantic import ValidationError

from processing.ingestion import tasks
from processing.ingestion.tasks import dispatch_ingestion_queue, ingest_event


def _sample_event() -> ObservationEvent:
    return ObservationEvent(
        event_id="evt-001",
        source={"name": "darknet_paste", "type": "darknet", "url": "http://x.invalid/"},
        collected_at=datetime.now(timezone.utc),
        record={"record_id": "p-1", "title": "leak"},
        indicators=[
            Indicator(type="ipv4", value="45[.]84[.]107[.]174", confidence=0.9)
        ],
        content_hash="sha256:abc",
    )


def test_ingest_event_validates_shared_contract():
    event = _sample_event()
    result = ingest_event.run(event.model_dump_json())
    assert result == "evt-001"


def test_ingest_event_rejects_invalid_payload():
    invalid = '{"event_id": "evt-bad", "source": "not-a-dict"}'
    with pytest.raises(ValidationError):
        ingest_event.run(invalid)


def test_dispatch_ingestion_queue_drains_source_queue(monkeypatch):
    event = _sample_event()
    payload = event.model_dump_json()

    queue_items: list[str] = [payload]
    fake_client = MagicMock()
    fake_client.lpop.side_effect = lambda _key: (
        queue_items.pop(0) if queue_items else None
    )

    fake_redis_class = MagicMock(return_value=fake_client)
    monkeypatch.setattr(tasks.redis, "Redis", fake_redis_class)

    dispatched: list[str] = []
    monkeypatch.setattr(ingest_event, "delay", lambda p: dispatched.append(p))

    count = dispatch_ingestion_queue.run()

    assert count == 1
    assert dispatched == [payload]
    fake_client.close.assert_called_once()
