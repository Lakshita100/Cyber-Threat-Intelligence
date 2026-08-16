from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from app.models.events import Indicator, ObservationEvent
from processing.ingestion import tasks
from processing.ingestion.tasks import dispatch_ingestion_queue, ingest_event


def _sample_event() -> ObservationEvent:
    return ObservationEvent(
        event_id="evt-001",
        source={"name": "darknet_paste", "type": "darknet", "url": "http://x.invalid/"},
        collected_at=datetime.now(UTC),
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
    assert fake_redis_class.call_args.kwargs["socket_connect_timeout"] == 5.0
    assert fake_redis_class.call_args.kwargs["socket_timeout"] == 30.0


def test_dead_letter_event_pushes_to_dead_letter_queue(monkeypatch):
    payload = _sample_event().model_dump_json()

    fake_client = MagicMock()
    fake_redis_class = MagicMock(return_value=fake_client)
    monkeypatch.setattr(tasks.redis, "Redis", fake_redis_class)

    tasks.dead_letter_event.run(payload, "request", "exc", "traceback")

    fake_client.rpush.assert_called_once_with(
        "cti:ingestion:dead_letter", payload
    )
    fake_client.close.assert_called_once()
    assert fake_redis_class.call_args.kwargs["socket_timeout"] == 30.0


def test_dead_letter_event_swallows_redis_failure(monkeypatch):
    import redis as redis_module

    fake_client = MagicMock()
    fake_client.rpush.side_effect = redis_module.RedisError("redis down")
    fake_redis_class = MagicMock(return_value=fake_client)
    monkeypatch.setattr(tasks.redis, "Redis", fake_redis_class)

    tasks.dead_letter_event.run("{}")

    fake_client.close.assert_called_once()


def test_enqueue_pipeline_wires_dead_letter_on_error(monkeypatch):
    payload = _sample_event().model_dump_json()
    recorded: dict = {}

    class FakeChain:
        def __init__(self, *sigs):
            recorded["handler"] = None
            recorded["applied"] = False

        def on_error(self, handler):
            recorded["handler"] = handler
            return self

        def apply_async(self):
            recorded["applied"] = True

    monkeypatch.setattr("celery.chain", lambda *sigs: FakeChain(*sigs))

    tasks._enqueue_pipeline(payload)

    assert recorded["applied"] is True
    assert recorded["handler"] is not None
    assert recorded["handler"].args == (payload,)


def test_process_event_retries_then_dead_letters_via_config():
    from processing.ingestion.pipeline import process_event

    assert process_event.max_retries == 3
    assert process_event.default_retry_delay == 30
    assert Exception in process_event.autoretry_for
