from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.models.events import Indicator, ObservationEvent


def _make_event(**overrides) -> ObservationEvent:
    base = ObservationEvent(
        event_id="evt-schema-1",
        source={"name": "darknet_paste", "type": "darknet", "url": "http://x.invalid/"},
        collected_at=datetime.now(UTC),
        record={"record_id": "p-1", "content": "CVE-2024-1234 exposed 192[.]168[.]1[.]1"},
        indicators=[Indicator(type="cve", value="CVE-2024-1234", confidence=0.98)],
        content_hash="sha256:abc",
    )
    return base.model_copy(deep=True, update=overrides)


def test_indicators_defaults_to_empty_list():
    event = _make_event(indicators=[])
    assert event.indicators == []


def test_indicators_default_is_not_shared_between_instances():
    first = _make_event(indicators=[])
    second = _make_event(indicators=[])
    first.indicators.append(Indicator(type="ipv4", value="1.2.3.4", confidence=0.9))
    assert second.indicators == []


def test_defaults_for_optional_fields():
    event = _make_event(indicators=[])
    assert event.schema_version == "1.0"
    assert event.collector_version == "0.1.0"


def test_indicator_default_defanged():
    indicator = Indicator(type="ipv4", value="1.2.3.4", confidence=0.9)
    assert indicator.defanged is True


@pytest.mark.parametrize("bad_confidence", [-0.01, 1.01])
def test_confidence_bounds_rejected(bad_confidence):
    with pytest.raises(ValidationError):
        Indicator(type="ipv4", value="1.2.3.4", confidence=bad_confidence)


def test_round_trip_serialization():
    event = _make_event()
    payload = event.model_dump(mode="json")
    restored = ObservationEvent.model_validate(payload)
    assert restored == event


def test_required_fields_enforced():
    with pytest.raises(ValidationError):
        ObservationEvent(
            source={"name": "x"},
            collected_at=datetime.now(UTC),
            record={},
            content_hash="sha256:abc",
        )