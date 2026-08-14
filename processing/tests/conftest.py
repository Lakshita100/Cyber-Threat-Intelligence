from datetime import UTC, datetime

from app.models.events import Indicator, ObservationEvent


def _event(**overrides) -> ObservationEvent:
    base = ObservationEvent(
        event_id="evt-pipe-1",
        source={"name": "darknet_paste", "type": "darknet", "url": "http://x.invalid/"},
        collected_at=datetime.now(UTC),
        record={
            "record_id": "p-1",
            "title": "leak",
            "content": "CVE-2024-1234 exposed 192[.]168[.]1[.]1",
        },
        indicators=[
            Indicator(type="cve", value="CVE-2024-1234", confidence=0.98)
        ],
        content_hash="sha256:abc",
    )
    return base.model_copy(deep=True, update=overrides)


__all__ = ["_event"]