"""Extraction stage: discover indicators from raw event content.

Re-runs extraction on the collected content so indicators that the
collector's parser missed are still captured, then merges them with the
indicators already attached to the event. Extraction records presence; it
is not a threat verdict.
"""

from app.models.events import Indicator, ObservationEvent

from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.ioc_extractor import IocExtractor

_INDICATOR_KEYS = ("type", "value")


class ExtractionService:
    """Merges event-attached indicators with freshly extracted ones."""

    def __init__(self) -> None:
        self._extractor = IocExtractor()
        self._defender = Defender()

    def extract(self, event: ObservationEvent) -> list[Indicator]:
        content = str(event.record.get("content") or "")
        extracted = self._extractor.extract(content) if content else []
        extracted = [
            self._defender.defang(i) if not i.defanged else i for i in extracted
        ]

        seen: set[tuple[str, str]] = set()
        merged: list[Indicator] = []

        for indicator in [*event.indicators, *extracted]:
            key = (indicator.type, indicator.value)
            if key in seen:
                continue
            seen.add(key)
            merged.append(indicator)

        return merged


__all__ = ["ExtractionService"]