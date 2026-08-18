"""Feodo Tracker collector — fetch, parse, defang, dedupe and publish."""

import json
from datetime import UTC, datetime
from typing import Any

import requests
from tenacity import retry, stop_after_attempt, wait_exponential

from app.models.events import Indicator, ObservationEvent
from collectors.common.utils import defang_domain, defang_ip
from collectors.darknet_paste.dedupe import Deduplicator, RedisDeduplicator, content_hash

from .config import FEODO_DEFAULT_FEED_URL, FeodoSettings
from .errors import FetchError
from .publisher import FeodoPublisher, build_event

FEODO_FEED_URL = FEODO_DEFAULT_FEED_URL


class FeodoCollector:
    """Pipeline orchestrator for the Feodo Tracker collector.

    Flow: fetch the Abuse.ch ipblocklist feed -> parse records -> defang
    indicators -> deduplicate -> publish.

    Deduplicated records are skipped: they must not produce a new downstream
    intelligence event.
    """

    name = "feodo_tracker"

    def __init__(
        self,
        settings: FeodoSettings | None = None,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
        publisher: FeodoPublisher | None = None,
    ) -> None:
        self.settings = settings or FeodoSettings()
        self.deduplicator = deduplicator or Deduplicator()
        self.publisher = publisher or FeodoPublisher(self.settings)

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    def fetch_feed(self) -> list[dict[str, Any]]:
        """Fetch the Feodo Tracker JSON feed with automatic retry logic."""
        response = requests.get(
            self.settings.feed_url,
            timeout=self.settings.request_timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, list):
            raise FetchError(f"expected a JSON array, received: {type(data)}")
        return data

    def collect(self) -> list[ObservationEvent]:
        """Scrape the Feodo feed and return normalized observation events."""
        events: list[ObservationEvent] = []
        collected_at = datetime.now(UTC)

        for record in self.fetch_feed():
            event = self._build_event(record, collected_at)
            if event is None:
                continue
            events.append(event)
            self.publisher.publish(event)

        return events

    def _build_event(
        self,
        record: dict[str, Any],
        collected_at: datetime,
    ) -> ObservationEvent | None:
        ip = record.get("ip_address")
        if not ip:
            return None

        serialized = json.dumps(record, sort_keys=True, default=str)
        if self.deduplicator.is_duplicate(serialized):
            return None
        self.deduplicator.mark(serialized)

        status = record.get("status", "offline")
        confidence = 0.9 if status == "online" else 0.5
        indicators = self._build_indicators(record, str(ip), confidence)

        record_payload: dict[str, Any] = {
            "record_id": f"feodo_{ip}",
            "title": f"Feodo Tracker C2: {ip}",
            "content_clean": (
                f"Malware: {record.get('malware')}, Status: {status}, "
                f"Port: {record.get('port')}, AS: {record.get('as_name')} ({record.get('as_number')})"
            ),
            "published_at": record.get("first_seen"),
            "author": "abuse.ch",
            "source_url": self.settings.feed_url,
            "raw_metadata": record,
        }

        return build_event(
            record=record_payload,
            indicators=indicators,
            content_hash=content_hash(serialized),
            collected_at=collected_at,
        )

    @staticmethod
    def _build_indicators(record: dict[str, Any], ip: str, confidence: float) -> list[Indicator]:
        indicators: list[Indicator] = []

        ip_type = "ipv6" if ":" in ip else "ipv4"
        indicators.append(
            Indicator(
                type=ip_type,
                value=defang_ip(ip),
                confidence=confidence,
                defanged=True,
            )
        )

        hostname = record.get("hostname")
        if hostname and str(hostname).strip():
            hostname_str = str(hostname).strip()
            ind_type = "onion" if hostname_str.endswith(".onion") else "domain"
            indicators.append(
                Indicator(
                    type=ind_type,
                    value=defang_domain(hostname_str),
                    confidence=confidence,
                    defanged=True,
                )
            )

        return indicators

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["FeodoCollector"]