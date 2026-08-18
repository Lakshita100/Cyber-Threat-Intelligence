"""AlienVault OTX collector — orchestrates fetch, parse, defang, dedupe and publish."""

import json
from datetime import UTC, datetime
from typing import Any

import requests
from tenacity import retry, stop_after_attempt, wait_exponential

from app.models.events import Indicator, ObservationEvent
from collectors.darknet_paste.dedupe import Deduplicator, RedisDeduplicator, content_hash
from collectors.darknet_paste.defanger import Defender

from .config import OtxSettings
from .errors import FetchError, InvalidConfigurationError
from .publisher import OtxPublisher, build_event

_OTX_TYPE_MAP = {
    "IPv4": "ipv4",
    "IPv6": "ipv6",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "email": "email",
    "FileHash-SHA256": "sha256",
    "FileHash-SHA1": "sha1",
    "FileHash-MD5": "md5",
    "CVE": "cve",
}

_CONFIDENCE = {
    "ipv4": 0.9,
    "ipv6": 0.9,
    "domain": 0.9,
    "onion": 0.9,
    "url": 0.9,
    "email": 0.85,
    "md5": 0.95,
    "sha1": 0.95,
    "sha256": 0.95,
    "cve": 0.98,
}


def _map_type(otx_type: str) -> str:
    """Map an OTX indicator type to the platform indicator vocabulary."""
    return _OTX_TYPE_MAP.get(otx_type, otx_type.lower())


def _pulse_content(pulse: dict[str, Any]) -> str:
    """Canonical serialized form of a pulse used for deduplication."""
    indicators = sorted(
        str(item.get("indicator") or "") for item in pulse.get("indicators") or []
    )
    return json.dumps(
        {
            "name": pulse.get("name"),
            "description": pulse.get("description"),
            "indicators": indicators,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


class OtxCollector:
    """Pipeline orchestrator for the AlienVault OTX collector.

    Flow: fetch subscribed pulses -> parse indicators -> defang ->
    deduplicate -> publish.

    Deduplicated content is skipped: it must not produce a new downstream
    intelligence event.
    """

    name = "otx"

    def __init__(
        self,
        settings: OtxSettings,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
        publisher: OtxPublisher | None = None,
    ) -> None:
        self.settings = settings
        self.deduplicator = deduplicator or Deduplicator()
        self.publisher = publisher or OtxPublisher(settings)
        self.defender = Defender()

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    def _get_json(self, url: str) -> dict[str, Any]:
        response = requests.get(
            url,
            headers={
                "X-OTX-API-KEY": self.settings.api_key,
                "User-Agent": f"cti-otx/{self.settings.collector_version}",
            },
            timeout=self.settings.request_timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise FetchError("OTX API returned a non-object payload")
        return data

    def fetch_pulses(self) -> list[dict[str, Any]]:
        """Fetch subscribed pulses across up to ``max_pages`` pages."""
        if not self.settings.api_key:
            raise InvalidConfigurationError("OTX_API_KEY is not configured")

        pulses: list[dict[str, Any]] = []
        url: str | None = self.settings.api_base_url
        page = 0

        while url and page < self.settings.max_pages:
            data = self._get_json(url)
            pulses.extend(data.get("results") or [])
            url = data.get("next")
            page += 1

        return pulses

    def collect(self) -> list[ObservationEvent]:
        """Fetch all subscribed pulses and return observation events."""
        events: list[ObservationEvent] = []
        pulses = self.fetch_pulses()
        collected_at = datetime.now(UTC)

        for pulse in pulses:
            if not pulse.get("id"):
                continue

            indicators = self._parse_indicators(pulse.get("indicators") or [])
            if not indicators:
                continue

            digest = content_hash(_pulse_content(pulse))
            if self.deduplicator.is_duplicate(_pulse_content(pulse)):
                continue
            self.deduplicator.mark(_pulse_content(pulse))

            event = build_event(
                pulse=pulse,
                indicators=indicators,
                content_hash=digest,
                collected_at=collected_at,
            )
            self.publisher.publish(event)
            events.append(event)

        return events

    def _parse_indicators(self, raw_indicators: list[Any]) -> list[Indicator]:
        indicators: list[Indicator] = []
        seen: set[tuple[str, str]] = set()

        for item in raw_indicators:
            if not isinstance(item, dict):
                continue
            raw_value = item.get("indicator")
            if not raw_value:
                continue
            type_ = _map_type(str(item.get("type") or ""))
            value = str(raw_value).strip()
            if not value:
                continue

            key = (type_, value)
            if key in seen:
                continue
            seen.add(key)

            indicator = Indicator(
                type=type_,
                value=value,
                confidence=_CONFIDENCE.get(type_, 0.9),
                defanged=False,
            )
            indicators.append(self.defender.defang(indicator))

        return indicators

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["OtxCollector"]