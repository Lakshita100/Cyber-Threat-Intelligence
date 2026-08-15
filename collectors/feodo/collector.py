import uuid
from datetime import datetime, timezone
from typing import Any

import requests
from tenacity import retry, stop_after_attempt, wait_exponential

from backend.app.models.events import Indicator, ObservationEvent
from collectors.common.base import BaseCollector
from collectors.common.utils import compute_hash, defang_domain, defang_ip

FEODO_FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


class FeodoCollector(BaseCollector):
    name = "feodo_tracker"

    def __init__(self, feed_url: str = FEODO_FEED_URL, timeout: int = 10):
        self.feed_url = feed_url
        self.timeout = timeout

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    def fetch_feed(self) -> list[dict[str, Any]]:
        """Fetches the Feodo Tracker JSON feed with automatic retry logic."""
        response = requests.get(self.feed_url, timeout=self.timeout)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, list):
            raise TypeError(f"Expected a JSON array, received: {type(data)}")
        return data

    def collect(self) -> list[dict[str, Any]]:
        """Scrapes Abuse.ch Feodo Tracker and returns normalized ObservationEvent dicts."""
        raw_records = self.fetch_feed()
        collected_at = datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []

        for record in raw_records:
            ip = record.get("ip_address")
            if not ip:
                continue

            status = record.get("status", "offline")
            confidence = 0.9 if status == "online" else 0.5

            indicators: list[Indicator] = []

            # 1. IP Indicator
            ip_type = "ipv6" if ":" in ip else "ipv4"
            indicators.append(
                Indicator(
                    type=ip_type,
                    value=defang_ip(ip),
                    confidence=confidence,
                    defanged=True,
                )
            )

            # 2. Hostname Indicator (if present)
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

            # Source metadata
            source = {
                "name": self.name,
                "type": "clearweb",
                "url": self.feed_url,
            }

            # Record details
            event_record = {
                "record_id": f"feodo_{ip}",
                "title": f"Feodo Tracker C2: {ip}",
                "content_clean": (
                    f"Malware: {record.get('malware')}, Status: {status}, "
                    f"Port: {record.get('port')}, AS: {record.get('as_name')} ({record.get('as_number')})"
                ),
                "published_at": record.get("first_seen"),
                "author": "abuse.ch",
                "raw_metadata": record,
            }

            # Construct normalized ObservationEvent
            event = ObservationEvent(
                schema_version="1.0",
                event_id=str(uuid.uuid4()),
                source=source,
                collected_at=collected_at,
                record=event_record,
                indicators=indicators,
                content_hash=compute_hash(record),
                collector_version="0.1.0",
            )

            events.append(event.model_dump(mode="json"))

        return events
