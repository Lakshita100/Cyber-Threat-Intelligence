"""Generic Clear Web Collector — orchestrates fetch, parse, sanitize, extract and publish."""

import structlog

from app.models.events import ObservationEvent
from collectors.darknet_paste.dedupe import Deduplicator, RedisDeduplicator, content_hash
from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.ioc_extractor import IocExtractor

from .config import ClearwebSettings
from .errors import CollectorError, FetchError
from .fetcher import ClearwebFetcher
from .parser import ClearwebParser
from .publisher import ClearwebPublisher, build_event
from .sanitizer import ClearwebSanitizer

logger = structlog.get_logger(__name__)


class ClearwebCollector:
    """Pipeline orchestrator for the Generic Clear Web Collector.

    Flow: fetch -> parse -> sanitize -> IOC extraction -> defang ->
    deduplicate -> publish.

    Deduplicated content is skipped: it must not produce a new downstream
    intelligence event.
    """

    name = "clearweb"

    def __init__(
        self,
        settings: ClearwebSettings,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
        publisher: ClearwebPublisher | None = None,
    ) -> None:
        self.settings = settings
        self.fetcher = ClearwebFetcher(settings)
        self.parser = ClearwebParser()
        self.sanitizer = ClearwebSanitizer()
        self.extractor = IocExtractor()
        self.defender = Defender()
        self.deduplicator = deduplicator or Deduplicator()
        self.publisher = publisher or ClearwebPublisher(settings)

    def collect(self) -> list[ObservationEvent]:
        """Fetch all seed URLs and return observation events."""
        events: list[ObservationEvent] = []
        for url in self.settings.seed_urls:
            try:
                event = self._process_url(url)
            except (FetchError, CollectorError):
                logger.exception("clearweb_fetch_failed", url=url)
                continue

            if event is None:
                continue

            events.append(event)
            logger.info(
                "clearweb_page_processed",
                url=url,
                record_id=event.record.get("record_id"),
                indicator_count=len(event.indicators),
            )
        return events

    def _process_url(self, url: str) -> ObservationEvent | None:
        """Fetch, sanitize, extract IoCs and publish a single URL."""
        html = self.fetcher.fetch(url)
        record = self.parser.parse(html, source_url=url)
        safe_text = self.sanitizer.sanitize(html)

        if not safe_text.strip():
            logger.info("clearweb_empty_skipped", url=url)
            return None

        digest = content_hash(safe_text)
        if self.deduplicator.is_duplicate(safe_text):
            logger.info("clearweb_duplicate_skipped", url=url, content_hash=digest)
            return None
        self.deduplicator.mark(safe_text)

        record.content = safe_text
        indicators = self.extractor.extract(safe_text)
        indicators = self.defender.defang_many(indicators)
        record.indicators = indicators

        event = build_event(record=record, content_hash=digest)
        self.publisher.publish(event)
        return event

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["ClearwebCollector"]
