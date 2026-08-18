"""RSS / security-blog collector — fetch, parse, sanitize, extract, publish."""

from urllib.parse import urlparse

import feedparser
import structlog

from app.models.events import ObservationEvent
from collectors.clearweb.sanitizer import ClearwebSanitizer
from collectors.darknet_paste.dedupe import (
    Deduplicator,
    RedisDeduplicator,
    content_hash,
)
from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.ioc_extractor import IocExtractor

from .config import RssSettings
from .errors import FetchError, InvalidUrlError, ResponseTooLargeError
from .fetcher import RssFetcher
from .models import ArticleRecord
from .parser import RssParser
from .publisher import RssPublisher, build_event

logger = structlog.get_logger(__name__)


class RssCollector:
    """Pipeline orchestrator for the RSS / security-blog collector.

    Flow: fetch each configured feed -> parse entries -> sanitize ->
    IOC extraction -> defang -> deduplicate -> publish.

    Deduplicated content is skipped: it must not produce a new downstream
    intelligence event.
    """

    name = "rss"

    def __init__(
        self,
        settings: RssSettings,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
        publisher: RssPublisher | None = None,
    ) -> None:
        self.settings = settings
        self.fetcher = RssFetcher(settings)
        self.parser = RssParser()
        self.sanitizer = ClearwebSanitizer()
        self.extractor = IocExtractor()
        self.defender = Defender()
        self.deduplicator = deduplicator or Deduplicator()
        self.publisher = publisher or RssPublisher(settings)

    def collect(self) -> list[ObservationEvent]:
        """Fetch all configured feeds and return observation events."""
        events: list[ObservationEvent] = []
        for source_name, feed_url in self._resolved_feeds():
            logger.info("rss_feed_start", url=feed_url, source=source_name)
            try:
                raw = self.fetcher.fetch(feed_url)
            except (FetchError, InvalidUrlError, ResponseTooLargeError) as exc:
                logger.warning(
                    "rss_feed_fetch_failed",
                    url=feed_url,
                    source=source_name,
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                continue

            feed = feedparser.parse(raw)
            entries = feed.get("entries") or []
            if not entries:
                logger.warning(
                    "rss_feed_no_entries",
                    url=feed_url,
                    source=source_name,
                    bozo=bool(getattr(feed, "bozo", 0)),
                )
                continue

            records = self.parser.parse(feed, source_name, feed_url)
            for record in records:
                event = self._process_record(record)
                if event is None:
                    continue
                events.append(event)
                logger.info(
                    "rss_article_processed",
                    url=record.source_url,
                    feed_url=feed_url,
                    record_id=record.record_id,
                    indicator_count=len(record.indicators),
                )
        return events

    def _process_record(self, record: ArticleRecord) -> ObservationEvent | None:
        """Sanitize, extract IoCs and publish a single article."""
        safe_text = self.sanitizer.sanitize(f"{record.title}\n{record.description}")
        if not safe_text.strip():
            logger.info("rss_empty_skipped", url=record.source_url)
            return None

        digest = content_hash(safe_text)
        if self.deduplicator.is_duplicate(safe_text):
            logger.info("rss_duplicate_skipped", url=record.source_url, content_hash=digest)
            return None
        self.deduplicator.mark(safe_text)

        record.content = safe_text
        indicators = self.extractor.extract(safe_text)
        indicators = self.defender.defang_many(indicators)
        record.indicators = indicators

        event = build_event(record=record, content_hash=digest)
        self.publisher.publish(event)
        return event

    def _resolved_feeds(self) -> list[tuple[str, str]]:
        """Resolve the configured feeds to ``(source_name, url)`` pairs."""
        if self.settings.feeds:
            result: list[tuple[str, str]] = []
            for item in self.settings.feeds:
                url = str(item.get("url") or "").strip()
                if not url:
                    continue
                name = str(item.get("name") or "").strip()
                result.append((name or self._default_name(url), url))
            return result
        return [
            (self._default_name(url), url)
            for url in self.settings.feed_urls
            if str(url).strip()
        ]

    @staticmethod
    def _default_name(url: str) -> str:
        return urlparse(url).netloc or url

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["RssCollector"]