"""Dark Web Search Collector — orchestrates search, scrape, sanitize, extract, publish."""

import structlog

from app.models.events import ObservationEvent
from collectors.clearweb.parser import ClearwebParser
from collectors.clearweb.sanitizer import ClearwebSanitizer
from collectors.darknet_paste.dedupe import Deduplicator, RedisDeduplicator, content_hash
from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.errors import TorUnavailableError as DarknetTorUnavailableError
from collectors.darknet_paste.healthcheck import check_tor
from collectors.darknet_paste.ioc_extractor import IocExtractor

from .config import DarkwebSettings
from .errors import CollectorError, FetchError, TorUnavailableError
from .fetcher import TorFetcher
from .models import OnionPageRecord, SearchEngine, SearchResult
from .publisher import DarkwebPublisher, build_event
from .search import DEFAULT_SEARCH_ENGINES, OnionSearchParser, SearchEngineClient

logger = structlog.get_logger(__name__)


class DarkwebCollector:
    """Pipeline orchestrator for the Dark Web Search collector.

    Flow: Tor check -> search onion engines for a query -> cap results ->
    fetch onion pages -> parse -> sanitize -> IOC extraction -> defang ->
    deduplicate -> publish.

    Deduplicated content is skipped: it must not produce a new downstream
    intelligence event.
    """

    name = "darkweb"

    def __init__(
        self,
        settings: DarkwebSettings,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
    ) -> None:
        self.settings = settings
        self.fetcher = TorFetcher(settings)
        self.search_client = SearchEngineClient(
            settings,
            fetcher=self.fetcher,
            parser=OnionSearchParser(),
        )
        self.page_parser = ClearwebParser()
        self.sanitizer = ClearwebSanitizer()
        self.extractor = IocExtractor()
        self.defender = Defender()
        self.deduplicator = deduplicator or RedisDeduplicator(settings)
        self.publisher = DarkwebPublisher(settings)

    def collect(self) -> list[ObservationEvent]:
        """Search the onion engines and return normalized observation events."""
        self._ensure_tor()

        if not self.settings.search_query:
            logger.info("darkweb_no_query_configured")
            return []
        engines = self._resolve_engines()
        if not engines:
            logger.info("darkweb_no_engines_configured")
            return []

        results = self.search_client.search(engines, self.settings.search_query)
        results = results[: self.settings.max_search_results]

        events: list[ObservationEvent] = []
        for result in results[: self.settings.max_scrape_urls]:
            try:
                event = self._process_result(result)
            except TorUnavailableError:
                raise
            except (FetchError, CollectorError):
                logger.exception("darkweb_fetch_failed", url=result.link)
                continue

            if event is None:
                continue

            events.append(event)
            logger.info(
                "darkweb_page_processed",
                url=result.link,
                record_id=event.record.get("record_id"),
                indicator_count=len(event.indicators),
            )
        return events

    def _ensure_tor(self) -> None:
        """Fail-closed guard that checks Tor a single time before a collection run."""
        try:
            check_tor(
                socks_url=self.settings.tor_socks_url,
                timeout=self.settings.tor_check_timeout_seconds,
            )
        except DarknetTorUnavailableError as exc:
            raise TorUnavailableError(str(exc)) from exc

    def _resolve_engines(self) -> list[SearchEngine]:
        if self.settings.search_engines:
            return [SearchEngine(**engine) for engine in self.settings.search_engines]
        return list(DEFAULT_SEARCH_ENGINES)

    def _process_result(self, result: SearchResult) -> ObservationEvent | None:
        """Fetch, sanitize, extract IoCs and publish a single onion page."""
        html = self.fetcher.fetch(result.link)
        parsed = self.page_parser.parse(html, source_url=result.link)
        safe_text = self.sanitizer.sanitize(html)

        if not safe_text.strip():
            logger.info("darkweb_empty_skipped", url=result.link)
            return None

        digest = content_hash(safe_text)
        if self.deduplicator.is_duplicate(safe_text):
            logger.info("darkweb_duplicate_skipped", url=result.link, content_hash=digest)
            return None
        self.deduplicator.mark(safe_text)

        indicators = self.extractor.extract(safe_text)
        indicators = self.defender.defang_many(indicators)

        record = OnionPageRecord(
            record_id=f"dw-{digest[:16]}",
            title=parsed.title,
            query=result.query,
            engine=result.engine,
            source_url=result.link,
            content=safe_text,
            links=parsed.links[:50],
            indicators=indicators,
        )

        event = build_event(record=record, content_hash=digest)
        self.publisher.publish(event)
        return event

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["DarkwebCollector"]