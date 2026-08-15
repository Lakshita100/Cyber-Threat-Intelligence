
import structlog

from app.models.events import ObservationEvent

from .config import DarknetPasteSettings
from .dedupe import Deduplicator, RedisDeduplicator, content_hash
from .defanger import Defender
from .errors import CollectorError, FetchError, TorUnavailableError
from .fetcher import DarknetPasteFetcher
from .frontier import Frontier
from .healthcheck import ensure_tor
from .ioc_extractor import IocExtractor
from .parser import DarknetPasteParser
from .publisher import RedisPublisher, build_event
from .sanitizer import DarknetPasteSanitizer

logger = structlog.get_logger(__name__)


class DarknetPasteCollector:
    """Pipeline orchestrator for the Darknet Paste Sites collector.

    Flow: frontier -> Tor check -> fetch -> parse -> sanitize -> IOC extraction
    -> defang -> deduplicate -> normalize -> publish.

    Deduplicated content is skipped: it must not produce a new downstream
    intelligence event.
    """

    name = "darknet_paste"

    def __init__(
        self,
        settings: DarknetPasteSettings,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
    ) -> None:
        self.settings = settings
        self.frontier = Frontier(seeds=settings.seed_urls)
        self.fetcher = DarknetPasteFetcher(settings)
        self.parser = DarknetPasteParser()
        self.sanitizer = DarknetPasteSanitizer()
        self.extractor = IocExtractor()
        self.defender = Defender()
        self.deduplicator = deduplicator or RedisDeduplicator(settings)
        self.publisher = RedisPublisher(settings)

    def collect(self) -> list[ObservationEvent]:
        ensure_tor(self.settings)

        events: list[ObservationEvent] = []
        while (url := self.frontier.next()) is not None:
            try:
                event = self._process_url(url)
            except TorUnavailableError:
                raise
            except (FetchError, CollectorError):
                logger.exception("paste_fetch_failed", url=url)
                continue

            if event is None:
                continue

            events.append(event)
            logger.info(
                "paste_processed",
                url=url,
                record_id=event.record.get("record_id"),
                indicator_count=len(event.indicators),
            )
        return events

    def _process_url(self, url: str) -> ObservationEvent | None:
        html = self.fetcher.fetch(url)
        paste = self.parser.parse(html, source_url=url)
        safe_text = self.sanitizer.sanitize(html)

        if not safe_text.strip():
            logger.info("paste_empty_skipped", url=url)
            return None

        digest = content_hash(safe_text)
        if self.deduplicator.is_duplicate(safe_text):
            logger.info("paste_duplicate_skipped", url=url, content_hash=digest)
            return None
        self.deduplicator.mark(safe_text)

        paste.content = safe_text
        indicators = self.extractor.extract(safe_text)
        indicators = self.defender.defang_many(indicators)
        paste.indicators = indicators

        event = build_event(paste=paste, content_hash=digest)
        self.publisher.publish(event)
        return event

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["DarknetPasteCollector"]