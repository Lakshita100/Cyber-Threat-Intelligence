"""Darknet Forum Collector — orchestrates safe forum harvesting.

The collector is a controlled, respectful crawler, not an uncontrolled
scraper: explicitly configured forum URLs are fetched, pagination is followed
only within the same forum host, and the number of pages per forum per run is
bounded by ``max_pages_per_forum``.

When no forum URLs are configured but ``search_query`` is set, candidate onion
forum pages are discovered through the built-in onion search engines (the
"robin"-derived darkweb search) and the same bounded fetch/parse pipeline is
applied to each discovered page.
"""

from collections.abc import Callable

import structlog

from app.models.events import ObservationEvent
from collectors.clearweb.sanitizer import ClearwebSanitizer
from collectors.darknet_paste.dedupe import Deduplicator, RedisDeduplicator, content_hash
from collectors.darknet_paste.defanger import Defender
from collectors.darknet_paste.errors import TorUnavailableError as DarknetTorUnavailableError
from collectors.darknet_paste.healthcheck import check_tor
from collectors.darknet_paste.ioc_extractor import IocExtractor

from .config import DarknetForumSettings
from .errors import (
    CollectorError,
    FetchError,
    InvalidUrlError,
    TorUnavailableError,
)
from .fetcher import ForumFetcher
from .models import ForumPost
from .parser import ForumParser
from .publisher import ForumPublisher, build_event

logger = structlog.get_logger(__name__)


class DarknetForumCollector:
    """Pipeline orchestrator for the Darknet Forum collector.

    Flow: Tor check -> resolve/discover forum pages -> fetch forum page ->
    parse posts -> sanitize -> IOC extraction -> defang -> deduplicate ->
    normalize -> publish. Pagination is followed only when the next link stays
    on the same forum host and the page budget allows it.
    """

    name = "darknet_forum"

    def __init__(
        self,
        settings: DarknetForumSettings,
        deduplicator: Deduplicator | RedisDeduplicator | None = None,
        searcher: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.settings = settings
        self.fetcher = ForumFetcher(settings)
        self.parser = ForumParser()
        self.sanitizer = ClearwebSanitizer()
        self.extractor = IocExtractor()
        self.defender = Defender()
        self.deduplicator = deduplicator or RedisDeduplicator(settings)
        self.publisher = ForumPublisher(settings)
        #: Optional ``(query: str) -> list[str]`` discovery hook used when no
        #: explicit forums are configured. Defaults to the onion search-engine
        #: query (robin-derived) built from the settings.
        self._searcher = searcher

    def collect(self) -> list[ObservationEvent]:
        self._ensure_tor()

        forums = self._resolve_forums()
        if not forums:
            forums = self._discover_forums()
        if not forums:
            logger.info("darknet_forum_no_forums_configured")
            return []

        events: list[ObservationEvent] = []
        for forum_name, forum_url in forums:
            try:
                page_events = self._collect_forum(forum_name, forum_url)
            except TorUnavailableError:
                raise
            except (FetchError, CollectorError, InvalidUrlError):
                logger.exception(
                    "darknet_forum_forum_failed",
                    forum_name=forum_name,
                    forum_url=forum_url,
                )
                continue
            events.extend(page_events)
        return events

    def _ensure_tor(self) -> None:
        try:
            check_tor(
                socks_url=self.settings.tor_socks_url,
                timeout=self.settings.tor_check_timeout_seconds,
            )
        except DarknetTorUnavailableError as exc:
            raise TorUnavailableError(str(exc)) from exc

    def _resolve_forums(self) -> list[tuple[str, str]]:
        if self.settings.forums:
            return [
                (str(entry["name"]), str(entry["url"]))
                for entry in self.settings.forums
                if str(entry.get("url", "")).strip()
            ]
        return [
            (self._derive_name(url), url)
            for url in self.settings.forum_urls
            if str(url).strip()
        ]

    def _discover_forums(self) -> list[tuple[str, str]]:
        """Discover candidate forum pages through onion search engines."""
        query = self.settings.search_query.strip()
        if not query:
            return []
        if self._searcher is not None:
            links = list(self._searcher(query))
        else:
            links = self._default_searcher(query)
        forums: list[tuple[str, str]] = []
        seen: set[str] = set()
        limit = max(1, self.settings.max_discovered_pages)
        for url in links:
            clean = str(url or "").strip().rstrip("/")
            if not clean or clean in seen:
                continue
            seen.add(clean)
            forums.append((self._derive_name(clean), clean))
            if len(forums) >= limit:
                break
        if forums:
            logger.info(
                "darknet_forum_discovered",
                query=query,
                count=len(forums),
            )
        return forums

    def _default_searcher(self, query: str) -> list[str]:
        """Query the built-in onion search engines for candidate forum pages.

        Reuses the robin-derived search client from the darkweb collector with
        the forum collector's Tor/network settings.
        """
        from collectors.darkweb.config import DarkwebSettings
        from collectors.darkweb.fetcher import TorFetcher
        from collectors.darkweb.search import (
            DEFAULT_SEARCH_ENGINES,
            OnionSearchParser,
            SearchEngineClient,
        )

        dw = DarkwebSettings(
            tor_socks_url=self.settings.tor_socks_url,
            request_timeout_seconds=self.settings.request_timeout_seconds,
            max_response_size_bytes=self.settings.max_response_size_bytes,
            max_retries=self.settings.max_retries,
            retry_backoff_seconds=self.settings.retry_backoff_seconds,
        )
        client = SearchEngineClient(dw, TorFetcher(dw), OnionSearchParser())
        return [r.link for r in client.search(DEFAULT_SEARCH_ENGINES, query)]

    @staticmethod
    def _derive_name(url: str) -> str:
        from urllib.parse import urlparse

        host = urlparse(url).hostname or url
        return host

    def _collect_forum(self, forum_name: str, forum_url: str) -> list[ObservationEvent]:
        events: list[ObservationEvent] = []
        url = forum_url
        seen_pages: set[str] = set()

        for _ in range(self.settings.max_pages_per_forum):
            if url in seen_pages:
                break
            seen_pages.add(url)

            html = self.fetcher.fetch(url)
            page = self.parser.parse(
                html,
                url,
                forum_name=forum_name,
                forum_url=forum_url,
            )

            for post in page.posts:
                event = self._process_post(post, forum_url=forum_url)
                if event is None:
                    continue
                events.append(event)
                logger.info(
                    "darknet_forum_post_processed",
                    forum_name=forum_name,
                    post_url=post.post_url,
                    record_id=event.record.get("record_id"),
                    indicator_count=len(event.indicators),
                )

            next_url = page.next_url
            if not next_url:
                break
            if not self._same_host(next_url, forum_url):
                logger.info(
                    "darknet_forum_pagination_blocked",
                    forum_name=forum_name,
                    next_url=next_url,
                )
                break
            url = next_url

        return events

    @staticmethod
    def _same_host(url_a: str, url_b: str) -> bool:
        from urllib.parse import urlparse

        return (urlparse(url_a).hostname or "") == (urlparse(url_b).hostname or "")

    def _process_post(self, post: ForumPost, forum_url: str) -> ObservationEvent | None:
        safe_text = self.sanitizer.sanitize(post.content)
        if not safe_text.strip():
            logger.info("darknet_forum_empty_skipped", post_url=post.post_url)
            return None

        digest = content_hash(safe_text)
        if self.deduplicator.is_duplicate(safe_text):
            logger.info(
                "darknet_forum_duplicate_skipped",
                post_url=post.post_url,
                content_hash=digest,
            )
            return None
        self.deduplicator.mark(safe_text)

        indicators = self.extractor.extract(safe_text)
        indicators = self.defender.defang_many(indicators)

        post.record_id = f"df-{digest[:16]}"
        post.content = safe_text
        post.indicators = indicators

        event = build_event(post=post, content_hash=digest)
        self.publisher.publish(event)
        return event

    def run(self) -> int:
        """Convenience wrapper around :meth:`collect` returning the event count."""
        return len(self.collect())


__all__ = ["DarknetForumCollector"]