"""RSS/Atom feed fetching with SSRF-safe, size-bounded HTTP requests.

Reuses the clear-web collector's hardened fetcher (scheme validation, private
network blocking, response-size limits, bounded retries) so feeds are fetched
with the same fail-closed guarantees as every other clear-web source.
"""

from collectors.clearweb.fetcher import ClearwebFetcher

from .config import RssSettings

__all__ = ["RssFetcher"]


class RssFetcher:
    """Fetches RSS/Atom feeds and returns their raw XML as text.

    Delegates to the shared clear-web fetcher, which validates the URL
    scheme, blocks private/SSRF targets, enforces a response-size cap and
    retries with backoff.
    """

    def __init__(self, settings: RssSettings) -> None:
        # ClearwebFetcher is duck-typed against the settings it reads
        # (request_timeout_seconds, max_response_size_bytes, max_retries,
        # retry_backoff_seconds, collector_version) - all present on RssSettings.
        self._inner = ClearwebFetcher(settings)

    def fetch(self, url: str) -> str:
        """Fetch ``url`` and return its body as UTF-8 text."""
        return self._inner.fetch(url)