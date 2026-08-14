"""Safe transport adapter for fetching Darknet sources through Tor.

Reuses the proven, tested Tor-fetching pattern from the collector while
allowing a documented fake transport for offline/CI runs. The transport is
fail-closed: without a configured Tor SOCKS5 URL it refuses to fetch rather
than falling back to direct connectivity.
"""

from dataclasses import dataclass
from typing import Protocol

from ..config import DarknetSourcesSettings
from ..errors import TorUnavailableError, TransportError


@dataclass
class FetchResult:
    url: str
    body: str
    status_code: int
    content_type: str = ""


class Transport(Protocol):
    def fetch(self, url: str) -> FetchResult:
        ...


class TorTransport:
    """Fetch content through Tor, refusing any direct connectivity."""

    def __init__(self, settings: DarknetSourcesSettings) -> None:
        self._settings = settings

    def fetch(self, url: str) -> FetchResult:
        if not self._settings.tor_socks_url:
            raise TorUnavailableError(
                "no Tor SOCKS5 URL configured; refusing direct connectivity"
            )

        # Reuse the collector's battle-tested Tor fetch path.
        from collectors.darknet_paste.config import DarknetPasteSettings
        from collectors.darknet_paste.fetcher import DarknetPasteFetcher

        paste_settings = DarknetPasteSettings(
            tor_socks_url=self._settings.tor_socks_url,
            tor_check_timeout_seconds=self._settings.tor_check_timeout_seconds,
            request_timeout_seconds=self._settings.request_timeout_seconds,
            max_response_size_bytes=self._settings.max_response_size_bytes,
            max_retries=self._settings.max_retries,
            retry_backoff_seconds=self._settings.retry_backoff_seconds,
        )
        fetcher = DarknetPasteFetcher(paste_settings)
        try:
            body = fetcher.fetch(url)
        except Exception as exc:
            raise TransportError(f"Tor fetch failed for {url!r}") from exc

        return FetchResult(url=url, body=body, status_code=200)


class FakeTransport:
    """Offline transport returning static content by URL.

    Used by tests and fixture-mode demos so the subsystem can be exercised
    without a live Tor connection.
    """

    def __init__(self, responses: dict[str, FetchResult] | None = None) -> None:
        self._responses: dict[str, FetchResult] = responses or {}
        self.requests: list[str] = []

    def register(self, url: str, result: FetchResult) -> None:
        self._responses[url] = result

    def fetch(self, url: str) -> FetchResult:
        self.requests.append(url)
        if url not in self._responses:
            raise TransportError(f"no fixture registered for {url!r}")
        return self._responses[url]


__all__ = ["FakeTransport", "FetchResult", "TorTransport", "Transport"]