import random
import threading
import time
from urllib.parse import urlparse

import requests
from requests.exceptions import RequestException

from .config import DarkwebSettings
from .errors import FetchError, InvalidUrlError, ResponseTooLargeError

# Rotating user agents so onion services cannot fingerprint a single UA.
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:137.0) Gecko/20100101 Firefox/137.0",
    "Mozilla/5.0 (X11; Linux i686; rv:137.0) Gecko/20100101 Firefox/137.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
]

# Content types we are willing to read as text.
_ALLOWED_CONTENT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")

_thread_local = threading.local()


class TorFetcher:
    """Fetches onion pages through the Tor SOCKS5 proxy.

    Fail-closed: only ``http(s)`` URLs whose hostname ends in ``.onion`` are
    fetched, and every request goes through the configured Tor proxy. This is
    a hardened port of the archived "robin" scraper: streamed downloads with
    size caps, content-type allowlisting, retries, and timeouts.
    """

    def __init__(self, settings: DarkwebSettings) -> None:
        self._settings = settings

    def fetch(self, url: str) -> str:
        """Fetch ``url`` and return its body as UTF-8 text.

        Raises ``InvalidUrlError`` for unsupported schemes or non-onion
        targets. Raises ``FetchError`` on request failures after retries.
        Raises ``ResponseTooLargeError`` if response exceeds the size limit.
        """
        self._validate_url(url)

        last_error: Exception | None = None
        for attempt in range(1, self._settings.max_retries + 1):
            try:
                return self._fetch_once(url)
            except (InvalidUrlError, ResponseTooLargeError):
                raise
            except RequestException as exc:
                last_error = exc
                if attempt < self._settings.max_retries:
                    time.sleep(self._settings.retry_backoff_seconds * attempt)
                    continue
                raise FetchError(f"failed to fetch {url!r}") from exc

        raise FetchError(f"failed to fetch {url!r} after retries") from last_error

    def _validate_url(self, url: str) -> None:
        """Validate URL scheme and enforce onion-only fail-closed fetching."""
        try:
            parsed = urlparse(url)
        except ValueError as exc:
            raise InvalidUrlError(f"invalid URL: {url!r}") from exc

        if parsed.scheme not in ("http", "https"):
            raise InvalidUrlError(f"unsupported scheme {parsed.scheme!r} for {url!r}")

        hostname = parsed.hostname
        if not hostname:
            raise InvalidUrlError(f"missing hostname in URL: {url!r}")
        if not hostname.endswith(".onion"):
            raise InvalidUrlError(
                f"refusing to fetch non-onion host {hostname!r} in {url!r}"
            )

    def _fetch_once(self, url: str) -> str:
        """Fetch the URL once and return decoded text."""
        response = self._get_session().get(
            url,
            timeout=(10, self._settings.request_timeout_seconds),
            stream=True,
            headers={
                "User-Agent": random.choice(_USER_AGENTS),
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            },
        )

        content_type = (response.headers.get("Content-Type") or "").lower()
        if content_type and not any(t in content_type for t in _ALLOWED_CONTENT_TYPES):
            response.close()
            raise FetchError(f"unexpected content type for {url!r}: {content_type}")

        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > self._settings.max_response_size_bytes:
            response.close()
            raise ResponseTooLargeError(f"response exceeds size limit for {url!r}")

        chunks: list[bytes] = []
        size = 0
        try:
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                size += len(chunk)
                if size > self._settings.max_response_size_bytes:
                    raise ResponseTooLargeError(f"response exceeds size limit for {url!r}")
                chunks.append(chunk)
        finally:
            response.close()

        return b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")

    def _get_session(self) -> requests.Session:
        """Return a per-thread Tor-proxied session (requests.Session is not thread-safe)."""
        session = getattr(_thread_local, "darkweb_tor_session", None)
        if session is None:
            session = requests.Session()
            session.proxies = {
                "http": self._settings.tor_socks_url,
                "https": self._settings.tor_socks_url,
            }
            _thread_local.darkweb_tor_session = session
        return session


__all__ = ["TorFetcher"]