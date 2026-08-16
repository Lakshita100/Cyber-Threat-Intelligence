import socket
import time
from urllib.parse import urlparse

import requests
from requests.exceptions import RequestException

from .config import ClearwebSettings
from .errors import (
    FetchError,
    InvalidUrlError,
    ResponseTooLargeError,
)

# Private IPv4 ranges and other addresses that should never be fetched.
_PRIVATE_RANGES = (
    "127.",
    "10.",
    "192.168.",
    "172.16.",
    "172.17.",
    "172.18.",
    "172.19.",
    "172.20.",
    "172.21.",
    "172.22.",
    "172.23.",
    "172.24.",
    "172.25.",
    "172.26.",
    "172.27.",
    "172.28.",
    "172.29.",
    "172.30.",
    "172.31.",
    "169.254.",
    "0.",
)

_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "instance-data",
    "169.254.169.254",
}


class ClearwebFetcher:
    """Fetches public clear-web pages and returns their raw HTML."""

    def __init__(self, settings: ClearwebSettings) -> None:
        self._settings = settings

    def fetch(self, url: str) -> str:
        """Fetch ``url`` and return its body as UTF-8 text.

        Raises ``InvalidUrlError`` for unsupported schemes or SSRF targets.
        Raises ``FetchError`` on request failures after retries.
        Raises ``ResponseTooLargeError`` if response exceeds size limit.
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
        """Validate URL scheme and check for SSRF targets."""
        try:
            parsed = urlparse(url)
        except ValueError as exc:
            raise InvalidUrlError(f"invalid URL: {url!r}") from exc

        if parsed.scheme not in ("http", "https"):
            raise InvalidUrlError(
                f"unsupported scheme {parsed.scheme!r} for {url!r}; "
                "only http and https are supported"
            )

        hostname = parsed.hostname
        if not hostname:
            raise InvalidUrlError(f"missing hostname in URL: {url!r}")

        if hostname in _BLOCKED_HOSTNAMES:
            raise InvalidUrlError(
                f"blocked hostname {hostname!r} in URL: {url!r}; "
                "requests to private/internal addresses are not allowed"
            )

        for prefix in _PRIVATE_RANGES:
            if hostname.startswith(prefix):
                raise InvalidUrlError(
                    f"private IP address {hostname!r} in URL: {url!r}; "
                    "requests to private/internal addresses are not allowed"
                )

    def _fetch_once(self, url: str) -> str:
        """Fetch the URL once and return decoded text."""
        with requests.Session() as session:
            response = session.get(
                url,
                timeout=self._settings.request_timeout_seconds,
                stream=True,
                headers={
                    "User-Agent": f"cti-clearweb/{self._settings.collector_version}",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8",
                    "Accept-Language": "en-US,en;q=0.5",
                    "Accept-Encoding": "gzip, deflate",
                },
                allow_redirects=True,
            )

            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > self._settings.max_response_size_bytes:
                response.close()
                raise ResponseTooLargeError(
                    f"response exceeds size limit for {url!r}"
                )

            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                size += len(chunk)
                if size > self._settings.max_response_size_bytes:
                    response.close()
                    raise ResponseTooLargeError(
                        f"response exceeds size limit for {url!r}"
                    )
                chunks.append(chunk)

            try:
                raw = b"".join(chunks)
                return raw.decode("utf-8", errors="replace")
            finally:
                response.close()


__all__ = ["ClearwebFetcher"]
