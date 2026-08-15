import time

import requests
from requests.exceptions import RequestException

from .config import DarknetPasteSettings
from .errors import (
    FetchError,
    ResponseTooLargeError,
    TorUnavailableError,
)
from .healthcheck import check_tor


class DarknetPasteFetcher:
    """Fetches darknet paste pages through the approved Tor SOCKS5 route.

    The fetcher enforces a fail-closed policy: it refuses to run without a
    configured Tor proxy and never falls back to direct connectivity.
    """

    def __init__(self, settings: DarknetPasteSettings) -> None:
        self._settings = settings

    def fetch(self, url: str) -> str:
        """Fetch ``url`` through Tor and return its body as UTF-8 text.

        Raises ``TorUnavailableError`` if the proxy is unreachable, and
        ``FetchError``/``ResponseTooLargeError`` on request failures.
        """
        socks_url = self._settings.tor_socks_url
        if not socks_url:
            raise TorUnavailableError(
                "no Tor SOCKS5 URL configured; refusing direct connectivity"
            )

        check_tor(socks_url=socks_url, timeout=self._settings.tor_check_timeout_seconds)

        proxies = {"http": socks_url, "https": socks_url}

        last_error: Exception | None = None
        for attempt in range(1, self._settings.max_retries + 1):
            try:
                return self._fetch_once(url, proxies)
            except TorUnavailableError:
                raise
            except ResponseTooLargeError:
                raise
            except RequestException as exc:
                last_error = exc
                if attempt < self._settings.max_retries:
                    time.sleep(self._settings.retry_backoff_seconds * attempt)
                    continue
                raise FetchError(f"failed to fetch {url!r} through Tor") from exc

        raise FetchError(f"failed to fetch {url!r} after retries") from last_error

    def _fetch_once(self, url: str, proxies: dict[str, str]) -> str:
        with requests.Session() as session:
            session.proxies = proxies
            response = session.get(
                url,
                timeout=self._settings.request_timeout_seconds,
                stream=True,
                headers={"User-Agent": f"cti-darknet-paste/{self._settings.collector_version}"},
            )

            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    declared = int(content_length)
                except ValueError:
                    declared = None
                if declared and declared > self._settings.max_response_size_bytes:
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


__all__ = ["DarknetPasteFetcher"]