"""Tor-only, fail-closed fetcher for onion forum pages.

Reuses the hardened ``TorFetcher`` from the dark web collector and translates
its errors into forum-specific ones so callers stay within this module.
"""

from requests.exceptions import RequestException

from collectors.darkweb.errors import FetchError as DarkwebFetchError
from collectors.darkweb.errors import InvalidUrlError as DarkwebInvalidUrlError
from collectors.darkweb.errors import ResponseTooLargeError as DarkwebResponseTooLargeError
from collectors.darkweb.fetcher import TorFetcher

from .config import DarknetForumSettings
from .errors import FetchError, InvalidUrlError, ResponseTooLargeError


class ForumFetcher:
    """Fetches onion forum pages through the Tor SOCKS5 proxy (fail-closed)."""

    def __init__(self, settings: DarknetForumSettings) -> None:
        self.settings = settings
        self._inner = TorFetcher(settings)

    def fetch(self, url: str) -> str:
        try:
            return self._inner.fetch(url)
        except DarkwebInvalidUrlError as exc:
            raise InvalidUrlError(str(exc)) from exc
        except DarkwebResponseTooLargeError as exc:
            raise ResponseTooLargeError(str(exc)) from exc
        except DarkwebFetchError as exc:
            raise FetchError(str(exc)) from exc
        except RequestException as exc:
            raise FetchError(f"failed to fetch {url!r}") from exc


__all__ = ["ForumFetcher"]