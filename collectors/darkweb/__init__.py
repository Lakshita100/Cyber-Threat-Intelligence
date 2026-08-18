"""Dark Web Search Collector — OSINT collection from onion search engines.

Ported from the archived "robin" tool: queries approved onion search engines
through Tor, then scrapes the onion pages it finds, sanitizes them, extracts
IOCs, defangs, deduplicates, and publishes ObservationEvents to the shared
ingestion queue.
"""

from .collector import DarkwebCollector
from .config import DarkwebSettings
from .errors import (
    CollectorError,
    FetchError,
    InvalidUrlError,
    PublishError,
    ResponseTooLargeError,
    TorUnavailableError,
)
from .fetcher import TorFetcher
from .models import DARKWEB_SOURCE_NAME, DARKWEB_SOURCE_TYPE, OnionPageRecord, SearchResult
from .publisher import DarkwebPublisher, build_event
from .search import DEFAULT_SEARCH_ENGINES, OnionSearchParser, SearchEngineClient

__all__ = [
    "DARKWEB_SOURCE_NAME",
    "DARKWEB_SOURCE_TYPE",
    "DEFAULT_SEARCH_ENGINES",
    "CollectorError",
    "DarkwebCollector",
    "DarkwebPublisher",
    "DarkwebSettings",
    "FetchError",
    "InvalidUrlError",
    "OnionPageRecord",
    "OnionSearchParser",
    "PublishError",
    "ResponseTooLargeError",
    "SearchEngineClient",
    "SearchResult",
    "TorFetcher",
    "TorUnavailableError",
    "build_event",
]