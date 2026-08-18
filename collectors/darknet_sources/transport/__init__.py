"""Safe transport adapters for fetching Darknet sources through Tor."""

from .tor import FakeTransport, FetchResult, TorTransport, Transport

__all__ = ["FakeTransport", "FetchResult", "TorTransport", "Transport"]