"""Core errors for the Dark Web Search collector."""


class CollectorError(Exception):
    """Base error for the darkweb collector."""


class FetchError(CollectorError):
    """Raised when a page cannot be fetched."""


class ResponseTooLargeError(FetchError):
    """Raised when an HTTP response exceeds the configured size limit."""


class InvalidUrlError(CollectorError):
    """Raised when a URL is invalid, unsupported, or not an onion target."""


class TorUnavailableError(CollectorError):
    """Raised when the Tor SOCKS5 proxy cannot be reached."""


class ParseError(CollectorError):
    """Raised when collected content cannot be parsed safely."""


class PublishError(CollectorError):
    """Raised when a normalized event cannot be published."""