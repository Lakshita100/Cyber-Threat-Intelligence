"""Core errors for the Darknet Forum collector."""


class CollectorError(Exception):
    """Base error for the darknet forum collector."""


class FetchError(CollectorError):
    """Raised when a forum page cannot be fetched."""


class ResponseTooLargeError(FetchError):
    """Raised when an HTTP response exceeds the configured size limit."""


class InvalidUrlError(CollectorError):
    """Raised when a URL is invalid, unsupported, or not an onion target."""


class TorUnavailableError(CollectorError):
    """Raised when the Tor SOCKS5 proxy cannot be reached."""


class ParseError(CollectorError):
    """Raised when forum content cannot be parsed safely."""


class PublishError(CollectorError):
    """Raised when a normalized event cannot be published."""


class InvalidConfigurationError(CollectorError):
    """Raised when collector configuration is invalid or incomplete."""


__all__ = [
    "CollectorError",
    "FetchError",
    "InvalidConfigurationError",
    "InvalidUrlError",
    "ParseError",
    "PublishError",
    "ResponseTooLargeError",
    "TorUnavailableError",
]