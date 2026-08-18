"""Core errors for the RSS / security-blog collector."""


class CollectorError(Exception):
    """Base error for the RSS collector."""


class FetchError(CollectorError):
    """Raised when a feed cannot be fetched."""


class ResponseTooLargeError(FetchError):
    """Raised when an HTTP response exceeds the configured size limit."""


class InvalidUrlError(CollectorError):
    """Raised when a URL is invalid, unsupported, or targets a private network."""


class ParseError(CollectorError):
    """Raised when feed content cannot be parsed safely."""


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
]