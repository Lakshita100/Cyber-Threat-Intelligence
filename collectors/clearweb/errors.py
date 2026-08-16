"""Core errors for the Generic Clear Web Collector."""


class CollectorError(Exception):
    """Base error for the clearweb collector."""


class FetchError(CollectorError):
    """Raised when a page cannot be fetched."""


class ResponseTooLargeError(FetchError):
    """Raised when an HTTP response exceeds the configured size limit."""


class InvalidUrlError(CollectorError):
    """Raised when a URL is invalid, uses an unsupported scheme, or targets a private network."""


class ParseError(CollectorError):
    """Raised when collected content cannot be parsed safely."""


class PublishError(CollectorError):
    """Raised when a normalized event cannot be published."""


class InvalidConfigurationError(CollectorError):
    """Raised when collector configuration is invalid or incomplete."""
