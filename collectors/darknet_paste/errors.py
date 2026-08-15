"""Core errors for the Darknet Paste Sites collector."""


class CollectorError(Exception):
    """Base error for the darknet paste collector."""


class TorUnavailableError(CollectorError):
    """Raised when the required Tor SOCKS5 route cannot be used."""


class FetchError(CollectorError):
    """Raised when a source cannot be fetched through the approved route."""


class ResponseTooLargeError(FetchError):
    """Raised when an HTTP response exceeds the configured size limit."""


class ParseError(CollectorError):
    """Raised when collected content cannot be parsed safely."""


class PublishError(CollectorError):
    """Raised when a normalized event cannot be published."""


class DedupeError(CollectorError):
    """Raised when the persistent dedup store cannot be reached."""


class InvalidConfigurationError(CollectorError):
    """Raised when collector configuration is invalid or incomplete."""