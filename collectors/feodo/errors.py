"""Core errors for the Feodo Tracker collector."""


class CollectorError(Exception):
    """Base error for the Feodo collector."""


class FetchError(CollectorError):
    """Raised when the Feodo feed cannot be fetched."""


class PublishError(CollectorError):
    """Raised when a normalized event cannot be published."""


__all__ = ["CollectorError", "FetchError", "PublishError"]