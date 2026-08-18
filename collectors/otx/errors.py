"""Core errors for the AlienVault OTX collector."""


class CollectorError(Exception):
    """Base error for the OTX collector."""


class FetchError(CollectorError):
    """Raised when the OTX feed cannot be fetched."""


class InvalidConfigurationError(CollectorError):
    """Raised when collector configuration is invalid or incomplete."""


class PublishError(CollectorError):
    """Raised when a normalized event cannot be published."""


__all__ = [
    "CollectorError",
    "FetchError",
    "InvalidConfigurationError",
    "PublishError",
]