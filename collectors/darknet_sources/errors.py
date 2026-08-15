"""Domain errors for the resilient Darknet Paste source subsystem."""


class DarknetSourcesError(Exception):
    """Base error for the subsystem."""


class RegistryError(DarknetSourcesError):
    """Raised when the source registry cannot fulfill an operation."""


class TransportError(DarknetSourcesError):
    """Raised when a source cannot be fetched through the approved route."""


class TorUnavailableError(TransportError):
    """Raised when the required Tor SOCKS5 route cannot be used."""


class ResponseTooLargeError(TransportError):
    """Raised when an HTTP response exceeds the configured size limit."""


class ParseError(DarknetSourcesError):
    """Raised when collected content cannot be parsed safely."""


class PublishError(DarknetSourcesError):
    """Raised when a normalized event cannot be published."""


class ValidationError(DarknetSourcesError):
    """Raised when a candidate fails validation."""


class InvalidConfigurationError(DarknetSourcesError):
    """Raised when subsystem configuration is invalid or incomplete."""


__all__ = [
    "DarknetSourcesError",
    "InvalidConfigurationError",
    "ParseError",
    "PublishError",
    "RegistryError",
    "ResponseTooLargeError",
    "TorUnavailableError",
    "TransportError",
    "ValidationError",
]