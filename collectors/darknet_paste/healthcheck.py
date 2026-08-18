import socket
from urllib.parse import urlparse

from .config import DarknetPasteSettings
from .errors import TorUnavailableError


def check_tor(
    *,
    socks_url: str,
    timeout: float,
) -> None:
    """Verify the Tor SOCKS5 proxy is reachable before any collection.

    Raises ``TorUnavailableError`` when the proxy cannot be reached so the
    collector fails closed instead of falling back to direct connectivity.
    """
    parsed = urlparse(socks_url)
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        raise TorUnavailableError(f"invalid Tor SOCKS5 URL: {socks_url!r}")

    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        raise TorUnavailableError(
            f"Tor SOCKS5 proxy unavailable at {host}:{port}"
        ) from exc


def ensure_tor(settings: DarknetPasteSettings) -> None:
    """Fail-closed guard that checks Tor a single time before a collection run."""
    check_tor(
        socks_url=settings.tor_socks_url,
        timeout=settings.tor_check_timeout_seconds,
    )


__all__ = ["check_tor", "ensure_tor"]