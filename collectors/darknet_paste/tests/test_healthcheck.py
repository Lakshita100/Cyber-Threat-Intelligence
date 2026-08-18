from unittest.mock import MagicMock, patch

import pytest

from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_paste.errors import TorUnavailableError
from collectors.darknet_paste.healthcheck import check_tor


def test_check_tor_invalid_url_fails_closed():
    with pytest.raises(TorUnavailableError):
        check_tor(socks_url="not-a-url", timeout=1.0)


@patch("collectors.darknet_paste.healthcheck.socket.create_connection")
def test_check_tor_reachable_passes(mock_conn):
    mock_conn.return_value.__enter__.return_value = MagicMock()
    check_tor(socks_url="socks5h://tor:9050", timeout=1.0)
    mock_conn.assert_called_once()


@patch("collectors.darknet_paste.healthcheck.socket.create_connection", side_effect=OSError("refused"))
def test_check_tor_unreachable_raises(mock_conn):
    with pytest.raises(TorUnavailableError):
        check_tor(socks_url="socks5h://tor:9050", timeout=1.0)


def test_settings_defaults_are_safe():
    settings = DarknetPasteSettings()
    assert settings.tor_socks_url.startswith("socks5h://")
    assert settings.max_response_size_bytes > 0