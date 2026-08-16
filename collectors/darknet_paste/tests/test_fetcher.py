from unittest.mock import MagicMock, patch

import pytest

from collectors.darknet_paste.config import DarknetPasteSettings
from collectors.darknet_paste.errors import (
    FetchError,
    ResponseTooLargeError,
    TorUnavailableError,
)
from collectors.darknet_paste.fetcher import DarknetPasteFetcher


def _settings(**overrides: object) -> DarknetPasteSettings:
    defaults = {
        "tor_socks_url": "socks5h://tor:9050",
        "max_retries": 2,
        "retry_backoff_seconds": 0,
    }
    defaults.update(overrides)
    return DarknetPasteSettings(**defaults)  # type: ignore[arg-type]


def _fake_response(content: bytes, content_length: str | None = None):
    response = MagicMock()
    response.headers = {}
    if content_length is not None:
        response.headers["Content-Length"] = content_length
    returned = False

    def iter_content(chunk_size=8192):
        nonlocal returned
        if returned:
            return
        returned = True
        yield content

    response.iter_content.side_effect = iter_content
    response.close = MagicMock()
    return response


@patch("collectors.darknet_paste.fetcher.check_tor")
def test_fetch_returns_decoded_text(mock_check_tor):
    fetcher = DarknetPasteFetcher(_settings())
    content = b"<html><body>hello</body></html>"
    with patch("collectors.darknet_paste.fetcher.requests.Session") as session_cls:
        session = MagicMock()
        session_cls.return_value.__enter__.return_value = session
        session.get.return_value = _fake_response(content)

        result = fetcher.fetch("http://sitename.onion/paste")

    assert result == "<html><body>hello</body></html>"
    mock_check_tor.assert_called_once()


@patch("collectors.darknet_paste.fetcher.check_tor")
def test_fetch_uses_tor_proxy_on_session(mock_check_tor):
    fetcher = DarknetPasteFetcher(_settings())
    content = b"ok"
    with patch("collectors.darknet_paste.fetcher.requests.Session") as session_cls:
        session = MagicMock()
        session_cls.return_value.__enter__.return_value = session
        session.get.return_value = _fake_response(content)

        fetcher.fetch("http://sitename.onion/paste")

    assert session.proxies == {"http": "socks5h://tor:9050", "https": "socks5h://tor:9050"}


def test_missing_tor_config_fails_closed():
    settings = _settings(tor_socks_url="")
    fetcher = DarknetPasteFetcher(settings)
    with pytest.raises(TorUnavailableError):
        fetcher.fetch("http://sitename.onion/paste")


@patch("collectors.darknet_paste.fetcher.check_tor", side_effect=TorUnavailableError("down"))
def test_tor_check_failure_fails_closed(mock_check_tor):
    fetcher = DarknetPasteFetcher(_settings(tor_check_timeout_seconds=1))
    with pytest.raises(TorUnavailableError):
        fetcher.fetch("http://sitename.onion/paste")


def test_content_length_header_limit_enforced():
    settings = _settings(max_response_size_bytes=10)
    fetcher = DarknetPasteFetcher(settings)
    with patch("collectors.darknet_paste.fetcher.check_tor"), \
         patch("collectors.darknet_paste.fetcher.requests.Session") as session_cls:
        session = MagicMock()
        session_cls.return_value.__enter__.return_value = session
        session.get.return_value = _fake_response(b"x" * 50, content_length="50")
        with pytest.raises(ResponseTooLargeError):
            fetcher.fetch("http://sitename.onion/paste")


def test_streaming_body_limit_enforced():
    settings = _settings(max_response_size_bytes=10)
    fetcher = DarknetPasteFetcher(settings)
    with patch("collectors.darknet_paste.fetcher.check_tor"), \
         patch("collectors.darknet_paste.fetcher.requests.Session") as session_cls:
        session = MagicMock()
        session_cls.return_value.__enter__.return_value = session
        session.get.return_value = _fake_response(b"x" * 50)
        with pytest.raises(ResponseTooLargeError):
            fetcher.fetch("http://sitename.onion/paste")


def test_malformed_content_length_header_ignored():
    settings = _settings(max_response_size_bytes=10)
    fetcher = DarknetPasteFetcher(settings)
    with patch("collectors.darknet_paste.fetcher.check_tor"), \
         patch("collectors.darknet_paste.fetcher.requests.Session") as session_cls:
        session = MagicMock()
        session_cls.return_value.__enter__.return_value = session
        session.get.return_value = _fake_response(b"x" * 50, content_length="not-a-number")
        with pytest.raises(ResponseTooLargeError):
            fetcher.fetch("http://sitename.onion/paste")


@patch("collectors.darknet_paste.fetcher.check_tor")
def test_request_failure_retries_then_raises(mock_check_tor):
    settings = _settings(max_retries=3, retry_backoff_seconds=0)
    fetcher = DarknetPasteFetcher(settings)
    import requests

    with patch("collectors.darknet_paste.fetcher.requests.Session") as session_cls:
        session = MagicMock()
        session_cls.return_value.__enter__.return_value = session
        session.get.side_effect = requests.exceptions.ConnectionError("refused")

        with pytest.raises(FetchError):
            fetcher.fetch("http://sitename.onion/paste")

    assert session.get.call_count == 3