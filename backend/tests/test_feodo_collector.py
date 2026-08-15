from unittest.mock import MagicMock, patch

import pytest
import requests

from backend.app.models.events import ObservationEvent
from collectors.common.utils import compute_hash, defang_domain, defang_ip
from collectors.feodo.collector import FeodoCollector


def test_defang_utilities():
    assert defang_ip("192.168.1.1") == "192[.]168[.]1[.]1"
    assert defang_ip("2001:db8::1") == "2001[:]db8[:][:]1"
    assert defang_domain("malicious-c2.com") == "malicious-c2[.]com"

    sample_record = {"ip": "1.1.1.1", "status": "online"}
    h = compute_hash(sample_record)
    assert h.startswith("sha256:")
    assert len(h) == 7 + 64


@patch("requests.get")
def test_feodo_collector_success(mock_get):
    sample_feed = [
        {
            "ip_address": "162.243.103.246",
            "port": 8080,
            "status": "offline",
            "hostname": None,
            "as_number": 14061,
            "as_name": "DIGITALOCEAN-ASN",
            "country": "US",
            "first_seen": "2022-06-04 21:24:53",
            "last_online": "2026-03-07",
            "malware": "Emotet",
        },
        {
            "ip_address": "50.16.16.211",
            "port": 443,
            "status": "online",
            "hostname": "c2.badsite.com",
            "as_number": 14618,
            "as_name": "AMAZON-AES",
            "country": "US",
            "first_seen": "2023-01-01 10:00:00",
            "last_online": "2026-08-15",
            "malware": "Dridex",
        },
    ]

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = sample_feed
    mock_get.return_value = mock_response

    collector = FeodoCollector()
    events = collector.collect()

    assert len(events) == 2

    # Validate schema compliance by instantiating ObservationEvent for each output dict
    for event_dict in events:
        event_obj = ObservationEvent.model_validate(event_dict)
        assert event_obj.schema_version == "1.0"
        assert event_obj.source["name"] == "feodo_tracker"
        assert event_obj.content_hash.startswith("sha256:")

    # Verify first event (offline, no hostname)
    ev1 = events[0]
    assert ev1["indicators"][0]["value"] == "162[.]243[.]103[.]246"
    assert ev1["indicators"][0]["confidence"] == 0.5
    assert len(ev1["indicators"]) == 1

    # Verify second event (online, with hostname)
    ev2 = events[1]
    assert ev2["indicators"][0]["value"] == "50[.]16[.]16[.]211"
    assert ev2["indicators"][0]["confidence"] == 0.9
    assert len(ev2["indicators"]) == 2
    assert ev2["indicators"][1]["type"] == "domain"
    assert ev2["indicators"][1]["value"] == "c2[.]badsite[.]com"


@patch("requests.get")
def test_feodo_collector_empty(mock_get):
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = []
    mock_get.return_value = mock_response

    collector = FeodoCollector()
    events = collector.collect()
    assert events == []


@patch("requests.get")
def test_feodo_collector_invalid_json_type(mock_get):
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"error": "not a list"}
    mock_get.return_value = mock_response

    collector = FeodoCollector()
    with pytest.raises(TypeError, match="Expected a JSON array"):
        collector.collect()


@patch("requests.get")
def test_feodo_collector_http_error(mock_get):
    mock_response = MagicMock()
    mock_response.raise_for_status.side_effect = requests.exceptions.HTTPError("500 Server Error")
    mock_get.return_value = mock_response

    collector = FeodoCollector()
    with pytest.raises(requests.exceptions.HTTPError):
        collector.collect()
