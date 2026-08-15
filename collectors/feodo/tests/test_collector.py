import pytest
import requests

from app.models.events import Indicator, ObservationEvent
from collectors.feodo.collector import FEODO_FEED_URL, FeodoCollector

FEED_RECORD = {
    "ip_address": "185.130.5.66",
    "port": 443,
    "status": "online",
    "hostname": "fritzbox.example.com",
    "malware": "QakBot",
    "as_name": "Example-AS",
    "as_number": 64512,
    "first_seen": "2026-08-01 12:00:00",
}


def _collector(records):
    collector = FeodoCollector()
    collector.fetch_feed = lambda: records
    return collector


def test_collect_emits_defanged_ipv4_event():
    events = _collector([FEED_RECORD]).collect()
    assert len(events) == 1
    event = events[0]
    assert isinstance(event, dict)
    assert event["event_id"]
    assert event["source"]["name"] == "feodo_tracker"
    assert event["source"]["type"] == "clearweb"
    ipv4s = [i for i in event["indicators"] if i["type"] == "ipv4"]
    assert ipv4s and ipv4s[0]["value"] == "185[.]130[.]5[.]66"
    assert ipv4s[0]["defanged"] is True


def test_collect_detects_ipv6():
    record = {**FEED_RECORD, "ip_address": "2001:db8::1"}
    event = _collector([record]).collect()[0]
    types = {i["type"] for i in event["indicators"]}
    assert "ipv6" in types


def test_collect_hostname_typed_onion_or_domain():
    onion = {**FEED_RECORD, "hostname": "c2abuse.onion"}
    domain = {**FEED_RECORD, "hostname": "c2.example.com"}
    onion_types = {i["type"] for i in _collector([onion]).collect()[0]["indicators"]}
    domain_types = {i["type"] for i in _collector([domain]).collect()[0]["indicators"]}
    assert "onion" in onion_types
    assert "domain" in domain_types
    domain_ind = next(
        i for i in _collector([domain]).collect()[0]["indicators"] if i["type"] == "domain"
    )
    assert domain_ind["value"] == "c2[.]example[.]com"


def test_collect_skips_records_without_ip():
    events = _collector([{**FEED_RECORD, "ip_address": None}]).collect()
    assert events == []


def test_collect_confidence_reflects_status():
    online = _collector([{**FEED_RECORD, "status": "online"}]).collect()[0]
    offline = _collector([{**FEED_RECORD, "status": "offline"}]).collect()[0]
    assert online["indicators"][0]["confidence"] == 0.9
    assert offline["indicators"][0]["confidence"] == 0.5


def test_collect_records_are_stable():
    record = {**FEED_RECORD}
    first = _collector([record]).collect()[0]
    second = _collector([{**FEED_RECORD}]).collect()[0]
    assert first["content_hash"] == second["content_hash"]
    assert first["record"]["record_id"] == "feodo_185.130.5.66"
    assert first["content_hash"].startswith("sha256:")


def test_events_conform_to_observation_event_schema():
    raw = _collector([FEED_RECORD]).collect()[0]
    restored = ObservationEvent.model_validate(raw)
    assert isinstance(restored.indicators[0], Indicator)


def test_fetch_feed_rejects_non_list_payload(monkeypatch):
    collector = FeodoCollector()

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"not": "a list"}

    monkeypatch.setattr("collectors.feodo.collector.requests.get", lambda *a, **k: FakeResponse())
    with pytest.raises(TypeError):
        collector.fetch_feed()


def test_fetch_feed_raises_on_http_error(monkeypatch):
    collector = FeodoCollector()

    def boom(*args, **kwargs):
        raise requests.exceptions.HTTPError("502")

    monkeypatch.setattr("collectors.feodo.collector.requests.get", boom)
    with pytest.raises(requests.exceptions.HTTPError):
        collector.fetch_feed()


def test_feed_url_is_abuse_ch_blocklist():
    assert FEODO_FEED_URL == "https://feodotracker.abuse.ch/downloads/ipblocklist.json"