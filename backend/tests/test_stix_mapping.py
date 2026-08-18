"""Tests for STIX 2.1 mapping and bundle export."""

import json
from datetime import UTC, datetime

import pytest
import stix2

from app.services.findings import FindingsRepository
from app.sharing import stix_mapping as mapping
from app.sharing.config import SharingSettings
from app.sharing.stix_export import StixExporter

SETTINGS = SharingSettings()
NOW = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)

IPV4_FINDING = {
    "id": 1,
    "event_id": "evt-1",
    "source_name": "otx",
    "source_type": "clearweb",
    "source_url": "https://otx.example/",
    "record_id": "r-1",
    "indicator_type": "ipv4",
    "indicator_value": "185[.]130[.]5[.]66",
    "defanged": True,
    "confidence": 0.95,
    "enrichment": {},
    "risk_score": 0.7,
    "severity": "high",
    "created_at": NOW,
}

CVE_FINDING = {
    **IPV4_FINDING,
    "id": 2,
    "record_id": "r-2",
    "indicator_type": "cve",
    "indicator_value": "CVE-2024-3094",
    "enrichment": {
        "description": "xz utils backdoor",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-3094"],
    },
    "risk_score": 0.95,
    "severity": "critical",
}

DOMAIN_FINDING = {
    **IPV4_FINDING,
    "id": 3,
    "event_id": "evt-2",
    "record_id": "r-3",
    "source_name": "feodo",
    "source_type": "feodo",
    "indicator_type": "domain",
    "indicator_value": "c2[.]example[.]com",
    "risk_score": 0.5,
    "severity": "medium",
}


def _parse(bundle: stix2.Bundle) -> dict:
    return json.loads(bundle.serialize())


def test_indicator_pattern_builds_valid_patterns():
    assert mapping.indicator_pattern("ipv4", "1.2.3.4") == "[ipv4-addr:value = '1.2.3.4']"
    assert (
        mapping.indicator_pattern("sha256", "a" * 64)
        == "[file:hashes.'SHA-256' = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']"
    )


def test_indicator_pattern_rejects_unsupported():
    with pytest.raises(ValueError):
        mapping.indicator_pattern("unknown", "x")


def test_identity_for_source_is_deterministic():
    a = mapping.identity_for_source("otx", "clearweb")
    b = mapping.identity_for_source("otx", "clearweb")
    assert a.id == b.id
    assert a.name == "otx"
    assert a.identity_class == "organization"
    assert json.loads(a.serialize())["x_source_type"] == "clearweb"


def test_identity_differs_by_source():
    a = mapping.identity_for_source("otx", "clearweb")
    b = mapping.identity_for_source("feodo", "feodo")
    assert a.id != b.id


def test_vulnerability_from_cve():
    vuln = mapping.vulnerability_from_finding(CVE_FINDING, settings=SETTINGS)
    data = json.loads(vuln.serialize())
    assert data["type"] == "vulnerability"
    assert data["name"] == "CVE-2024-3094"
    assert data["external_references"][0]["external_id"] == "CVE-2024-3094"
    assert data["x_risk_score"] == 0.95
    assert data["x_severity"] == "critical"


def test_sco_from_ipv4_finding():
    sco = mapping.sco_from_finding(IPV4_FINDING, settings=SETTINGS)
    data = json.loads(sco.serialize())
    assert data["type"] == "ipv4-addr"
    assert data["value"] == "185.130.5.66"


def test_sco_from_hash_finding():
    h = "a" * 64
    finding = {**IPV4_FINDING, "indicator_type": "sha256", "indicator_value": h}
    sco = mapping.sco_from_finding(finding, settings=SETTINGS)
    data = json.loads(sco.serialize())
    assert data["type"] == "file"
    assert data["hashes"]["SHA-256"] == h


def test_indicator_from_finding_has_machine_readable_pattern():
    indicator = mapping.indicator_from_finding(IPV4_FINDING, settings=SETTINGS, created_at=NOW)
    data = json.loads(indicator.serialize())
    assert data["type"] == "indicator"
    assert data["pattern"] == "[ipv4-addr:value = '185.130.5.66']"
    assert "[.]" not in data["pattern"]
    assert data["confidence"] == 95
    assert data["x_defanged"] == "185[.]130[.]5[.]66"


def test_observed_data_references_sco_id():
    sco = mapping.sco_from_finding(IPV4_FINDING, settings=SETTINGS)
    observed = mapping.observed_data_from_finding(
        IPV4_FINDING, settings=SETTINGS, observed_at=NOW, sco_refs=[sco.id]
    )
    data = json.loads(observed.serialize())
    assert data["type"] == "observed-data"
    assert data["object_refs"] == [sco.id]
    assert data["number_observed"] == 1


def test_observed_data_id_is_deterministic():
    assert mapping.observed_data_id("evt-1") == mapping.observed_data_id("evt-1")
    assert mapping.observed_data_id("evt-1") != mapping.observed_data_id("evt-2")


def test_report_from_finding():
    sco = mapping.sco_from_finding(IPV4_FINDING, settings=SETTINGS)
    indicator = mapping.indicator_from_finding(IPV4_FINDING, settings=SETTINGS, created_at=NOW)
    report = mapping.report_from_finding(
        IPV4_FINDING,
        settings=SETTINGS,
        published_at=NOW,
        object_refs=[indicator.id, sco.id],
    )
    data = json.loads(report.serialize())
    assert data["type"] == "report"
    assert data["object_refs"] == [indicator.id, sco.id]
    assert data["x_source_url"] == "https://otx.example/"


def test_map_finding_cve_produces_vulnerability_only():
    objects = mapping.map_finding(
        CVE_FINDING, settings=SETTINGS, created_at=NOW, sco_refs=[], report_refs=[]
    )
    assert [json.loads(o.serialize())["type"] for o in objects] == ["vulnerability"]


def test_map_finding_indicator_produces_sco_and_indicator():
    objects = mapping.map_finding(
        IPV4_FINDING, settings=SETTINGS, created_at=NOW, sco_refs=[], report_refs=[]
    )
    types = sorted(json.loads(o.serialize())["type"] for o in objects)
    assert types == ["indicator", "ipv4-addr"]


def test_bundle_from_rows_structure():
    exporter = StixExporter(FindingsRepository("unused"), SETTINGS)
    bundle = exporter.bundle_from_rows([IPV4_FINDING, DOMAIN_FINDING], dedupe=True)
    data = _parse(bundle)
    assert data["type"] == "bundle"
    assert all(o["spec_version"] == "2.1" for o in data["objects"])
    types = sorted(o["type"] for o in data["objects"])
    assert types == [
        "domain-name",
        "identity",
        "identity",
        "indicator",
        "indicator",
        "ipv4-addr",
        "observed-data",
        "observed-data",
        "report",
        "report",
    ]


def test_bundle_round_trips_through_stix2_parser():
    exporter = StixExporter(FindingsRepository("unused"), SETTINGS)
    bundle = exporter.bundle_from_rows([IPV4_FINDING, DOMAIN_FINDING], dedupe=True)
    parsed = stix2.parse(bundle.serialize(), allow_custom=True)
    assert len(parsed.objects) == 10


def test_bundle_with_cve_emits_vulnerability_and_references():
    exporter = StixExporter(FindingsRepository("unused"), SETTINGS)
    bundle = exporter.bundle_from_rows([IPV4_FINDING, CVE_FINDING], dedupe=True)
    data = _parse(bundle)
    types = [o["type"] for o in data["objects"]]
    assert "vulnerability" in types
    report = next(o for o in data["objects"] if o["type"] == "report")
    observed = next(o for o in data["objects"] if o["type"] == "observed-data")
    vuln = next(o for o in data["objects"] if o["type"] == "vulnerability")
    ipv4 = next(o for o in data["objects"] if o["type"] == "ipv4-addr")
    indicator = next(o for o in data["objects"] if o["type"] == "indicator")
    # ObservedData may only reference SCOs.
    assert set(observed["object_refs"]) == {ipv4["id"]}
    # Report references indicators, vulnerabilities and observed-data.
    assert {vuln["id"], indicator["id"], observed["id"]} <= set(report["object_refs"])


def test_bundle_dedupe_merges_same_indicator():
    second = {**IPV4_FINDING, "id": 9, "event_id": "evt-9", "source_name": "feodo"}
    exporter = StixExporter(FindingsRepository("unused"), SETTINGS)
    bundle = exporter.bundle_from_rows([IPV4_FINDING, second], dedupe=True)
    data = _parse(bundle)
    indicators = [o for o in data["objects"] if o["type"] == "indicator"]
    assert len(indicators) == 1
    observed = [o for o in data["objects"] if o["type"] == "observed-data"]
    assert len(observed) == 2


def test_bundle_without_dedupe_keeps_all():
    second = {**IPV4_FINDING, "id": 9, "event_id": "evt-9", "source_name": "feodo"}
    exporter = StixExporter(FindingsRepository("unused"), SETTINGS)
    bundle = exporter.bundle_from_rows([IPV4_FINDING, second], dedupe=False)
    data = _parse(bundle)
    indicators = [o for o in data["objects"] if o["type"] == "indicator"]
    assert len(indicators) == 2


def test_export_bundle_delegates_filters_to_repo(monkeypatch):
    calls = {}

    class FakeRepo:
        def list(self, **kwargs):
            calls.update(kwargs)
            return [IPV4_FINDING]

    exporter = StixExporter(FakeRepo(), SETTINGS)
    bundle = exporter.export_bundle(
        severity="high",
        indicator_type="ipv4",
        source_name="otx",
        event_id="evt-1",
        limit=10,
        offset=5,
        dedupe=True,
    )
    assert calls["severity"] == "high"
    assert calls["indicator_type"] == "ipv4"
    assert calls["source_name"] == "otx"
    assert calls["event_id"] == "evt-1"
    assert calls["limit"] == 10
    assert calls["offset"] == 5
    assert _parse(bundle)["type"] == "bundle"