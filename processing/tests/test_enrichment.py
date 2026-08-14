from app.models.events import Indicator, ObservationEvent

from processing.enrichment.nvd import NvdClient
from processing.enrichment.service import EnrichmentService


def _event(source_type: str) -> ObservationEvent:
    from datetime import UTC, datetime

    return ObservationEvent(
        event_id="e",
        source={"name": "x", "type": source_type, "url": "http://x.invalid/"},
        collected_at=datetime.now(UTC),
        record={},
        indicators=[Indicator(type="cve", value="CVE-2024-1234", confidence=0.9)],
        content_hash="sha256:a",
    )


def test_source_reliability_for_darknet():
    event = _event("darknet")
    enrichment = EnrichmentService().enrich_event(event)
    assert enrichment["source_reliability"]["reliability"] == 0.6


class _FakeClient(NvdClient):
    def lookup(self, cve_id: str):
        return {
            "cve_id": cve_id.upper(),
            "cvss": 9.8,
            "severity": "CRITICAL",
            "description": "desc",
            "published": "2024-01-01T00:00:00",
            "references": [],
            "lookup": "ok",
        }


def test_cve_mapping_for_cve_indicator():
    from processing.enrichment.service import CveMappingProvider

    provider = CveMappingProvider(client=_FakeClient())
    enrichment = provider.enrich_indicator("cve", "cve-2024-1234")
    assert enrichment["cve_id"] == "CVE-2024-1234"
    assert enrichment["lookup"] == "ok"
    assert enrichment["cvss"] == 9.8


def test_cve_mapping_ignores_other_types():
    from processing.enrichment.service import CveMappingProvider

    provider = CveMappingProvider(client=_FakeClient())
    enrichment = provider.enrich_indicator("ipv4", "1.2.3.4")
    assert enrichment == {}


def test_provider_failure_does_not_raise():
    class Boom:
        name = "boom"

        def enrich_event(self, event):
            raise RuntimeError("provider exploded")

        def enrich_indicator(self, type_, value):
            raise RuntimeError("provider exploded")

    result = EnrichmentService(providers=[Boom()]).enrich_event(_event("rss"))
    assert result == {}