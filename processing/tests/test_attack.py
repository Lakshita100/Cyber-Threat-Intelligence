"""Unit tests for the ATT&CK catalog and evidence-based mapping provider."""

from processing.enrichment.attack import AttackCatalog, AttackMappingProvider


def _event(text: str) -> object:
    from datetime import datetime

    from app.models.events import ObservationEvent

    return ObservationEvent(
        event_id="evt-attack-test",
        source={"name": "test-paste", "type": "paste", "url": "http://example.test/"},
        collected_at=datetime(2026, 8, 1, 0, 0, 0),
        record={"content": text, "title": "sample"},
        content_hash="abc",
    )


class TestAttackCatalog:
    def test_loads_real_catalog(self):
        catalog = AttackCatalog()
        assert catalog.dataset_version != "unknown"
        assert len(catalog._data["techniques"]) >= 100

    def test_resolve_known_technique(self):
        catalog = AttackCatalog()
        resolved = catalog.resolve("T1190")
        assert resolved is not None
        assert resolved["name"]
        assert isinstance(resolved["tactics"], list)

    def test_resolve_unknown_returns_none(self):
        catalog = AttackCatalog()
        assert catalog.resolve("T9999") is None

    def test_resolve_case_insensitive(self):
        catalog = AttackCatalog()
        assert catalog.resolve("t1190") is not None


class TestAttackMappingProvider:
    def test_content_mention_maps_technique(self):
        provider = AttackMappingProvider()
        result = provider.enrich_event(_event("observed T1190 in the wild"))
        techniques = result["attack_mapping"]["techniques"]
        assert techniques[0]["technique_id"] == "T1190"
        assert techniques[0]["reason"] == "content_mention"
        assert techniques[0]["mapping_confidence"] == 0.6

    def test_content_mention_absent_returns_empty(self):
        provider = AttackMappingProvider()
        result = provider.enrich_event(_event("nothing interesting here"))
        assert result == {}

    def test_cve_mapping_table(self):
        provider = AttackMappingProvider()
        result = provider.enrich_indicator("cve", "CVE-2024-3094")
        techniques = result["attack_mapping"]["techniques"]
        assert techniques[0]["technique_id"] == "T1195.001"
        assert techniques[0]["reason"] == "cve_mapping_table"
        assert techniques[0]["mapping_confidence"] == 0.8

    def test_unknown_cve_returns_empty(self):
        provider = AttackMappingProvider()
        assert provider.enrich_indicator("cve", "CVE-2099-9999") == {}

    def test_non_cve_indicator_returns_empty(self):
        provider = AttackMappingProvider()
        assert provider.enrich_indicator("ipv4", "1.2.3.4") == {}

    def test_cve_mapping_is_evidence_based(self):
        # The provider never maps an indicator alone; the documented table
        # entry is the evidence. Table has no entry for this CVE.
        provider = AttackMappingProvider()
        assert provider.enrich_indicator("cve", "CVE-2026-0001") == {}

    def test_provider_never_maps_from_indicator_alone(self):
        provider = AttackMappingProvider()
        assert provider.enrich_indicator("sha256", "a" * 64) == {}