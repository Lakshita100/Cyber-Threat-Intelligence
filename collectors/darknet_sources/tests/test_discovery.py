"""Tests for discovery, classification and validation."""

from datetime import datetime, timezone

from collectors.darknet_sources.classifier import SourceClassifier
from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darknet_sources.discovery.providers import DiscoveryService
from collectors.darknet_sources.discovery.validator import CandidateValidator
from collectors.darknet_sources.models.registry import (
    SourceCandidate,
    SourceType,
)


def _candidate(url: str = "http://example.onion/") -> SourceCandidate:
    return SourceCandidate(
        candidate_id="c-1",
        candidate_url=url,
        normalized_url=url,
        discovery_method="test",
        discovered_at=datetime.now(timezone.utc),
        discovery_confidence=0.7,
        source_type_hint=SourceType.PASTE,
    )


def test_discovery_service_yields_configured_seeds() -> None:
    settings = DarknetSourcesSettings(
        seed_urls=["http://a.onion/", "http://b.onion/"],
        enabled_discovery_providers=["configured"],
    )
    service = DiscoveryService(settings)
    candidates = service.discover()
    assert len(candidates) == 2
    assert all(c.discovery_method == "configured" for c in candidates)


def test_discovery_deduplicates_across_providers() -> None:
    settings = DarknetSourcesSettings(
        seed_urls=["http://a.onion/"],
        seed_file_path="collectors/darknet_sources/tests/fixtures/does-not-exist.txt",
        enabled_discovery_providers=["configured", "seed_file"],
    )
    service = DiscoveryService(settings)
    assert len(service.discover()) == 1


def test_validator_accepts_onion_paste(tmp_path) -> None:
    settings = DarknetSourcesSettings()
    validator = CandidateValidator(settings)
    result = validator.validate(_candidate())
    assert result.valid
    assert result.evidence["is_onion"] is True


def test_validator_rejects_non_onion(tmp_path) -> None:
    settings = DarknetSourcesSettings()
    validator = CandidateValidator(settings)
    result = validator.validate(_candidate(url="http://example.com/"))
    assert not result.valid
    assert "not_onion" in result.reason


def test_classifier_prioritizes_paste() -> None:
    classifier = SourceClassifier()
    paste = classifier.classify(
        title="paste site", body="this is a paste of credentials dump"
    )
    assert paste == SourceType.PASTE

    unknown = classifier.classify(title="hello", body="nothing meaningful")
    assert unknown == SourceType.UNKNOWN
