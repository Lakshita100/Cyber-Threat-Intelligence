from app.models.events import Indicator

from processing.scoring.service import ScoringService, _severity

NVD_CRITICAL = {
    "lookup": "ok",
    "cve_id": "CVE-2024-3094",
    "cvss": 10.0,
    "severity": "CRITICAL",
}


def test_score_cve_higher_than_ipv4():
    svc = ScoringService()
    cve = Indicator(type="cve", value="CVE-2024-1234", confidence=0.98)
    ipv4 = Indicator(type="ipv4", value="192[.]0[.]2[.]1", confidence=0.95)
    assert svc.score_indicator(cve) > svc.score_indicator(ipv4)


def test_score_uses_nvd_cvss_when_present():
    svc = ScoringService()
    indicator = Indicator(type="cve", value="CVE-2024-3094", confidence=0.5)
    base = svc.score_indicator(indicator, reliability=0.5)
    boosted = svc.score_indicator(
        indicator, reliability=0.5, enrichment=NVD_CRITICAL
    )
    assert boosted > base


def test_score_ignores_failed_nvd_lookup():
    svc = ScoringService()
    indicator = Indicator(type="cve", value="CVE-2024-3094", confidence=0.5)
    base = svc.score_indicator(indicator, reliability=0.5)
    err = svc.score_indicator(
        indicator, reliability=0.5, enrichment={"lookup": "error", "cve_id": "CVE-2024-3094"}
    )
    assert err == base


def test_severity_promoted_by_nvd_critical():
    svc = ScoringService()
    score = svc.score_indicator(
        Indicator(type="cve", value="CVE-2024-3094", confidence=0.9),
        reliability=0.9,
        enrichment=NVD_CRITICAL,
    )
    assert svc.severity_for(score, enrichment=NVD_CRITICAL) == "critical"


def test_severity_falls_back_without_enrichment():
    svc = ScoringService()
    assert svc.severity_for(0.9) == "high"
    assert svc.severity_for(0.6) == "medium"
    assert svc.severity_for(0.2) == "low"


def test_severity_not_promoted_on_failed_lookup():
    svc = ScoringService()
    assert svc.severity_for(0.9, enrichment={"lookup": "error"}) == "high"


def test_severity_buckets():
    assert _severity(0.9) == "high"
    assert _severity(0.6) == "medium"
    assert _severity(0.2) == "low"


def test_empty_event_scores_zero():
    from datetime import UTC, datetime

    from app.models.events import ObservationEvent

    event = ObservationEvent(
        event_id="e",
        source={"name": "x", "type": "rss", "url": "http://x.invalid/"},
        collected_at=datetime.now(UTC),
        record={},
        content_hash="sha256:a",
    )
    assert ScoringService().score_event(event, {}) == 0.0