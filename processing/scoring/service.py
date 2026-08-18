"""Scoring stage: compute a risk score and severity for each finding.

Scoring combines extraction confidence, enrichment reliability, the indicator
type, and (when available) authoritative NVD CVSS data into a single 0-1 risk
score. It is a heuristic baseline, not a finished threat assessment.
"""

from typing import Any

from app.models.events import Indicator, ObservationEvent

_TYPE_WEIGHT = {
    "ipv4": 0.5,
    "ipv6": 0.5,
    "domain": 0.6,
    "url": 0.6,
    "md5": 0.7,
    "sha1": 0.7,
    "sha256": 0.7,
    "cve": 0.9,
    "onion": 0.8,
    "email": 0.5,
}

_DARKNET_TYPES = {"darknet"}

# NVD severity ranks for promotion when authoritative data is present.
_NVD_SEVERITY_LEVEL = {
    "CRITICAL": 0.95,
    "HIGH": 0.8,
    "MEDIUM": 0.55,
    "LOW": 0.35,
    "NONE": 0.1,
}


def _severity(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"


def _nvd_cvss(enrichment: dict[str, Any] | None) -> float | None:
    if not enrichment:
        return None
    if enrichment.get("lookup") != "ok":
        return None
    cvss = enrichment.get("cvss")
    return float(cvss) if cvss is not None else None


class ScoringService:
    """Computes risk scores for indicators and events."""

    def score_indicator(
        self,
        indicator: Indicator,
        *,
        reliability: float = 0.5,
        enrichment: dict[str, Any] | None = None,
    ) -> float:
        type_weight = _TYPE_WEIGHT.get(indicator.type, 0.5)
        base = type_weight * 0.6 + reliability * 0.4
        cvss = _nvd_cvss(enrichment)
        if cvss is not None:
            cvss_norm = min(1.0, max(0.0, cvss / 10.0))
            base = base * 0.5 + cvss_norm * 0.5
        return round(min(1.0, max(0.0, base)), 3)

    def severity_for(
        self,
        score: float,
        enrichment: dict[str, Any] | None = None,
    ) -> str:
        """Return NVD severity when authoritative data is available, else
        derive it from the heuristic score."""
        if enrichment and enrichment.get("lookup") == "ok":
            nvd_severity = str(enrichment.get("severity", "")).upper()
            if nvd_severity in _NVD_SEVERITY_LEVEL:
                return nvd_severity.lower()
        return _severity(score)

    def score_event(
        self,
        event: ObservationEvent,
        indicator_scores: dict[str, float],
        *,
        reliability: float = 0.5,
    ) -> float:
        if not indicator_scores:
            return 0.0
        source_boost = 0.15 if event.source.get("type") in _DARKNET_TYPES else 0.0
        mean = sum(indicator_scores.values()) / len(indicator_scores)
        return round(min(1.0, max(0.0, mean + source_boost)), 3)


__all__ = ["ScoringService", "_nvd_cvss", "_severity"]