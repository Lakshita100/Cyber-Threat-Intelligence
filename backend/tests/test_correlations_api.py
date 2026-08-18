"""Unit tests for the Level 3 correlation API endpoints."""

from fastapi.testclient import TestClient
from processing.correlation.models import (
    AttackPatternInfo,
    FindingCorrelation,
    GraphNeighbors,
    IndicatorCorrelation,
    SourceRelationships,
)

import app.api.correlations as correlations_api
import app.api.findings as findings_api
from app.main import app

_INDICATOR = {"type": "ipv4", "value": "1.2.3.4", "confidence": 0.9}

_CORRELATION = {
    "finding_id": 1,
    "event_id": "evt-1",
    "indicator": _INDICATOR,
    "source_name": "darknet_paste",
    "related_findings": [
        {
            "finding_id": 2,
            "event_id": "evt-2",
            "source_name": "otx",
            "indicator": _INDICATOR,
            "risk_score": 0.8,
            "severity": "high",
            "collected_at": "2026-08-01T02:00:00+00:00",
            "correlation_score": 0.65,
            "reasons": [
                {"code": "shared_indicator", "label": "Shared indicator",
                 "evidence": "indicator ipv4:1.2.3.4 observed in both events",
                 "contribution": 0.5}
            ],
        }
    ],
    "shared_indicators": [_INDICATOR],
    "sources": ["darknet_paste", "otx"],
    "techniques": [],
    "vulnerabilities": [],
    "correlation_score": 0.8,
    "reasons": [
        {"code": "shared_indicator", "label": "Shared indicator",
         "evidence": "indicator ipv4:1.2.3.4 observed in both events", "contribution": 0.5},
        {"code": "source_diversity", "label": "Source diversity",
         "evidence": "indicator observed by 2 independent sources", "contribution": 0.15},
    ],
}

_INDICATOR_CORR = {
    "indicator": _INDICATOR,
    "observing_events": [
        {"event_id": "evt-1", "source_name": "darknet_paste", "collected_at": None,
         "severity": "high", "shared_indicators": [], "reasons": []}
    ],
    "sources": ["darknet_paste", "otx"],
    "techniques": [{"technique_id": "T1190", "name": "Exploit Public-Facing Application",
                    "tactics": ["initial-access"], "dataset_version": "test"}],
    "vulnerabilities": [],
    "distinct_sources": 2,
}

_ATTACK_PATTERN = {
    "technique_id": "T1190",
    "name": "Exploit Public-Facing Application",
    "tactics": ["initial-access"],
    "dataset_version": "test",
    "indicators": [_INDICATOR],
    "event_ids": ["evt-1"],
    "finding_ids": [1],
}

_SOURCE_REL = {
    "source_name": "otx",
    "event_ids": ["evt-1", "evt-2"],
    "indicator_count": 0,
    "observed_events": 2,
}

_NEIGHBORS = {
    "entity_type": "event",
    "entity_id": "evt-1",
    "depth": 1,
    "neighbors": [
        {"entity_type": "event", "entity_id": "evt-2", "label": "evt-2",
         "properties": {"source_name": "otx", "severity": "high", "collected_at": None},
         "relationship": "CONTAINS"}
    ],
}


class _FakeService:
    def correlate_finding(self, finding_id):
        if finding_id != 1:
            raise ValueError("finding 1 not found")
        return FindingCorrelation.model_validate(_CORRELATION)

    def related_findings(self, finding_id):
        return self.correlate_finding(finding_id)

    def indicator_correlation(self, indicator_type, indicator_value):
        return IndicatorCorrelation.model_validate(_INDICATOR_CORR)

    def attack_pattern(self, technique_id):
        return AttackPatternInfo.model_validate(_ATTACK_PATTERN)

    def source_relationships(self, source_name, limit=100):
        return SourceRelationships.model_validate(_SOURCE_REL)

    def neighbors(self, entity_type, entity_id, depth=1):
        if entity_type == "bogus":
            raise ValueError("unsupported entity_type 'bogus'")
        return GraphNeighbors.model_validate(_NEIGHBORS)

    def close(self):
        return None


def _patch(monkeypatch):
    monkeypatch.setattr(correlations_api, "_service", lambda: _FakeService())
    monkeypatch.setattr(findings_api, "CorrelationService", lambda reader, repository: _FakeService())


def _patch_repo(monkeypatch):
    class Fake:
        def get(self, finding_id):
            return {"id": finding_id} if finding_id == 1 else None

    monkeypatch.setattr(findings_api, "_repository", lambda: Fake())


def test_correlate_finding(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/findings/1")
    assert response.status_code == 200
    body = response.json()
    assert body["correlation_score"] == 0.8
    assert body["related_findings"][0]["reasons"][0]["code"] == "shared_indicator"


def test_correlate_finding_not_found(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/findings/999")
    assert response.status_code == 404


def test_correlate_indicator(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/indicators/ipv4/1.2.3.4")
    assert response.status_code == 200
    assert response.json()["distinct_sources"] == 2


def test_attack_pattern(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/attack-patterns/T1190")
    assert response.status_code == 200
    assert response.json()["name"].startswith("Exploit")


def test_source_relationships(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/sources/otx/relationships")
    assert response.status_code == 200
    assert response.json()["observed_events"] == 2


def test_graph_neighbors(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/graph/event/evt-1/neighbors")
    assert response.status_code == 200
    assert response.json()["neighbors"][0]["relationship"] == "CONTAINS"


def test_graph_neighbors_unsupported_type(monkeypatch):
    _patch(monkeypatch)
    response = TestClient(app).get("/correlations/graph/bogus/x/neighbors")
    assert response.status_code == 422


def test_finding_related(monkeypatch):
    _patch(monkeypatch)
    _patch_repo(monkeypatch)
    response = TestClient(app).get("/findings/1/related")
    assert response.status_code == 200
    assert response.json()["correlation_score"] == 0.8


def test_finding_related_not_found(monkeypatch):
    _patch(monkeypatch)
    _patch_repo(monkeypatch)
    response = TestClient(app).get("/findings/999/related")
    assert response.status_code == 404


def test_health_still_ok():
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"