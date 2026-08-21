"""Tests for the Threat Story / Threat DNA feature (Level 6).

Covers the deterministic scoring/analytics functions, the API contract, and
the correlation engine itself (DB-backed, mirroring the existing persistence
test pattern: skipped automatically when PostgreSQL is unreachable).
"""

import os
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from fastapi.testclient import TestClient

import app.api.threat_stories as threat_stories_api
from app.main import app
from app.services.threat_story import (
    ThreatStoryService,
    build_story_summary,
    calculate_story_confidence,
    calculate_story_risk,
    generate_title,
)

_DSN = os.environ.get(
    "THREAT_STORY_TEST_DATABASE_URL",
    "postgresql://cti:cti@localhost:5432/cti",
)

_OLD = datetime.now(UTC) - timedelta(days=30)
_RECENT = datetime.now(UTC)


def _finding(**overrides) -> dict:
    base = {
        "id": 1,
        "event_id": "evt-1",
        "source_name": "otx",
        "source_url": "https://otx.invalid/",
        "indicator_type": "domain",
        "indicator_value": "evil.example",
        "risk_score": 0.7,
        "created_at": _OLD,
    }
    base.update(overrides)
    return base


def _relationship(**overrides) -> dict:
    base = {
        "indicator_type": "domain",
        "indicator_value": "evil.example",
        "relationship_type": "SAME_INDICATOR",
        "relationship_status": "CONFIRMED",
        "relationship_strength": 1.0,
        "source_name": "otx",
        "evidence": "same canonical indicator already in investigation",
    }
    base.update(overrides)
    return base


# --------------------------------------------------------------------------- #
# Deterministic scoring / analytics functions
# --------------------------------------------------------------------------- #


def test_risk_single_finding_uses_base_risk():
    risk = calculate_story_risk([_finding(risk_score=0.9)])
    assert risk["base_risk"] == 90
    assert risk["multi_source_bonus"] == 0
    assert risk["correlation_bonus"] == 0
    assert risk["recency_bonus"] == 0
    assert risk["final_risk"] == 90


def test_risk_multi_source_bonus():
    risk = calculate_story_risk(
        [
            _finding(source_name="otx", risk_score=0.7),
            _finding(source_name="www.cisa.gov", risk_score=0.7),
        ]
    )
    assert risk["multi_source_bonus"] == 4
    assert risk["final_risk"] == 74


def test_risk_clamps_to_100():
    risk = calculate_story_risk(
        [
            _finding(risk_score=1.0, created_at=_RECENT),
            _finding(risk_score=1.0, source_name="www.cisa.gov", created_at=_RECENT),
        ]
    )
    assert risk["final_risk"] == 100


def test_risk_empty_findings_is_zero():
    risk = calculate_story_risk([])
    assert risk["final_risk"] == 0


def test_confidence_single_source_is_low():
    conf = calculate_story_confidence([_finding()], [])
    assert conf["confidence_score"] < 50
    assert conf["independent_sources"] == 1
    assert conf["reasons"]


def test_confidence_multi_source_higher_than_single():
    single = calculate_story_confidence([_finding()], [])
    multi = calculate_story_confidence(
        [
            _finding(source_name="otx"),
            _finding(source_name="www.cisa.gov", indicator_value="evil.example"),
        ],
        [],
    )
    assert multi["confidence_score"] > single["confidence_score"]


def test_confidence_confirmed_relationships_raise_score():
    relationships = [_relationship(), _relationship()]
    conf = calculate_story_confidence(
        [_finding(), _finding(source_name="www.cisa.gov")], relationships
    )
    assert conf["confirmed_relationships"] == 2
    assert conf["confidence_score"] <= 100


def test_confidence_clamps_and_is_explainable():
    relationships = [_relationship() for _ in range(20)]
    findings = [_finding(source_name=f"s{i}") for i in range(6)]
    conf = calculate_story_confidence(findings, relationships)
    assert 0 <= conf["confidence_score"] <= 100
    assert conf["reasons"]


def test_generate_title_domain():
    title = generate_title(
        [
            {
                "indicator_type": "domain",
                "indicator_value": "evil.example",
                "risk": 0.9,
                "sources": ["otx"],
            }
        ]
    )
    assert title == "Investigation involving evil.example"


def test_generate_title_ip():
    title = generate_title(
        [
            {
                "indicator_type": "ipv4",
                "indicator_value": "5[.]6[.]7[.]8",
                "risk": 0.8,
                "sources": ["otx"],
            }
        ]
    )
    assert title == "IP infrastructure cluster involving 5[.]6[.]7[.]8"


def test_generate_title_cve():
    title = generate_title(
        [
            {
                "indicator_type": "cve",
                "indicator_value": "CVE-2024-1234",
                "risk": 1.0,
                "sources": ["otx"],
            }
        ]
    )
    assert title == "Investigation involving CVE-2024-1234"


def test_generate_title_empty():
    assert generate_title([]) == "Investigation"


def test_summary_confirmed_potential_split():
    summary = build_story_summary(
        findings=[_finding(), _finding(source_name="www.cisa.gov")],
        entities=[],
        relationships=[
            _relationship(),
            _relationship(
                relationship_type="MENTIONED_WITH",
                relationship_status="INFERRED",
                relationship_strength=0.4,
            ),
        ],
    )
    assert summary["finding_count"] == 2
    assert summary["source_count"] == 2
    assert len(summary["confirmed"]) == 1
    assert len(summary["potential"]) == 1
    assert "findings" in summary["text"]


# --------------------------------------------------------------------------- #
# API contract
# --------------------------------------------------------------------------- #


def _fake_service():
    detail = {
        "id": 1,
        "title": "Investigation involving evil.example",
        "status": "ACTIVE",
        "first_seen": "2026-08-14T00:00:00+00:00",
        "last_seen": "2026-08-14T01:00:00+00:00",
        "overall_risk": 74,
        "overall_confidence": 50,
        "finding_count": 2,
        "entity_count": 1,
        "source_count": 2,
        "created_at": "2026-08-14T00:00:00+00:00",
        "updated_at": "2026-08-14T01:00:00+00:00",
        "summary": {
            "text": "This investigation contains 2 findings.",
            "confirmed": [],
            "potential": [],
            "finding_count": 2,
            "indicator_type_count": 1,
            "source_count": 2,
        },
        "entities": [
            {
                "indicator_type": "domain",
                "indicator_value": "evil.example",
                "risk": 70,
                "first_seen": "2026-08-14T00:00:00+00:00",
                "last_seen": "2026-08-14T01:00:00+00:00",
                "source_count": 2,
                "sources": ["otx", "www.cisa.gov"],
                "finding_count": 2,
            }
        ],
        "evidence": [_relationship()],
        "findings": [_finding()],
        "risk_explanation": calculate_story_risk([_finding()]),
        "confidence_explanation": calculate_story_confidence([_finding()], []),
    }

    class Fake:
        def list_investigations(self, **kwargs):
            return {"count": 1, "items": [detail]}

        def active_stories(self, limit=5):
            return [detail]

        def get_investigation(self, story_id):
            return detail if story_id == 1 else None

        def get_timeline(self, story_id):
            return {"investigation_id": story_id, "events": []}

        def get_entities(self, story_id):
            return {"investigation_id": story_id, "entities": detail["entities"]}

        def get_evidence(self, story_id):
            return {"investigation_id": story_id, "evidence": detail["evidence"]}

        def get_graph(self, story_id):
            return {
                "investigation_id": story_id,
                "available": False,
                "note": "graph unavailable",
                "nodes": [],
                "edges": [],
            }

        def reconcile_window(self, hours=None):
            return {"events": 1, "findings": 2, "created": 1, "attached": 0}

    return Fake()


def _scrape_strings(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _scrape_strings(v, out)
    elif isinstance(value, list):
        for v in value:
            _scrape_strings(v, out)


def test_threat_stories_list(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    response = TestClient(app).get("/threat-stories")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    assert body["items"][0]["title"].startswith("Investigation involving")


def test_threat_stories_active(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    response = TestClient(app).get("/threat-stories/active")
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert response.json()[0]["id"] == 1


def test_threat_story_detail(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    response = TestClient(app).get("/threat-stories/1")
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == 1
    assert body["summary"]["text"]
    assert body["risk_explanation"]["final_risk"] >= 0
    assert body["confidence_explanation"]["confidence_score"] >= 0


def test_threat_story_detail_not_found(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    assert TestClient(app).get("/threat-stories/999").status_code == 404


def test_threat_story_timeline(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    assert TestClient(app).get("/threat-stories/1/timeline").status_code == 200
    assert TestClient(app).get("/threat-stories/999/timeline").status_code == 404


def test_threat_story_entities(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    response = TestClient(app).get("/threat-stories/1/entities")
    assert response.status_code == 200
    assert response.json()["entities"][0]["indicator_value"] == "evil.example"


def test_threat_story_evidence(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    response = TestClient(app).get("/threat-stories/1/evidence")
    assert response.status_code == 200
    assert response.json()["evidence"][0]["relationship_status"] == "CONFIRMED"


def test_threat_story_graph(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    response = TestClient(app).get("/threat-stories/1/graph")
    assert response.status_code == 200
    body = response.json()
    assert body["available"] is False
    assert body["nodes"] == []


def test_threat_story_api_is_json_serializable_without_object_object(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    for path in [
        "/threat-stories",
        "/threat-stories/active",
        "/threat-stories/1",
        "/threat-stories/1/timeline",
        "/threat-stories/1/entities",
        "/threat-stories/1/evidence",
        "/threat-stories/1/graph",
    ]:
        response = TestClient(app).get(path)
        assert response.status_code == 200
        strings: list[str] = []
        _scrape_strings(response.json(), strings)
        assert not any("[object Object]" in s for s in strings), path


def test_reconcile_requires_admin_key_when_configured(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    import app.api.security as security

    monkeypatch.setattr(security.settings, "api_key", "secret-key")
    client = TestClient(app)
    assert client.post("/threat-stories/reconcile").status_code == 401
    assert (
        client.post("/threat-stories/reconcile", headers={"X-API-Key": "wrong"}).status_code
        == 401
    )
    assert (
        client.post(
            "/threat-stories/reconcile", headers={"X-API-Key": "secret-key"}
        ).status_code
        == 200
    )


def test_reconcile_open_when_no_key_configured(monkeypatch):
    monkeypatch.setattr(threat_stories_api, "_service", _fake_service)
    import app.api.security as security

    monkeypatch.setattr(security.settings, "api_key", "")
    assert TestClient(app).post("/threat-stories/reconcile").status_code == 200


# --------------------------------------------------------------------------- #
# Correlation engine (DB-backed)
# --------------------------------------------------------------------------- #


@pytest.fixture
def service():
    svc = ThreatStoryService(_DSN, neo4j_uri="bolt://localhost:1", neo4j_auth=("n", "p"))
    try:
        svc.init_schema()
    except Exception as exc:  # noqa: BLE001 - any connectivity failure skips
        pytest.skip(f"Threat Story test database unreachable: {exc}")
    with psycopg.connect(_DSN) as conn:
        conn.execute("TRUNCATE TABLE findings CASCADE")
        conn.execute("TRUNCATE TABLE investigations CASCADE")
        conn.execute("TRUNCATE TABLE investigation_entities CASCADE")
        conn.execute("TRUNCATE TABLE investigation_events CASCADE")
        conn.commit()
    return svc


def _insert_finding(
    event_id: str,
    ind_type: str,
    ind_value: str,
    *,
    source: str = "otx",
    source_type: str = "feed",
    risk: float = 0.7,
) -> None:
    with psycopg.connect(_DSN) as conn:
        conn.execute(
            """
            INSERT INTO findings
                (event_id, source_name, source_type, indicator_type,
                 indicator_value, risk_score, confidence, severity)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (event_id, source, source_type, ind_type, ind_value, risk, 0.8, "high"),
        )
        conn.commit()


def _query_investigation_id(event_id: str) -> object | None:
    with psycopg.connect(_DSN) as conn:
        row = conn.execute(
            "SELECT investigation_id FROM findings WHERE event_id = %s LIMIT 1",
            (event_id,),
        ).fetchone()
    return row[0] if row else None


def test_single_finding_creates_story(service):
    _insert_finding("evt-a", "domain", "evil.example")
    outcome = service.correlate_event(
        "evt-a",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example")],
    )
    assert outcome["correlation_result"] == "created"
    assert outcome["investigation_id"] is not None
    detail = service.get_investigation(outcome["investigation_id"])
    assert detail is not None
    assert detail["title"] == "Investigation involving evil.example"
    assert _query_investigation_id("evt-a") == outcome["investigation_id"]


def test_same_domain_two_events_share_one_story(service):
    _insert_finding("evt-1", "domain", "evil.example")
    first = service.correlate_event(
        "evt-1",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example")],
    )
    _insert_finding("evt-2", "domain", "evil.example", source="www.cisa.gov")
    second = service.correlate_event(
        "evt-2",
        source_name="www.cisa.gov",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example")],
    )
    assert second["correlation_result"] == "attached"
    assert second["investigation_id"] == first["investigation_id"]
    assert _query_investigation_id("evt-2") == first["investigation_id"]


def test_domain_and_ip_one_event_single_story(service):
    _insert_finding("evt-dip", "domain", "evil.example")
    _insert_finding("evt-dip", "ipv4", "5[.]6[.]7[.]8")
    outcome = service.correlate_event(
        "evt-dip",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example"), ("ipv4", "5[.]6[.]7[.]8")],
    )
    detail = service.get_investigation(outcome["investigation_id"])
    assert detail is not None
    assert detail["entity_count"] == 2
    values = {e["indicator_value"] for e in detail["entities"]}
    assert values == {"evil.example", "5[.]6[.]7[.]8"}


def test_unrelated_domains_separate_stories(service):
    _insert_finding("evt-u1", "domain", "alpha.example")
    _insert_finding("evt-u2", "domain", "beta.example")
    one = service.correlate_event(
        "evt-u1",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "alpha.example")],
    )
    two = service.correlate_event(
        "evt-u2",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "beta.example")],
    )
    assert one["investigation_id"] != two["investigation_id"]
    listing = service.list_investigations(limit=50)
    assert listing["count"] == 2


def test_weak_same_source_never_merges(service):
    _insert_finding("evt-w1", "ipv4", "1[.]2[.]3[.]4")
    _insert_finding("evt-w2", "ipv4", "9[.]9[.]9[.]9")
    one = service.correlate_event(
        "evt-w1",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("ipv4", "1[.]2[.]3[.]4")],
    )
    two = service.correlate_event(
        "evt-w2",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("ipv4", "9[.]9[.]9[.]9")],
    )
    assert two["correlation_result"] == "created"
    assert one["investigation_id"] != two["investigation_id"]


def test_risk_confidence_within_bounds(service):
    _insert_finding("evt-b1", "domain", "evil.example", risk=0.95)
    _insert_finding("evt-b1", "ipv4", "5[.]6[.]7[.]8", risk=0.9)
    outcome = service.correlate_event(
        "evt-b1",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example"), ("ipv4", "5[.]6[.]7[.]8")],
    )
    assert 0 <= outcome["overall_risk"] <= 100
    assert 0 <= outcome["overall_confidence"] <= 100


def test_timeline_is_chronological(service):
    _insert_finding("evt-t1", "domain", "evil.example")
    outcome = service.correlate_event(
        "evt-t1",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example")],
    )
    timeline = service.get_timeline(outcome["investigation_id"])
    events = timeline["events"]
    assert events, "timeline must contain events"
    assert events[0]["event_type"] == "story_created"
    times = [e["created_at"] for e in events]
    assert times == sorted(times)


def test_unassigned_findings_get_null_then_join(service):
    _insert_finding("evt-null", "domain", "evil.example")
    assert _query_investigation_id("evt-null") is None
    outcome = service.correlate_event(
        "evt-null",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example")],
    )
    assert outcome["correlation_result"] == "created"
    assert _query_investigation_id("evt-null") == outcome["investigation_id"]


def test_correlation_works_when_graph_is_down(service):
    _insert_finding("evt-g1", "domain", "evil.example")
    down = ThreatStoryService(
        _DSN, neo4j_uri="bolt://127.0.0.1:1", neo4j_auth=("n", "p")
    )
    outcome = down.correlate_event(
        "evt-g1",
        source_name="otx",
        source_type="feed",
        source_url=None,
        collected_at=datetime.now(UTC),
        indicators=[("domain", "evil.example")],
    )
    assert outcome["correlation_result"] == "created"
    assert _query_investigation_id("evt-g1") == outcome["investigation_id"]
    graph = down.get_graph(outcome["investigation_id"])
    assert graph["available"] is False


def test_reconcile_backfills_existing_findings(service):
    _insert_finding("evt-r1", "domain", "alpha.example")
    _insert_finding("evt-r2", "domain", "alpha.example", source="www.cisa.gov")
    result = service.reconcile_window(hours=24 * 30)
    assert result["findings"] == 2
    assert result["created"] >= 1
    assert result["attached"] >= 1
    with psycopg.connect(_DSN) as conn:
        assigned = conn.execute(
            "SELECT count(*) FROM findings WHERE investigation_id IS NOT NULL"
        ).fetchone()[0]
        stories = conn.execute("SELECT count(*) FROM investigations").fetchone()[0]
    assert assigned == 2
    assert stories == 1