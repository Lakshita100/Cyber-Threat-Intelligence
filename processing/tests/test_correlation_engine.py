"""Integration tests for the correlation engine and semantic graph writer.

Require a reachable Neo4j instance (the platform docker stack). Tests use
isolated ``l3test-*`` ids and clean up after themselves. Skipped when Neo4j
is unreachable, mirroring the darknet_sources/Postgres test convention.
"""

from __future__ import annotations

import neo4j
import pytest
from neo4j import GraphDatabase

from processing.correlation.engine import CorrelationEngine
from processing.correlation.reader import GraphReader
from processing.persistence.graph import GraphWriter

_URI = "bolt://localhost:7687"
_AUTH = ("neo4j", "change-me")


def _neo4j_reachable() -> bool:
    try:
        with GraphDatabase.driver(_URI, auth=_AUTH, connection_timeout=2) as driver:
            driver.verify_connectivity()
    except (OSError, neo4j.exceptions.Neo4jError, ValueError):
        return False
    else:
        return True


needs_neo4j = pytest.mark.skipif(
    not _neo4j_reachable(), reason="Neo4j not reachable on localhost:7687"
)


def _processed(
    event_id: str,
    *,
    source: str,
    source_type: str,
    collected_at: str,
    indicators: list[tuple[str, str]],
    enrichments: dict[str, dict] | None = None,
) -> dict:
    findings = [
        {
            "indicator": {"type": itype, "value": ivalue, "defanged": True, "confidence": 0.9},
            "risk_score": 0.7,
            "severity": "high",
            "enrichment": (enrichments or {}).get(itype, {}),
        }
        for itype, ivalue in indicators
    ]
    return {
        "event": {
            "event_id": event_id,
            "schema_version": "1.0",
            "content_hash": f"hash-{event_id}",
            "collected_at": collected_at,
            "source": {"name": source, "type": source_type, "url": "http://example.test/"},
            "record": {"record_id": f"record-{event_id}"},
        },
        "findings": findings,
        "event_risk_score": 0.7,
        "event_severity": "high",
    }


def _seed(writer: GraphWriter, processed: dict) -> None:
    writer.init_schema()
    writer.write(processed)


@pytest.fixture(scope="module")
def graph():
    if not _neo4j_reachable():
        pytest.skip("Neo4j not reachable on localhost:7687")
    writer = GraphWriter(_URI, auth=_AUTH)
    writer.init_schema()

    _seed(
        writer,
        _processed(
            "l3test-e1",
            source="l3test-source-a",
            source_type="paste",
            collected_at="2026-08-01T00:00:00Z",
            indicators=[("ipv4", "1.2.3.4")],
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e2",
            source="l3test-source-b",
            source_type="forum",
            collected_at="2026-08-01T02:00:00Z",
            indicators=[("ipv4", "1.2.3.4")],
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e3",
            source="l3test-source-a",
            source_type="paste",
            collected_at="2026-08-01T00:00:00Z",
            indicators=[("ipv4", "9.9.9.9")],
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e4",
            source="l3test-source-c",
            source_type="market",
            collected_at="2026-08-01T01:00:00Z",
            indicators=[("ipv4", "1.2.3.4"), ("domain", "l3test-bad.example")],
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e5",
            source="l3test-source-d",
            source_type="forum",
            collected_at="2026-08-01T03:00:00Z",
            indicators=[("domain", "l3test-bad.example")],
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e6",
            source="l3test-source-e",
            source_type="cve-feed",
            collected_at="2026-08-02T00:00:00Z",
            indicators=[("cve", "CVE-2026-0001")],
            enrichments={
                "cve": {
                    "cve_id": "CVE-2026-0001",
                    "lookup": "ok",
                    "description": "test vuln",
                    "cvss": 9.8,
                    "severity": "critical",
                }
            },
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e7",
            source="l3test-source-f",
            source_type="cve-feed",
            collected_at="2026-08-02T04:00:00Z",
            indicators=[("cve", "CVE-2026-0001")],
            enrichments={
                "cve": {
                    "cve_id": "CVE-2026-0001",
                    "lookup": "ok",
                    "description": "test vuln",
                    "cvss": 9.8,
                    "severity": "critical",
                }
            },
        ),
    )
    _seed(
        writer,
        _processed(
            "l3test-e8",
            source="l3test-source-a",
            source_type="paste",
            collected_at="2026-08-02T00:00:00Z",
            indicators=[("cve", "CVE-2026-0001")],
            enrichments={
                "cve": {
                    "cve_id": "CVE-2026-0001",
                    "lookup": "ok",
                    "description": "test vuln",
                    "cvss": 9.8,
                    "severity": "critical",
                    "attack_mapping": {
                        "lookup": "ok",
                        "dataset_version": "test",
                        "techniques": [
                            {
                                "technique_id": "T1190",
                                "name": "Exploit Public-Facing Application",
                                "tactics": ["initial-access"],
                                "reason": "cve_mapping_table",
                                "evidence": "test evidence",
                                "mapping_confidence": 0.8,
                            }
                        ],
                    },
                }
            },
        ),
    )

    yield GraphReader(_URI, auth=_AUTH)

    cleanup = GraphDatabase.driver(_URI, auth=_AUTH)
    with cleanup.session() as session:
        for label in ("ObservationEvent", "Source", "Indicator", "Vulnerability", "AttackPattern"):
            session.run(f"MATCH (n:{label}) WHERE n.source_name STARTS WITH 'l3test' OR n.event_id STARTS WITH 'l3test-' DETACH DELETE n")
    cleanup.close()


def _engine(graph: GraphReader) -> CorrelationEngine:
    return CorrelationEngine(graph)


@needs_neo4j
class TestGraphWrite:
    def test_shared_ioc_relationship(self, graph):
        rows = graph.events_for_indicator("1.2.3.4")
        event_ids = {r["event_id"] for r in rows}
        assert "l3test-e1" in event_ids
        assert "l3test-e2" in event_ids
        assert "l3test-e4" in event_ids
        assert "l3test-e3" not in event_ids

    def test_source_diversity(self, graph):
        sources = graph.sources_for_indicator("1.2.3.4")
        assert "l3test-source-a" in sources
        assert "l3test-source-b" in sources
        assert "l3test-source-c" in sources

    def test_vulnerability_mapping(self, graph):
        vulns = graph.vulnerabilities_for_indicator("CVE-2026-0001")
        assert "CVE-2026-0001" in vulns

    def test_technique_mapping(self, graph):
        techniques = graph.techniques_for_indicator("CVE-2026-0001")
        assert any(t["technique_id"] == "T1190" for t in techniques)

    def test_write_is_idempotent(self, graph):
        writer = GraphWriter(_URI, auth=_AUTH)
        _seed(writer, _processed(
            "l3test-e1",
            source="l3test-source-a",
            source_type="paste",
            collected_at="2026-08-01T00:00:00Z",
            indicators=[("ipv4", "1.2.3.4")],
        ))
        writer.close()
        with GraphDatabase.driver(_URI, auth=_AUTH) as driver, driver.session() as session:
            count = session.run(
                "MATCH (e:ObservationEvent {event_id: 'l3test-e1'})-[:CONTAINS]->(i:Indicator) RETURN count(*) AS n"
            ).single()["n"]
            assert count == 1


@needs_neo4j
class TestCorrelationEngine:
    def test_shared_indicator_correlation(self, graph):
        raw = _engine(graph).correlate_finding(
            event_id="l3test-e1",
            indicator_type="ipv4",
            indicator_value="1.2.3.4",
            collected_at=__import__("datetime").datetime(2026, 8, 1, 0, 0, 0),
        )
        ids = {c.event_id for c in raw.candidates}
        assert "l3test-e2" in ids
        assert "l3test-e4" in ids
        assert "l3test-e3" not in ids
        e2 = next(c for c in raw.candidates if c.event_id == "l3test-e2")
        codes = {r.code for r in e2.reasons}
        assert "shared_indicator" in codes
        assert "temporal_proximity" in codes
        assert e2.score >= 0.65

    def test_co_occurrence_correlation(self, graph):
        # l3test-e5 shares only the non-exact indicator with e4.
        raw = _engine(graph).correlate_finding(
            event_id="l3test-e4",
            indicator_type="ipv4",
            indicator_value="1.2.3.4",
            collected_at=__import__("datetime").datetime(2026, 8, 1, 1, 0, 0),
        )
        e5 = next(c for c in raw.candidates if c.event_id == "l3test-e5")
        assert any(r.code == "co_occurrence" for r in e5.reasons)
        assert any(i.value == "l3test-bad.example" for i in e5.shared_indicators)

    def test_same_vulnerability_correlation(self, graph):
        raw = _engine(graph).correlate_finding(
            event_id="l3test-e6",
            indicator_type="cve",
            indicator_value="CVE-2026-0001",
            collected_at=__import__("datetime").datetime(2026, 8, 2, 0, 0, 0),
        )
        e7 = next(c for c in raw.candidates if c.event_id == "l3test-e7")
        assert any(r.code == "same_vulnerability" for r in e7.reasons)
        assert "CVE-2026-0001" in raw.vulnerabilities

    def test_shared_technique_correlation(self, graph):
        raw = _engine(graph).correlate_finding(
            event_id="l3test-e8",
            indicator_type="cve",
            indicator_value="CVE-2026-0001",
            collected_at=__import__("datetime").datetime(2026, 8, 2, 0, 0, 0),
        )
        assert any(t["technique_id"] == "T1190" for t in raw.techniques)
        e6 = next(c for c in raw.candidates if c.event_id == "l3test-e6")
        assert any(r.code == "shared_technique" for r in e6.reasons)

    def test_no_correlation_for_unrelated_event(self, graph):
        raw = _engine(graph).correlate_finding(
            event_id="l3test-e3",
            indicator_type="ipv4",
            indicator_value="9.9.9.9",
            collected_at=__import__("datetime").datetime(2026, 8, 1, 0, 0, 0),
        )
        # No other event shares the indicator and no co-occurrence exists.
        assert raw.candidates == []
        # The indicator is reported by exactly one source, so no diversity.
        assert raw.sources == ["l3test-source-a"]

    def test_attack_pattern_info(self, graph):
        info = _engine(graph).attack_pattern_info("T1190")
        assert info is not None
        assert info["technique_id"] == "T1190"

    def test_neighbors_depth_one(self, graph):
        candidates = _engine(graph).neighbors("l3test-e4", depth=1)
        ids = {c.event_id for c in candidates}
        assert "l3test-e1" in ids
        assert "l3test-e5" in ids