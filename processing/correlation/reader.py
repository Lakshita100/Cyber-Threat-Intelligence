"""Bounded read access to the semantic CTI graph (Level 3).

All queries are parameterized (Cypher injection-safe) and bounded: fixed path
lengths, explicit LIMIT, deterministic ordering, no unrestricted ``*``
traversal. Used by the correlation engine and the correlation API.
"""

from __future__ import annotations

from typing import Any

from neo4j import GraphDatabase

_DEFAULT_LIMIT = 20


class GraphReader:
    """Read-only, bounded queries over the semantic CTI graph."""

    def __init__(self, uri: str, auth: tuple[str, str] | None = None) -> None:
        self._uri = uri
        self._auth = auth or ("neo4j", "change-me")
        self._driver = GraphDatabase.driver(uri, auth=self._auth)

    def close(self) -> None:
        self._driver.close()

    def events_for_indicator(
        self,
        indicator_value: str,
        *,
        exclude_event_id: str | None = None,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Events that contain a given indicator value (shared-IOC evidence)."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (i:Indicator {value: $value})<-[:CONTAINS]-(e:ObservationEvent)
                WHERE e.event_id <> coalesce($exclude_event_id, '')
                RETURN e.event_id AS event_id,
                       e.source_name AS source_name,
                       e.collected_at AS collected_at,
                       e.severity AS severity,
                       i.type AS indicator_type,
                       i.value AS indicator_value
                ORDER BY e.last_seen_at DESC, e.event_id
                LIMIT $limit
                """,
                value=indicator_value,
                exclude_event_id=exclude_event_id or "",
                limit=limit,
            )
            return [_record(row) for row in result]

    def co_occurring_indicators(
        self,
        indicator_value: str,
        *,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Indicators that share an ObservationEvent with the given indicator.

        Bounded two-hop traversal: indicator <- event -> indicator. Used to
        surface evidence-backed associations between entities in a story.
        """
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (i:Indicator {value: $value})<-[:CONTAINS]-(e:ObservationEvent)-[:CONTAINS]->(o:Indicator)
                WHERE o.value <> $value
                WITH o, collect(DISTINCT e.event_id) AS events
                RETURN o.type AS type, o.value AS value,
                       o.risk_score AS risk_score,
                       o.severity AS severity,
                       size(events) AS event_count
                ORDER BY event_count DESC, o.value
                LIMIT $limit
                """,
                value=indicator_value,
                limit=limit,
            )
            return [_record(row) for row in result]

    def sources_for_indicator(self, indicator_value: str) -> list[str]:
        """Distinct source names reporting an indicator (source diversity)."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (i:Indicator {value: $value})<-[:CONTAINS]-(e:ObservationEvent)-[:REPORTED_BY]->(s:Source)
                RETURN DISTINCT s.name AS name
                ORDER BY name
                """,
                value=indicator_value,
            )
            return [str(r["name"]) for r in result if r["name"]]

    def events_sharing_indicators(
        self,
        event_id: str,
        *,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Other events that co-occur with the given event (shared indicators).

        Bounded two-hop traversal: event -> indicator <- event.
        """
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (e:ObservationEvent {event_id: $event_id})-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(o:ObservationEvent)
                WHERE o.event_id <> $event_id
                WITH o, collect(DISTINCT {type: i.type, value: i.value}) AS shared
                RETURN o.event_id AS event_id,
                       o.source_name AS source_name,
                       o.collected_at AS collected_at,
                       o.severity AS severity,
                       shared,
                       size(shared) AS shared_count
                ORDER BY shared_count DESC, o.event_id
                LIMIT $limit
                """,
                event_id=event_id,
                limit=limit,
            )
            return [_record(row) for row in result]

    def events_for_cve(
        self,
        cve_id: str,
        *,
        exclude_event_id: str | None = None,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Events referencing a CVE (vulnerability correlation evidence)."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (v:Vulnerability {cve_id: $cve_id})<-[:MAPPED_TO]-(i:Indicator)<-[:CONTAINS]-(e:ObservationEvent)
                WHERE e.event_id <> coalesce($exclude_event_id, '')
                RETURN e.event_id AS event_id,
                       e.source_name AS source_name,
                       e.collected_at AS collected_at,
                       e.severity AS severity
                ORDER BY e.last_seen_at DESC, e.event_id
                LIMIT $limit
                """,
                cve_id=cve_id.upper(),
                exclude_event_id=exclude_event_id or "",
                limit=limit,
            )
            return _dedupe_events(_record(row) for row in result)

    def events_for_technique(
        self,
        technique_id: str,
        *,
        exclude_event_id: str | None = None,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Events whose indicators map to an ATT&CK technique."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (ap:AttackPattern {technique_id: $technique_id})<-[:MAPPED_TO]-(i:Indicator)<-[:CONTAINS]-(e:ObservationEvent)
                WHERE e.event_id <> coalesce($exclude_event_id, '')
                RETURN e.event_id AS event_id,
                       e.source_name AS source_name,
                       e.collected_at AS collected_at,
                       e.severity AS severity
                ORDER BY e.last_seen_at DESC, e.event_id
                LIMIT $limit
                """,
                technique_id=technique_id.upper(),
                exclude_event_id=exclude_event_id or "",
                limit=limit,
            )
            return _dedupe_events(_record(row) for row in result)

    def techniques_for_indicator(self, indicator_value: str) -> list[dict[str, Any]]:
        """ATT&CK techniques mapped from an indicator (evidence-backed)."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (i:Indicator {value: $value})-[:MAPPED_TO]->(ap:AttackPattern)
                RETURN ap.technique_id AS technique_id,
                       ap.name AS name,
                       ap.tactics AS tactics,
                       ap.dataset_version AS dataset_version
                ORDER BY ap.technique_id
                """,
                value=indicator_value,
            )
            return [_record(row) for row in result]

    def vulnerabilities_for_indicator(self, indicator_value: str) -> list[str]:
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (i:Indicator {value: $value})-[:MAPPED_TO]->(v:Vulnerability)
                RETURN v.cve_id AS cve_id
                ORDER BY v.cve_id
                """,
                value=indicator_value,
            )
            return [str(r["cve_id"]) for r in result if r["cve_id"]]

    def events_for_source(
        self,
        source_name: str,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Events reported by a source, newest first."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (s:Source {name: $name})<-[:REPORTED_BY]-(e:ObservationEvent)
                RETURN e.event_id AS event_id,
                       e.collected_at AS collected_at,
                       e.severity AS severity
                ORDER BY e.last_seen_at DESC, e.event_id
                LIMIT $limit
                """,
                name=source_name,
                limit=limit,
            )
            return [_record(row) for row in result]

    def neighbor_events(
        self,
        event_id: str,
        *,
        depth: int = 1,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Bounded neighborhood of an event (depth <= 1 shared indicators).

        depth=1: events sharing any indicator with the target event.
        depth=2: events two hops away (event -> indicator -> event -> indicator -> event).
        """
        if depth == 1:
            return self.events_sharing_indicators(event_id, limit=limit)
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (e:ObservationEvent {event_id: $event_id})-[:CONTAINS]->(i:Indicator)<-[:CONTAINS]-(o:ObservationEvent)
                WITH o
                MATCH (o)-[:CONTAINS]->(i2:Indicator)<-[:CONTAINS]-(far:ObservationEvent)
                WHERE far.event_id <> $event_id AND far.event_id <> o.event_id
                RETURN DISTINCT far.event_id AS event_id,
                       far.source_name AS source_name,
                       far.collected_at AS collected_at,
                       far.severity AS severity
                ORDER BY far.event_id
                LIMIT $limit
                """,
                event_id=event_id,
                limit=limit,
            )
            return [_record(row) for row in result]

    def most_recent_event_id(self) -> str | None:
        """Return the newest persisted event for the graph landing view."""
        with self._driver.session() as session:
            row = session.run(
                """
                MATCH (e:ObservationEvent)
                RETURN e.event_id AS event_id
                ORDER BY e.last_seen_at DESC, e.event_id
                LIMIT 1
                """
            ).single()
            return str(row["event_id"]) if row and row["event_id"] else None

    def direct_event_neighbors(
        self, event_id: str, *, limit: int = _DEFAULT_LIMIT
    ) -> list[dict[str, Any]]:
        """Return direct evidence relationships for one persisted event."""
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (e:ObservationEvent {event_id: $event_id})-[r]->(n)
                RETURN CASE
                           WHEN n:Indicator THEN 'indicator'
                           WHEN n:Source THEN 'source'
                           WHEN n:Vulnerability THEN 'vulnerability'
                           WHEN n:AttackPattern THEN 'attack_pattern'
                           ELSE head(labels(n))
                       END AS entity_type,
                       coalesce(n.value, n.name, n.cve_id, n.technique_id, n.event_id) AS entity_id,
                       coalesce(n.value, n.name, n.cve_id, n.technique_id, n.event_id) AS label,
                       type(r) AS relationship,
                       properties(n) AS properties
                ORDER BY relationship, label
                LIMIT $limit
                """,
                event_id=event_id,
                limit=limit,
            )
            return [_record(row) for row in result]

    def attack_pattern(self, technique_id: str) -> dict[str, Any] | None:
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (ap:AttackPattern {technique_id: $technique_id})
                RETURN ap.technique_id AS technique_id,
                       ap.name AS name,
                       ap.tactics AS tactics,
                       ap.dataset_version AS dataset_version
                """,
                technique_id=technique_id.upper(),
            )
            row = result.single()
            return _record(row) if row else None

    def indicators_for_technique(
        self,
        technique_id: str,
        *,
        limit: int = _DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        with self._driver.session() as session:
            result = session.run(
                """
                MATCH (ap:AttackPattern {technique_id: $technique_id})<-[:MAPPED_TO]-(i:Indicator)
                RETURN i.type AS type, i.value AS value, i.confidence AS confidence
                ORDER BY i.value
                LIMIT $limit
                """,
                technique_id=technique_id.upper(),
                limit=limit,
            )
            return [_record(row) for row in result]


def _record(row: Any) -> dict[str, Any]:
    data = dict(row)
    if data.get("shared") is not None and isinstance(data["shared"], list):
        data["shared"] = list(data["shared"])
    if data.get("tactics") is not None and isinstance(data["tactics"], list):
        data["tactics"] = list(data["tactics"])
    return data


def _dedupe_events(rows) -> list[dict[str, Any]]:
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for row in rows:
        event_id = str(row.get("event_id") or "")
        if event_id and event_id not in seen:
            seen.add(event_id)
            result.append(row)
    return result


__all__ = ["GraphReader"]
