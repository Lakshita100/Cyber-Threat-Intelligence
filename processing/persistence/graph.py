"""Semantic Neo4j graph persistence (Level 3).

Replaces the minimal ObservationEvent/Indicator writer with an
evidence-backed CTI graph:

- ``ObservationEvent`` -> ``CONTAINS`` -> ``Indicator``
- ``ObservationEvent`` -> ``REPORTED_BY`` -> ``Source``
- ``Indicator (cve)`` -> ``MAPPED_TO`` -> ``Vulnerability``   (NVD lookup ok)
- ``Indicator`` -> ``MAPPED_TO`` -> ``AttackPattern``          (evidence-based)

The data contract is frozen in ``docs/05-LEVEL3-CONTRACT.md``. All writes are
parameterized and idempotent (MERGE + SET), preserving provenance and
timestamps. Repeated ingestion of the same event never duplicates nodes or
relationships.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog
from neo4j import GraphDatabase

logger = structlog.get_logger(__name__)

_CONSTRAINTS = [
    "CREATE CONSTRAINT IF NOT EXISTS FOR (e:ObservationEvent) REQUIRE e.event_id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (i:Indicator) REQUIRE (i.type, i.value) IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (s:Source) REQUIRE (s.name, s.type) IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.cve_id IS UNIQUE",
    "CREATE CONSTRAINT IF NOT EXISTS FOR (ap:AttackPattern) REQUIRE ap.technique_id IS UNIQUE",
]

_INDEXES = [
    "CREATE INDEX IF NOT EXISTS FOR (i:Indicator) ON (i.value)",
    "CREATE INDEX IF NOT EXISTS FOR (i:Indicator) ON (i.type)",
]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _as_iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


class GraphWriter:
    """Idempotent, evidence-backed writer for the semantic CTI graph."""

    def __init__(self, uri: str, auth: tuple[str, str] | None = None) -> None:
        self._uri = uri
        self._auth = auth or ("neo4j", "change-me")
        self._driver = GraphDatabase.driver(uri, auth=self._auth)

    def close(self) -> None:
        self._driver.close()

    def init_schema(self) -> None:
        """Create constraints/indexes idempotently (safe to re-run)."""
        with self._driver.session() as session:
            for stmt in [*_CONSTRAINTS, *_INDEXES]:
                session.run(stmt)

    def write(self, processed: dict) -> int:
        """Persist one processed event and all its findings into the graph.

        Returns the number of findings written. Safe to re-run: re-ingestion
        of the same event only refreshes ``last_seen_at`` bookkeeping.
        """
        event = processed.get("event") or {}
        findings = processed.get("findings") or []
        source = event.get("source") or {}
        event_risk_score = processed_float(processed, "event_risk_score")
        event_severity = processed_str(processed, "event_severity", "low")

        with self._driver.session() as session:
            for finding in findings:
                session.execute_write(
                    self._write_finding,
                    event=event,
                    source=source,
                    finding=finding,
                    event_risk_score=event_risk_score,
                    event_severity=event_severity,
                )
        return len(findings)

    @staticmethod
    def _write_finding(
        tx,
        *,
        event: dict,
        source: dict,
        finding: dict,
        event_risk_score: float,
        event_severity: str,
    ) -> None:
        now = _now()
        event_id = str(event.get("event_id") or "")
        record = event.get("record") or {}
        record_id = str(record.get("record_id") or "")
        provenance = f"event={event_id}" + (f" record={record_id}" if record_id else "")
        source_name = str(source.get("name") or "")
        source_type = str(source.get("type") or "")
        source_url = str(source.get("url") or "")

        indicator = finding.get("indicator") or {}
        tx.run(
            """
            MERGE (e:ObservationEvent {event_id: $event_id})
            SET e.schema_version = $schema_version,
                e.content_hash = $content_hash,
                e.collected_at = $collected_at,
                e.record_id = $record_id,
                e.source_name = $source_name,
                e.source_type = $source_type,
                e.source_url = $source_url,
                e.provenance = $provenance,
                e.risk_score = $risk_score,
                e.severity = $severity,
                e.first_seen_at = coalesce(e.first_seen_at, $now),
                e.last_seen_at = $now
            """,
            event_id=event_id,
            schema_version=str(event.get("schema_version") or "1.0"),
            content_hash=str(event.get("content_hash") or ""),
            collected_at=_as_iso(event.get("collected_at")),
            record_id=record_id,
            source_name=source_name,
            source_type=source_type,
            source_url=source_url or None,
            provenance=provenance,
            risk_score=event_risk_score,
            severity=event_severity,
            now=now,
        )

        # --- Source node + REPORTED_BY -------------------------------------
        # Runs after the ObservationEvent MERGE so the relationship can be
        # established on first write (same transaction).
        if source_name:
            tx.run(
                """
                MERGE (s:Source {name: $name, type: $type})
                SET s.url = coalesce($url, s.url),
                    s.first_seen_at = coalesce(s.first_seen_at, $now),
                    s.last_seen_at = $now,
                    s.provenance = $provenance
                """,
                name=source_name,
                type=source_type,
                url=source_url or None,
                now=now,
                provenance=provenance,
            )
            tx.run(
                """
                MATCH (e:ObservationEvent {event_id: $event_id})
                MATCH (s:Source {name: $name, type: $type})
                MERGE (e)-[r:REPORTED_BY]->(s)
                SET r.reason = 'event_source',
                    r.evidence = $event_id,
                    r.first_seen_at = coalesce(r.first_seen_at, $now),
                    r.last_seen_at = $now
                """,
                event_id=event_id,
                name=source_name,
                type=source_type,
                now=now,
            )

        indicator = finding.get("indicator") or {}
        ind_type = str(indicator.get("type") or "")
        ind_value = str(indicator.get("value") or "")
        if not ind_type or not ind_value:
            return

        # --- Indicator node + CONTAINS -------------------------------------
        tx.run(
            """
            MERGE (i:Indicator {type: $type, value: $value})
            SET i.defanged = $defanged,
                i.confidence = $confidence,
                i.source_name = $source_name,
                i.source_type = $source_type,
                i.source_url = $source_url,
                i.provenance = $provenance,
                i.risk_score = $risk_score,
                i.severity = $severity,
                i.first_seen_at = coalesce(i.first_seen_at, $now),
                i.last_seen_at = $now
            """,
            type=ind_type,
            value=ind_value,
            defanged=bool(indicator.get("defanged", True)),
            confidence=float(indicator.get("confidence", 0.0)),
            source_name=source_name,
            source_type=source_type,
            source_url=source_url or None,
            provenance=provenance,
            risk_score=float(finding.get("risk_score", 0.0)),
            severity=str(finding.get("severity", "low")),
            now=now,
        )
        tx.run(
            """
            MATCH (e:ObservationEvent {event_id: $event_id})
            MATCH (i:Indicator {type: $type, value: $value})
            MERGE (e)-[r:CONTAINS]->(i)
            SET r.reason = 'event_evidence',
                r.evidence = $event_id,
                r.first_seen_at = coalesce(r.first_seen_at, $now),
                r.last_seen_at = $now
            """,
            event_id=event_id,
            type=ind_type,
            value=ind_value,
            now=now,
        )

        # --- Vulnerability mapping (CVE, NVD lookup ok) ---------------------
        enrichment = finding.get("enrichment") or {}
        if ind_type == "cve" and enrichment.get("lookup") == "ok":
            cve_id = _normalize_cve(ind_value)
            if cve_id:
                tx.run(
                    """
                    MERGE (v:Vulnerability {cve_id: $cve_id})
                    SET v.description = coalesce($description, v.description),
                        v.cvss = coalesce($cvss, v.cvss),
                        v.severity = coalesce($severity, v.severity),
                        v.published_at = coalesce($published_at, v.published_at),
                        v.references = coalesce($references, v.references),
                        v.lookup = 'ok',
                        v.source_name = $source_name,
                        v.first_seen_at = coalesce(v.first_seen_at, $now),
                        v.last_seen_at = $now
                    """,
                    cve_id=cve_id,
                    description=strenum(enrichment, "description"),
                    cvss=float_or_none(enrichment, "cvss"),
                    severity=strenum(enrichment, "severity"),
                    published_at=enrichment.get("published"),
                    references=list_or_none(enrichment, "references"),
                    source_name=source_name,
                    now=now,
                )
                tx.run(
                    """
                    MATCH (i:Indicator {type: $type, value: $value})
                    MATCH (v:Vulnerability {cve_id: $cve_id})
                    MERGE (i)-[r:MAPPED_TO]->(v)
                    SET r.reason = 'nvd_lookup_ok',
                        r.evidence = $cve_id,
                        r.first_seen_at = coalesce(r.first_seen_at, $now),
                        r.last_seen_at = $now
                    """,
                    type=ind_type,
                    value=ind_value,
                    cve_id=cve_id,
                    now=now,
                )

        # --- ATT&CK mapping (evidence-based) --------------------------------
        attack = enrichment.get("attack_mapping") or {}
        for technique in attack.get("techniques") or []:
            technique_id = _normalize_technique(technique.get("technique_id"))
            if not technique_id:
                continue
            tx.run(
                """
                MERGE (ap:AttackPattern {technique_id: $technique_id})
                SET ap.name = coalesce($name, ap.name),
                    ap.tactics = coalesce($tactics, ap.tactics),
                    ap.dataset_version = coalesce($dataset_version, ap.dataset_version),
                    ap.source_name = $source_name,
                    ap.first_seen_at = coalesce(ap.first_seen_at, $now),
                    ap.last_seen_at = $now
                """,
                technique_id=technique_id,
                name=str(technique.get("name") or ""),
                tactics=list_or_none(technique, "tactics"),
                dataset_version=strenum(attack, "dataset_version"),
                source_name=source_name,
                now=now,
            )
            tx.run(
                """
                MATCH (i:Indicator {type: $type, value: $value})
                MATCH (ap:AttackPattern {technique_id: $technique_id})
                MERGE (i)-[r:MAPPED_TO]->(ap)
                SET r.reason = $reason,
                    r.evidence = $evidence,
                    r.mapping_confidence = $mapping_confidence,
                    r.first_seen_at = coalesce(r.first_seen_at, $now),
                    r.last_seen_at = $now
                """,
                type=ind_type,
                value=ind_value,
                technique_id=technique_id,
                reason=str(technique.get("reason") or "attack_mapping"),
                evidence=str(technique.get("evidence") or technique_id),
                mapping_confidence=float(technique.get("mapping_confidence", 0.5)),
                now=now,
            )


def _normalize_cve(value: str) -> str:
    cve = value.strip().upper().replace("[.]", ".")
    if not cve.startswith("CVE-"):
        return ""
    return cve


def _normalize_technique(value: str) -> str:
    tech = value.strip().upper()
    return tech


def processed_float(payload: dict, key: str) -> float:
    value = payload.get(key)
    if value is None:
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def processed_str(payload: dict, key: str, default: str) -> str:
    value = payload.get(key)
    return str(value) if value is not None else default


def strenum(payload: dict, key: str) -> str | None:
    value = payload.get(key)
    return str(value) if value is not None else None


def float_or_none(payload: dict, key: str) -> float | None:
    value = payload.get(key)
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def list_or_none(payload: dict, key: str) -> list[Any] | None:
    value = payload.get(key)
    return value if isinstance(value, list) else None


__all__ = ["GraphWriter"]