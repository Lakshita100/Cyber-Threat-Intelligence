"""Neo4j persistence: store events, indicators, and their relationships."""

import structlog
from neo4j import GraphDatabase

logger = structlog.get_logger(__name__)


class Neo4jWriter:
    """Writes events and indicators into Neo4j as a graph."""

    def __init__(self, uri: str, auth: tuple[str, str] | None = None) -> None:
        self._uri = uri
        self._auth = auth or ("neo4j", "change-me")
        self._driver = GraphDatabase.driver(uri, auth=self._auth)

    def close(self) -> None:
        self._driver.close()

    def write(self, processed: dict) -> int:
        event = processed["event"]
        source = event["source"] or {}

        written = 0
        with self._driver.session() as session:
            for finding in processed.get("findings", []):
                session.execute_write(
                    self._merge_finding,
                    event=event,
                    source=source,
                    finding=finding,
                )
                written += 1
        return written

    @staticmethod
    def _merge_finding(tx, *, event, source, finding) -> None:
        indicator = finding["indicator"]
        tx.run(
            """
            MERGE (e:ObservationEvent {event_id: $event_id})
            SET e.schema_version = $schema_version,
                e.collected_at = $collected_at,
                e.content_hash = $content_hash,
                e.source_name = $source_name,
                e.source_type = $source_type
            MERGE (i:Indicator {
                type: $type,
                value: $value
            })
            SET i.defanged = $defanged,
                i.confidence = $confidence,
                i.risk_score = $risk_score,
                i.severity = $severity
            MERGE (e)-[:CONTAINS]->(i)
            """,
            event_id=event["event_id"],
            schema_version=event.get("schema_version", "1.0"),
            collected_at=event.get("collected_at"),
            content_hash=event.get("content_hash", ""),
            source_name=source.get("name", ""),
            source_type=source.get("type", ""),
            type=indicator["type"],
            value=indicator["value"],
            defanged=indicator.get("defanged", True),
            confidence=indicator.get("confidence", 0.0),
            risk_score=finding.get("risk_score", 0.0),
            severity=finding.get("severity", "low"),
        )


__all__ = ["Neo4jWriter"]