"""Correlation service: merges Neo4j graph evidence with persisted findings.

Read-only. Produces the typed API models for the Level 3 correlation
endpoints. See ``processing/correlation/engine.py`` for scoring semantics.
"""

from __future__ import annotations

from datetime import datetime

from app.services.findings import FindingsRepository
from processing.correlation.engine import CorrelationEngine
from processing.correlation.models import (
    AttackPatternInfo,
    CorrelationReason,
    FindingCorrelation,
    GraphNeighbor,
    GraphNeighbors,
    IndicatorCorrelation,
    IndicatorRef,
    RelatedEvent,
    RelatedFinding,
    SourceRelationships,
)
from processing.correlation.reader import GraphReader


def _parse_dt(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


class CorrelationService:
    """High-level correlation queries over graph + persisted findings."""

    def __init__(self, reader: GraphReader, repository: FindingsRepository) -> None:
        self._reader = reader
        self._repository = repository
        self._engine = CorrelationEngine(reader)

    def close(self) -> None:
        self._engine.close()

    # ------------------------------------------------------------------ #
    # Finding-level correlation
    # ------------------------------------------------------------------ #

    def correlate_finding(self, finding_id: int) -> FindingCorrelation:
        finding = self._repository.get(finding_id)
        if not finding:
            raise ValueError(f"finding {finding_id} not found")

        raw = self._engine.correlate_finding(
            event_id=str(finding["event_id"]),
            indicator_type=str(finding["indicator_type"]),
            indicator_value=str(finding["indicator_value"]),
            collected_at=_parse_dt(finding.get("created_at")),
        )

        diversity = self._engine.source_diversity_contribution(raw.sources)
        best = raw.best
        base_score = best.score if best else 0.0
        overall = min(1.0, base_score + diversity)

        reasons: list[CorrelationReason] = []
        if best:
            reasons = list(best.reasons)
        if diversity > 0:
            reasons.append(
                CorrelationReason(
                    code="source_diversity",
                    label="Source diversity",
                    evidence=f"indicator observed by {len(raw.sources)} independent sources",
                    contribution=diversity,
                )
            )

        shared: list[IndicatorRef] = list(best.shared_indicators) if best else []
        related: list[RelatedFinding] = []
        for candidate in raw.candidates:
            for row in self._repository.list(event_id=candidate.event_id, limit=50):
                related.append(
                    RelatedFinding(
                        finding_id=row.get("id"),
                        event_id=candidate.event_id,
                        source_name=candidate.source_name or row.get("source_name"),
                        indicator=IndicatorRef(
                            type=str(row.get("indicator_type") or "unknown"),
                            value=str(row.get("indicator_value") or ""),
                            confidence=row.get("confidence"),
                        ),
                        risk_score=row.get("risk_score"),
                        severity=candidate.severity or row.get("severity"),
                        collected_at=_parse_dt(row.get("created_at")),
                        correlation_score=candidate.score,
                        reasons=list(candidate.reasons),
                    )
                )

        return FindingCorrelation(
            finding_id=finding_id,
            event_id=str(finding["event_id"]),
            indicator=IndicatorRef(
                type=str(finding["indicator_type"]),
                value=str(finding["indicator_value"]),
                confidence=finding.get("confidence"),
            ),
            source_name=finding.get("source_name"),
            related_findings=related,
            shared_indicators=shared,
            sources=raw.sources,
            techniques=raw.techniques,
            vulnerabilities=raw.vulnerabilities,
            correlation_score=overall,
            reasons=reasons,
        )

    def related_findings(self, finding_id: int) -> FindingCorrelation:
        return self.correlate_finding(finding_id)

    # ------------------------------------------------------------------ #
    # Indicator / source / technique / neighbor queries
    # ------------------------------------------------------------------ #

    def indicator_correlation(self, indicator_type: str, indicator_value: str) -> IndicatorCorrelation:
        candidates = self._engine.indicator_correlation(indicator_value)
        sources = self._reader.sources_for_indicator(indicator_value)
        techniques = self._reader.techniques_for_indicator(indicator_value)
        vulnerabilities = self._reader.vulnerabilities_for_indicator(indicator_value)
        return IndicatorCorrelation(
            indicator=IndicatorRef(type=indicator_type, value=indicator_value),
            observing_events=[
                RelatedEvent(
                    event_id=c.event_id,
                    source_name=c.source_name,
                    collected_at=c.collected_at,
                    severity=c.severity,
                    shared_indicators=c.shared_indicators,
                    reasons=c.reasons,
                )
                for c in candidates
            ],
            sources=sources,
            techniques=techniques,
            vulnerabilities=vulnerabilities,
            distinct_sources=len(sources),
        )

    def source_relationships(self, source_name: str, *, limit: int = 100) -> SourceRelationships:
        candidates = self._engine.source_relationships(source_name, limit=limit)
        return SourceRelationships(
            source_name=source_name,
            event_ids=[c.event_id for c in candidates],
            observed_events=len(candidates),
            indicator_count=0,
        )

    def attack_pattern(self, technique_id: str) -> AttackPatternInfo:
        info = self._engine.attack_pattern_info(technique_id)
        indicators = self._engine.attack_pattern_indicators(technique_id)
        event_rows = self._reader.events_for_technique(
            technique_id, limit=50
        )
        events = [str(r["event_id"]) for r in event_rows]
        return AttackPatternInfo(
            technique_id=technique_id.upper(),
            name=str(info.get("name")) if info and info.get("name") else None,
            tactics=[str(t) for t in (info or {}).get("tactics") or []],
            dataset_version=str(info.get("dataset_version")) if info and info.get("dataset_version") else None,
            indicators=indicators,
            event_ids=events,
        )

    def neighbors(self, entity_type: str, entity_id: str, *, depth: int = 1) -> GraphNeighbors:
        neighbors: list[GraphNeighbor] = []
        reader = self._reader
        if entity_type == "event":
            resolved_event_id = reader.most_recent_event_id() if entity_id == "recent" else entity_id
            if not resolved_event_id:
                return GraphNeighbors(entity_type="event", entity_id=entity_id, depth=depth, neighbors=[])
            rows = reader.direct_event_neighbors(resolved_event_id)
            for row in rows:
                neighbors.append(
                    GraphNeighbor(
                        entity_type=str(row.get("entity_type") or "unknown"),
                        entity_id=str(row.get("entity_id") or ""),
                        label=str(row.get("label") or row.get("entity_id") or "unknown"),
                        relationship=str(row.get("relationship") or "RELATED_TO"),
                        properties=dict(row.get("properties") or {}),
                    )
                )
            entity_id = resolved_event_id
        elif entity_type == "indicator":
            for row in reader.events_for_indicator(entity_id):
                neighbors.append(
                    GraphNeighbor(
                        entity_type="event",
                        entity_id=str(row["event_id"]),
                        label=str(row["event_id"]),
                        relationship="CONTAINS",
                        properties={"source_name": row.get("source_name")},
                    )
                )
            for row in reader.techniques_for_indicator(entity_id):
                neighbors.append(
                    GraphNeighbor(
                        entity_type="attack_pattern",
                        entity_id=str(row["technique_id"]),
                        label=str(row.get("name") or row["technique_id"]),
                        relationship="MAPPED_TO",
                    )
                )
        elif entity_type == "source":
            for row in reader.events_for_source(entity_id):
                neighbors.append(
                    GraphNeighbor(
                        entity_type="event",
                        entity_id=str(row["event_id"]),
                        label=str(row["event_id"]),
                        relationship="REPORTED_BY",
                        properties={"severity": row.get("severity")},
                    )
                )
        elif entity_type == "attack_pattern":
            for row in reader.indicators_for_technique(entity_id):
                neighbors.append(
                    GraphNeighbor(
                        entity_type="indicator",
                        entity_id=str(row["value"]),
                        label=f"{row.get('type')}:{row.get('value')}",
                        relationship="MAPPED_TO",
                        properties={"confidence": row.get("confidence")},
                    )
                )
        elif entity_type == "vulnerability":
            for row in reader.events_for_cve(entity_id):
                neighbors.append(
                    GraphNeighbor(
                        entity_type="event",
                        entity_id=str(row["event_id"]),
                        label=str(row["event_id"]),
                        relationship="CONTAINS",
                        properties={"source_name": row.get("source_name")},
                    )
                )
        else:
            raise ValueError(f"unsupported entity_type {entity_type!r}")

        return GraphNeighbors(
            entity_type=entity_type,
            entity_id=entity_id,
            depth=depth,
            neighbors=neighbors,
        )


def _iso(value: object) -> str | None:
    parsed = _parse_dt(value)
    return parsed.isoformat() if parsed else None


__all__ = ["CorrelationService"]
