"""Explainable threat correlation engine (Level 3).

Correlates persisted findings and indicators using the semantic Neo4j graph.
Every correlation score is a sum of named, evidence-bearing contributions;
there is no opaque scoring. Scores are capped at 1.0. Correlation is computed
on demand; the graph is the source of truth for relationships and PostgreSQL
supplies the persisted findings.

Score contributions (see ``docs/06-LEVEL3-CORRELATION.md``):

- ``shared_indicator``    0.50  the exact indicator value in another finding
- ``same_vulnerability``  0.15  both map to the same CVE (NVD-backed)
- ``shared_technique``    0.15  both map to the same ATT&CK technique
- ``temporal_proximity``  0.15  events collected within the correlation window
- ``co_occurrence``       0.10  events share at least one other indicator
- ``source_diversity``    0.15  the indicator observed by >= 2 independent sources
                                (applied once, up to 2 extra sources)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .models import CorrelationReason, IndicatorRef
from .reader import GraphReader

SHARED_INDICATOR = 0.50
SAME_VULNERABILITY = 0.15
SHARED_TECHNIQUE = 0.15
TEMPORAL_PROXIMITY = 0.15
CO_OCCURRENCE = 0.10
SOURCE_DIVERSITY = 0.15
DEFAULT_WINDOW_HOURS = 24
DEFAULT_LIMIT = 20


@dataclass
class RawCandidate:
    """A related event discovered through graph evidence."""

    event_id: str
    source_name: str | None = None
    collected_at: datetime | None = None
    severity: str | None = None
    reasons: list[CorrelationReason] = field(default_factory=list)
    shared_indicators: list[IndicatorRef] = field(default_factory=list)

    @property
    def score(self) -> float:
        return min(1.0, sum(r.contribution for r in self.reasons))


@dataclass
class RawFindingCorrelation:
    """Raw (graph-only) correlation result for a finding."""

    candidates: list[RawCandidate] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    techniques: list[dict] = field(default_factory=list)
    vulnerabilities: list[str] = field(default_factory=list)

    @property
    def best(self) -> RawCandidate | None:
        return max(self.candidates, key=lambda c: c.score) if self.candidates else None


def _reason(code: str, label: str, evidence: str, contribution: float) -> CorrelationReason:
    return CorrelationReason(
        code=code,
        label=label,
        evidence=evidence,
        contribution=contribution,
    )


def _hours_between(a: datetime | None, b: datetime | None) -> float | None:
    if a is None or b is None:
        return None
    try:
        diff = abs(a - b)
    except TypeError:
        if a.tzinfo is None and b.tzinfo is not None:
            a = a.replace(tzinfo=b.tzinfo)
        elif b.tzinfo is None and a.tzinfo is not None:
            b = b.replace(tzinfo=a.tzinfo)
        else:
            return None
        diff = abs(a - b)
    return diff.total_seconds() / 3600.0


def _to_dt(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


class CorrelationEngine:
    """Compute explainable correlations from the semantic graph."""

    def __init__(
        self,
        reader: GraphReader,
        *,
        window_hours: float = DEFAULT_WINDOW_HOURS,
        limit: int = DEFAULT_LIMIT,
    ) -> None:
        self._reader = reader
        self._window = timedelta(hours=window_hours)
        self._limit = limit

    # ------------------------------------------------------------------ #
    # Finding-level correlation
    # ------------------------------------------------------------------ #

    def correlate_finding(
        self,
        *,
        event_id: str,
        indicator_type: str,
        indicator_value: str,
        collected_at: datetime | None = None,
    ) -> RawFindingCorrelation:
        candidates: dict[str, RawCandidate] = {}

        def add(event_id: str, reason: CorrelationReason, shared: list[IndicatorRef] | None = None) -> None:
            candidate = candidates.get(event_id)
            if candidate is None:
                candidate = RawCandidate(event_id=event_id)
                candidates[event_id] = candidate
            if not any(r.code == reason.code for r in candidate.reasons):
                candidate.reasons.append(reason)
            if shared:
                known = {(i.type, i.value) for i in candidate.shared_indicators}
                for item in shared:
                    if (item.type, item.value) not in known:
                        candidate.shared_indicators.append(item)
                        known.add((item.type, item.value))

        # 1. Shared IOC: the exact indicator value in other findings.
        for row in self._reader.events_for_indicator(
            indicator_value, exclude_event_id=event_id, limit=self._limit
        ):
            add(
                row["event_id"],
                _reason("shared_indicator", "Shared indicator",
                        f"indicator {indicator_type}:{indicator_value} observed in both events",
                        SHARED_INDICATOR),
                shared=[IndicatorRef(type=row.get("indicator_type") or indicator_type,
                                     value=row.get("indicator_value") or indicator_value)],
            )
            self._fill_candidate(candidates[row["event_id"]], row)

        # 2. Co-occurrence: events sharing any other indicator.
        for row in self._reader.events_sharing_indicators(event_id, limit=self._limit):
            other = [
                IndicatorRef(type=str(s["type"]), value=str(s["value"]))
                for s in row.get("shared") or []
                if str(s.get("value", "")).lower() != indicator_value.lower()
            ]
            if not other:
                continue
            add(
                row["event_id"],
                _reason("co_occurrence", "Indicator co-occurrence",
                        "events share indicators beyond the exact IOC",
                        CO_OCCURRENCE),
                shared=other,
            )
            self._fill_candidate(candidates[row["event_id"]], row)

        # 3. Same vulnerability: the CVE this indicator maps to in other events.
        for row in self._reader.events_for_cve(
            indicator_value, exclude_event_id=event_id, limit=self._limit
        ):
            add(
                row["event_id"],
                _reason("same_vulnerability", "Same vulnerability",
                        f"both events reference {indicator_value}",
                        SAME_VULNERABILITY),
            )
            self._fill_candidate(candidates[row["event_id"]], row)

        # 4. Shared ATT&CK technique: other events whose indicators map to
        #    the same technique as this indicator.
        techniques = self._reader.techniques_for_indicator(indicator_value)
        for technique in techniques:
            technique_id = str(technique["technique_id"])
            for row in self._reader.events_for_technique(
                technique_id, exclude_event_id=event_id, limit=self._limit
            ):
                add(
                    row["event_id"],
                    _reason("shared_technique", "Shared ATT&CK technique",
                            f"both events map to {technique_id}",
                            SHARED_TECHNIQUE),
                )
                self._fill_candidate(candidates[row["event_id"]], row)

        # 5. Temporal proximity for all candidates.
        for candidate in candidates.values():
            delta = _hours_between(collected_at, candidate.collected_at)
            if delta is not None and delta <= self._window.total_seconds() / 3600.0:
                candidate.reasons.append(
                    _reason("temporal_proximity", "Temporal proximity",
                            f"events within {delta:.1f}h ({self._window.total_seconds()/3600:.0f}h window)",
                            TEMPORAL_PROXIMITY)
                )

        sources = self._reader.sources_for_indicator(indicator_value)
        vulnerabilities = self._reader.vulnerabilities_for_indicator(indicator_value)
        return RawFindingCorrelation(
            candidates=sorted(candidates.values(), key=lambda c: c.score, reverse=True),
            sources=sources,
            techniques=techniques,
            vulnerabilities=vulnerabilities,
        )

    def source_diversity_contribution(self, sources: list[str]) -> float:
        """Extra corroboration credit for independent reporting of an IOC."""
        if len(sources) < 2:
            return 0.0
        return SOURCE_DIVERSITY * min(len(sources) - 1, 2)

    # ------------------------------------------------------------------ #
    # Indicator / source / technique / neighbor lookups
    # ------------------------------------------------------------------ #

    def indicator_correlation(self, indicator_value: str) -> list[RawCandidate]:
        rows = self._reader.events_for_indicator(indicator_value, limit=self._limit)
        return [
            RawCandidate(
                event_id=row["event_id"],
                source_name=row.get("source_name"),
                collected_at=row.get("collected_at"),
                severity=row.get("severity"),
                reasons=[
                    _reason("shared_indicator", "Shared indicator",
                            f"event contains {indicator_value}", SHARED_INDICATOR)
                ],
                shared_indicators=[
                    IndicatorRef(type=str(row.get("indicator_type") or "unknown"),
                                 value=str(row.get("indicator_value") or indicator_value))
                ],
            )
            for row in rows
        ]

    def source_relationships(self, source_name: str, *, limit: int = 100) -> list[RawCandidate]:
        rows = self._reader.events_for_source(source_name, limit=limit)
        return [
            RawCandidate(
                event_id=row["event_id"],
                source_name=source_name,
                collected_at=row.get("collected_at"),
                severity=row.get("severity"),
            )
            for row in rows
        ]

    def attack_pattern_info(self, technique_id: str) -> dict | None:
        return self._reader.attack_pattern(technique_id)

    def attack_pattern_indicators(self, technique_id: str) -> list[IndicatorRef]:
        rows = self._reader.indicators_for_technique(technique_id, limit=self._limit)
        return [
            IndicatorRef(
                type=str(row.get("type") or "unknown"),
                value=str(row.get("value") or ""),
                confidence=row.get("confidence"),
            )
            for row in rows
            if row.get("value")
        ]

    def neighbors(self, event_id: str, *, depth: int = 1) -> list[RawCandidate]:
        if depth == 1:
            return self.indicator_correlation_neighbors(event_id)
        rows = self._reader.neighbor_events(event_id, depth=depth, limit=self._limit)
        return [
            RawCandidate(
                event_id=row["event_id"],
                source_name=row.get("source_name"),
                collected_at=row.get("collected_at"),
                severity=row.get("severity"),
            )
            for row in rows
        ]

    def indicator_correlation_neighbors(self, event_id: str) -> list[RawCandidate]:
        rows = self._reader.events_sharing_indicators(event_id, limit=self._limit)
        return [
            RawCandidate(
                event_id=row["event_id"],
                source_name=row.get("source_name"),
                collected_at=row.get("collected_at"),
                severity=row.get("severity"),
                shared_indicators=[
                    IndicatorRef(type=str(s["type"]), value=str(s["value"]))
                    for s in row.get("shared") or []
                ],
                reasons=[
                    _reason("shared_indicator", "Shared indicator",
                            "events share at least one indicator", SHARED_INDICATOR)
                ],
            )
            for row in rows
        ]

    def _fill_candidate(self, candidate: RawCandidate, row: dict) -> None:
        if not candidate.source_name:
            candidate.source_name = row.get("source_name")
        if not candidate.collected_at:
            candidate.collected_at = _to_dt(row.get("collected_at"))
        if not candidate.severity:
            candidate.severity = row.get("severity")

    def close(self) -> None:
        self._reader.close()


__all__ = ["CorrelationEngine", "RawCandidate", "RawFindingCorrelation"]