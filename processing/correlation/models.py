"""Typed models for Level 3 threat correlation.

Correlation is computed on demand from the Neo4j graph (relationships) and
PostgreSQL (findings). Every correlation carries explainable reasons; there is
no black-box score. See ``docs/06-LEVEL3-CORRELATION.md``.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class CorrelationReason(BaseModel):
    """One explainable contributor to a correlation score."""

    code: str
    label: str
    evidence: str
    contribution: float = Field(ge=0, le=1)


class IndicatorRef(BaseModel):
    type: str
    value: str
    confidence: float | None = None


class RelatedFinding(BaseModel):
    finding_id: int | None = None
    event_id: str
    source_name: str | None = None
    indicator: IndicatorRef
    risk_score: float | None = None
    severity: str | None = None
    collected_at: datetime | None = None
    correlation_score: float = Field(ge=0, le=1)
    reasons: list[CorrelationReason] = Field(default_factory=list)


class RelatedEvent(BaseModel):
    event_id: str
    source_name: str | None = None
    collected_at: datetime | None = None
    severity: str | None = None
    shared_indicators: list[IndicatorRef] = Field(default_factory=list)
    reasons: list[CorrelationReason] = Field(default_factory=list)


class FindingCorrelation(BaseModel):
    """Correlation for a single persisted finding."""

    finding_id: int
    event_id: str
    indicator: IndicatorRef
    source_name: str | None = None
    related_findings: list[RelatedFinding] = Field(default_factory=list)
    shared_indicators: list[IndicatorRef] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    techniques: list[dict[str, Any]] = Field(default_factory=list)
    vulnerabilities: list[str] = Field(default_factory=list)
    correlation_score: float = Field(ge=0, le=1, default=0.0)
    reasons: list[CorrelationReason] = Field(default_factory=list)


class IndicatorCorrelation(BaseModel):
    indicator: IndicatorRef
    observing_events: list[RelatedEvent] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    techniques: list[dict[str, Any]] = Field(default_factory=list)
    vulnerabilities: list[str] = Field(default_factory=list)
    distinct_sources: int = 0


class SourceRelationships(BaseModel):
    source_name: str
    event_ids: list[str] = Field(default_factory=list)
    indicator_count: int = 0
    observed_events: int = 0


class AttackPatternInfo(BaseModel):
    technique_id: str
    name: str | None = None
    tactics: list[str] = Field(default_factory=list)
    dataset_version: str | None = None
    indicators: list[IndicatorRef] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    finding_ids: list[int] = Field(default_factory=list)


class GraphNeighbor(BaseModel):
    entity_type: str
    entity_id: str
    label: str
    properties: dict[str, Any] = Field(default_factory=dict)
    relationship: str | None = None


class GraphNeighbors(BaseModel):
    entity_type: str
    entity_id: str
    depth: int
    neighbors: list[GraphNeighbor] = Field(default_factory=list)


__all__ = [
    "AttackPatternInfo",
    "CorrelationReason",
    "FindingCorrelation",
    "GraphNeighbor",
    "GraphNeighbors",
    "IndicatorCorrelation",
    "IndicatorRef",
    "RelatedEvent",
    "RelatedFinding",
    "SourceRelationships",
]