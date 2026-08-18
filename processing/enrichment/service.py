"""Enrichment stage: add external context to indicators and events.

Enrichment is the boundary where collected evidence meets external context.
Providers are pluggable and must never fail the pipeline: a provider error
is logged and the event continues with whatever enrichment was gathered.
"""

from __future__ import annotations

from typing import Any, ClassVar, Protocol

import structlog

from app.models.events import ObservationEvent

from .attack import AttackMappingProvider
from .nvd import NvdClient

logger = structlog.get_logger(__name__)


class EnrichmentProvider(Protocol):
    name: str

    def enrich_event(self, event: ObservationEvent) -> dict[str, Any]:
        ...

    def enrich_indicator(self, indicator_type: str, value: str) -> dict[str, Any]:
        ...


class SourceReliabilityProvider:
    """Assigns a reliability baseline from the source name/type.

    This is a heuristic starting point only; reliability should later be
    refined with per-source history in the source registry.
    """

    name = "source_reliability"

    _RELIABILITY: ClassVar[dict[str, float]] = {
        "darknet": 0.6,
        "clearweb": 0.8,
        "rss": 0.85,
        "feodo": 0.95,
        "otx": 0.9,
    }

    def enrich_event(self, event: ObservationEvent) -> dict[str, Any]:
        source_type = event.source.get("type", "unknown")
        reliability = self._RELIABILITY.get(source_type, 0.5)
        return {"reliability": reliability, "source_type": source_type}

    def enrich_indicator(self, indicator_type: str, value: str) -> dict[str, Any]:
        return {}


class CveMappingProvider:
    """Enriches CVE indicators with NVD metadata (CVSS, description).

    Uses the NVD API 2.0 through :class:`NvdClient`. Network or rate-limit
    failures degrade to an ``error`` marker instead of failing the pipeline.
    """

    name = "cve_mapping"

    def __init__(self, client: NvdClient | None = None) -> None:
        self._client = client or NvdClient()

    def enrich_event(self, event: ObservationEvent) -> dict[str, Any]:
        return {}

    def enrich_indicator(self, indicator_type: str, value: str) -> dict[str, Any]:
        if indicator_type != "cve":
            return {}
        return self._client.lookup(value)


class EnrichmentService:
    """Runs all registered providers and aggregates their output."""

    def __init__(self, providers: list[EnrichmentProvider] | None = None) -> None:
        self._providers: list[EnrichmentProvider] = providers or [
            SourceReliabilityProvider(),
            CveMappingProvider(),
            AttackMappingProvider(),
        ]

    def enrich_event(self, event: ObservationEvent) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for provider in self._providers:
            try:
                data = provider.enrich_event(event)
                merged[provider.name] = data
            except Exception:
                logger.exception("enrich_provider_failed", provider=provider.name)
        return merged

    def enrich_indicator(self, indicator_type: str, value: str) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for provider in self._providers:
            try:
                data = provider.enrich_indicator(indicator_type, value)
                merged.update(data)
            except Exception:
                logger.exception("enrich_indicator_provider_failed", provider=provider.name)
        return merged


__all__ = [
    "CveMappingProvider",
    "EnrichmentProvider",
    "EnrichmentService",
    "NvdClient",
    "SourceReliabilityProvider",
]