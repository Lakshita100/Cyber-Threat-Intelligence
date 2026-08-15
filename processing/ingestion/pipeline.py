"""Celery tasks for the Phase 2/3 processing pipeline.

``process_event`` runs the full chain (extraction -> normalization ->
enrichment -> scoring) on a validated ``ObservationEvent`` payload and
returns a ``ProcessedEvent`` ready for persistence. The persistence stage
is registered separately so it can be disabled or scaled independently.
"""

import structlog

from app.models.events import ObservationEvent
from app.models.processing import Finding, ProcessedEvent

from ..enrichment.service import EnrichmentService
from ..extraction.service import ExtractionService
from ..normalization.service import NormalizationService
from ..scoring.service import ScoringService
from .celery_app import celery_app

logger = structlog.get_logger(__name__)

TASK_NAME_PREFIX = "processing.pipeline"


@celery_app.task(
    name=f"{TASK_NAME_PREFIX}.process_event",
    bind=True,
    max_retries=3,
    default_retry_delay=30,
    autoretry_for=(Exception,),
)
def process_event(self, payload: str) -> str:
    """Run the full processing chain on a validated observation event."""
    event = ObservationEvent.model_validate_json(payload)

    extraction = ExtractionService()
    normalization = NormalizationService()
    enrichment = EnrichmentService()
    scoring = ScoringService()

    indicators = normalization.normalize(extraction.extract(event))
    event_enrichment = enrichment.enrich_event(event)

    reliability = event_enrichment.get("source_reliability", {}).get("reliability", 0.5)
    indicator_scores: dict[str, float] = {}

    findings: list[Finding] = []
    for indicator in indicators:
        enrich = enrichment.enrich_indicator(indicator.type, indicator.value)
        score = scoring.score_indicator(
            indicator,
            reliability=reliability,
            enrichment=enrich,
        )
        indicator_scores[indicator.value] = score
        findings.append(
            Finding(
                indicator=indicator,
                enrichment=enrich,
                risk_score=score,
                severity=scoring.severity_for(score, enrichment=enrich),
            )
        )

    event_score = scoring.score_event(
        event,
        indicator_scores,
        reliability=reliability,
    )

    processed = ProcessedEvent(
        event=event,
        findings=findings,
        event_risk_score=event_score,
        event_severity=_severity(event_score),
        enrichment=event_enrichment,
    )

    logger.info(
        "event_processed",
        event_id=event.event_id,
        findings=len(findings),
        risk_score=event_score,
    )
    return processed.model_dump_json()


def _severity(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"


__all__ = ["TASK_NAME_PREFIX", "process_event"]