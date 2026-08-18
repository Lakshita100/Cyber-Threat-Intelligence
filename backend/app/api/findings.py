"""Read-only API over persisted findings.

Exposes the intelligence produced by the processing pipeline. Only read
operations are exposed here; findings are written exclusively by the
persistence stage. There is no authentication layer yet, matching the
platform-wide known limitation.
"""

from fastapi import APIRouter, HTTPException, Query

from app.core.config import settings
from app.services.correlations import CorrelationService
from app.services.findings import FindingsRepository
from processing.correlation.reader import GraphReader

router = APIRouter(prefix="/findings", tags=["findings"])


def _repository() -> FindingsRepository:
    return FindingsRepository(settings.postgres_url)


@router.get("")
def list_findings(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: str | None = None,
    indicator_type: str | None = None,
    source_name: str | None = None,
    event_id: str | None = None,
) -> dict:
    repo = _repository()
    return {
        "count": repo.count(
            severity=severity,
            indicator_type=indicator_type,
            source_name=source_name,
            event_id=event_id,
        ),
        "items": repo.list(
            limit=limit,
            offset=offset,
            severity=severity,
            indicator_type=indicator_type,
            source_name=source_name,
            event_id=event_id,
        ),
    }


@router.get("/summary")
def findings_summary() -> dict:
    return _repository().summary()


@router.get("/{finding_id}")
def get_finding(finding_id: int) -> dict:
    finding = _repository().get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="finding not found")
    return finding


@router.get("/{finding_id}/related")
def related_findings(finding_id: int) -> dict:
    """Explainable correlations for a finding (shared IOCs, sources, CVEs,
    ATT&CK techniques, temporal proximity)."""
    if not _repository().get(finding_id):
        raise HTTPException(status_code=404, detail="finding not found")
    service = CorrelationService(
        reader=GraphReader(
            settings.neo4j_uri,
            auth=(settings.neo4j_username, settings.neo4j_password),
        ),
        repository=_repository(),
    )
    try:
        return service.related_findings(finding_id).model_dump(mode="json")
    finally:
        service.close()