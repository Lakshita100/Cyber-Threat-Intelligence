"""Threat Story / Threat DNA API (Level 6).

Serves explainable investigations: story lists, per-story workspaces
(timeline, entities, evidence chain, graph) and the admin-only reconcile
step that correlates pre-existing findings into stories.

All read endpoints are read-only and evidence-based; the only mutation is
``POST /threat-stories/reconcile`` which is guarded by the shared admin key.
"""

from fastapi import APIRouter, Depends, Query

from app.api.security import rate_limit_admin, require_admin_key
from app.core.config import settings
from app.services.threat_story import ThreatStoryService

router = APIRouter(prefix="/threat-stories", tags=["threat-stories"])


def _service() -> ThreatStoryService:
    return ThreatStoryService(
        settings.postgres_url,
        neo4j_uri=settings.neo4j_uri,
        neo4j_auth=(settings.neo4j_username, settings.neo4j_password),
    )


def _story_or_404(service: ThreatStoryService, story_id: int) -> dict:
    story = service.get_investigation(story_id)
    if not story:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="threat story not found")
    return story


@router.get("")
def list_threat_stories(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    status: str | None = None,
    min_risk: int | None = Query(None, ge=0, le=100),
    max_risk: int | None = Query(None, ge=0, le=100),
    search: str | None = Query(None, max_length=200),
    source: str | None = Query(None, max_length=200),
    date_from: str | None = None,
    date_to: str | None = None,
) -> dict:
    return _service().list_investigations(
        limit=limit,
        offset=offset,
        status=status,
        min_risk=min_risk,
        max_risk=max_risk,
        search=search,
        source=source,
        date_from=date_from,
        date_to=date_to,
    )


@router.get("/active")
def active_threat_stories(
    limit: int = Query(5, ge=1, le=50),
) -> list[dict]:
    return _service().active_stories(limit=limit)


@router.post("/reconcile", dependencies=[Depends(require_admin_key), Depends(rate_limit_admin)])
def reconcile_threat_stories(
    hours: int | None = Query(None, ge=1, le=24 * 30),
) -> dict:
    return _service().reconcile_window(hours=hours)


@router.get("/{story_id}")
def get_threat_story(story_id: int) -> dict:
    return _story_or_404(_service(), story_id)


@router.get("/{story_id}/timeline")
def get_threat_story_timeline(story_id: int) -> dict:
    _story_or_404(_service(), story_id)
    return _service().get_timeline(story_id)


@router.get("/{story_id}/entities")
def get_threat_story_entities(story_id: int) -> dict:
    _story_or_404(_service(), story_id)
    return _service().get_entities(story_id)


@router.get("/{story_id}/evidence")
def get_threat_story_evidence(story_id: int) -> dict:
    _story_or_404(_service(), story_id)
    return _service().get_evidence(story_id)


@router.get("/{story_id}/graph")
def get_threat_story_graph(story_id: int) -> dict:
    return _service().get_graph(story_id)