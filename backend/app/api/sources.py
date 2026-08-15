"""Admin/read API for the source registry and migration lifecycle.

Read-only endpoints expose registry state, health history and pending
migrations. Mutation endpoints let an operator activate, disable, confirm,
or reject migration candidates and force a health check. There is no
authentication layer in the platform yet; that is called out as a known
limitation in the documentation.
"""

from fastapi import APIRouter, Depends, HTTPException

from collectors.darknet_sources.config import DarknetSourcesSettings
from collectors.darknet_sources.migration.lifecycle import MigrationService
from collectors.darknet_sources.models.registry import SourceStatus
from collectors.darknet_sources.registry.repository import SourceRegistry

from .security import rate_limit_admin, require_admin_key

router = APIRouter(prefix="/sources", tags=["darknet-sources"])

_ADMIN_DEPS = [Depends(require_admin_key), Depends(rate_limit_admin)]


def _settings() -> DarknetSourcesSettings:
    return DarknetSourcesSettings()


def _registry() -> SourceRegistry:
    return SourceRegistry(_settings().postgres_url)


@router.get("")
def list_sources(status: str | None = None) -> list[dict]:
    status_filter = SourceStatus(status) if status else None
    sources = _registry().list_sources(status_filter)
    return [s.model_dump(mode="json") for s in sources]


@router.get("/summary")
def summary() -> dict:
    registry = _registry()
    return {
        "total": len(registry.list_sources()),
        "by_status": {
            key.value: len(value) for key, value in registry.sources_by_status().items()
        },
    }


@router.get("/migrations")
def migrations() -> list[dict]:
    return _registry().migration_candidates()


@router.get("/{source_id}")
def get_source(source_id: str) -> dict:
    source = _registry().get_source(source_id)
    if not source:
        raise HTTPException(status_code=404, detail="source not found")
    return source.model_dump(mode="json")


@router.get("/{source_id}/history")
def source_history(source_id: str) -> dict:
    registry = _registry()
    source = registry.get_source(source_id)
    if not source:
        raise HTTPException(status_code=404, detail="source not found")
    return {
        "addresses": registry.list_addresses(source_id),
        "observations": registry.recent_observations(source_id),
    }


@router.post("/{source_id}/activate", dependencies=_ADMIN_DEPS)
def activate_source(source_id: str) -> dict:
    source = _registry().update_source_status(source_id, SourceStatus.ACTIVE)
    if not source:
        raise HTTPException(status_code=404, detail="source not found")
    return source.model_dump(mode="json")


@router.post("/{source_id}/disable", dependencies=_ADMIN_DEPS)
def disable_source(source_id: str) -> dict:
    source = _registry().update_source_status(source_id, SourceStatus.DISABLED)
    if not source:
        raise HTTPException(status_code=404, detail="source not found")
    return source.model_dump(mode="json")


@router.post("/migrations/{candidate_id}/confirm", dependencies=_ADMIN_DEPS)
def confirm_migration(candidate_id: int) -> dict:
    service = MigrationService(_registry(), _settings())
    try:
        source = service.confirm(candidate_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return source.model_dump(mode="json")


@router.post("/migrations/{candidate_id}/reject", dependencies=_ADMIN_DEPS)
def reject_migration(candidate_id: int) -> dict:
    service = MigrationService(_registry(), _settings())
    try:
        service.reject(candidate_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "rejected", "candidate_id": candidate_id}


@router.post("/{source_id}/health-check", dependencies=_ADMIN_DEPS)
def force_health_check(source_id: str) -> dict:
    registry = _registry()
    source = registry.get_source(source_id)
    if not source:
        raise HTTPException(status_code=404, detail="source not found")
    from collectors.darknet_sources.tasks import health_check_source

    health_check_source.apply_async(kwargs={"source_id": source_id}, queue="cti.ingestion")
    return {"status": "scheduled", "source_id": source_id}
