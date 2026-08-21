"""Collector run API: manual trigger, status, and run-all endpoints.

Extends the settings API with mutation endpoints that enqueue existing
Celery collector tasks. The HTTP request returns immediately — actual
execution happens in the Celery worker using the exact same code path
as scheduled (Beat) collection.
"""

from __future__ import annotations

from datetime import UTC, datetime

import structlog
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.security import rate_limit_admin, require_admin_key
from app.services.collector_registry import (
    acquire_run_lock,
    get_all_collector_statuses,
    get_collector,
    get_collector_status,
    get_collectors,
    release_run_lock,
    set_collector_status,
)

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/collectors", tags=["collectors"])


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class CollectorRunResult(BaseModel):
    collector: str
    status: str  # queued | already_running | not_enabled | not_supported | error
    task_id: str | None = None
    message: str | None = None


class CollectorRunResponse(BaseModel):
    status: str  # queued | already_running | error
    collector: str
    task_id: str | None = None
    message: str | None = None


class CollectorRunAllResponse(BaseModel):
    status: str  # queued | partial | error
    queued: int
    skipped: int
    failed: int
    results: list[CollectorRunResult]


class CollectorStatusInfo(BaseModel):
    name: str
    enabled: bool
    task_name: str
    status: str  # idle | running | queued | success | error
    started_at: str | None = None
    completed_at: str | None = None
    duration_seconds: float | None = None
    items_collected: int | None = None
    task_id: str | None = None
    error: str | None = None
    schedule_interval_seconds: int | None = None
    source_type: str | None = None
    feed_url: str | None = None


class CollectorStatusResponse(BaseModel):
    collectors: list[CollectorStatusInfo]


# ---------------------------------------------------------------------------
# Helper: enqueue a collector task via Celery
# ---------------------------------------------------------------------------


def _enqueue_collector(collector_name: str) -> CollectorRunResult:
    """Attempt to enqueue a single collector's Celery task."""
    entry = get_collector(collector_name)
    if entry is None:
        return CollectorRunResult(
            collector=collector_name,
            status="not_supported",
            message=f"Collector '{collector_name}' is not implemented.",
        )

    if not entry.enabled:
        return CollectorRunResult(
            collector=collector_name,
            status="not_enabled",
            message=f"Collector '{collector_name}' is disabled.",
        )

    # Duplicate prevention
    token = acquire_run_lock(collector_name)
    if token is None:
        existing = get_collector_status(collector_name)
        return CollectorRunResult(
            collector=collector_name,
            status="already_running",
            message=f"Collector '{collector_name}' is already running.",
            task_id=existing.get("task_id") if existing else None,
        )

    # Enqueue via Celery
    try:
        from processing.ingestion.celery_app import celery_app

        result = celery_app.send_task(entry.celery_name)
        task_id = result.id

        set_collector_status(
            collector_name,
            {
                "collector": collector_name,
                "status": "queued",
                "task_id": task_id,
                "started_at": datetime.now(UTC).isoformat(),
                "completed_at": None,
                "duration_seconds": None,
                "items_collected": None,
                "error": None,
            },
        )

        logger.info(
            "collector_manual_triggered",
            collector=collector_name,
            task_id=task_id,
        )

        return CollectorRunResult(
            collector=collector_name,
            status="queued",
            task_id=task_id,
            message=f"Collector '{collector_name}' execution queued.",
        )
    except Exception as exc:
        release_run_lock(collector_name, token)
        logger.exception("collector_enqueue_failed", collector=collector_name)
        return CollectorRunResult(
            collector=collector_name,
            status="error",
            message=f"Failed to enqueue: {exc}",
        )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post(
    "/{collector_name}/run",
    response_model=CollectorRunResponse,
    dependencies=[Depends(require_admin_key), Depends(rate_limit_admin)],
)
def run_collector(collector_name: str) -> CollectorRunResponse:
    """Manually trigger a single collector via Celery."""
    result = _enqueue_collector(collector_name)
    return CollectorRunResponse(
        status=result.status,
        collector=result.collector,
        task_id=result.task_id,
        message=result.message,
    )


@router.post(
    "/run-all",
    response_model=CollectorRunAllResponse,
    dependencies=[Depends(require_admin_key), Depends(rate_limit_admin)],
)
def run_all_collectors() -> CollectorRunAllResponse:
    """Manually trigger all enabled collectors via Celery."""
    collectors = get_collectors()
    results: list[CollectorRunResult] = []
    queued = 0
    skipped = 0
    failed = 0

    for entry in collectors:
        result = _enqueue_collector(entry.name)
        results.append(result)
        if result.status == "queued":
            queued += 1
        elif result.status in ("not_enabled", "not_supported"):
            skipped += 1
        else:
            failed += 1

    overall_status = "queued" if queued > 0 else ("error" if failed > 0 else "skipped")

    logger.info(
        "collector_run_all_triggered",
        queued=queued,
        skipped=skipped,
        failed=failed,
    )

    return CollectorRunAllResponse(
        status=overall_status,
        queued=queued,
        skipped=skipped,
        failed=failed,
        results=results,
    )


@router.get(
    "/status",
    response_model=CollectorStatusResponse,
)
def collector_status() -> CollectorStatusResponse:
    """Return status of all collectors (configuration + last run info)."""
    collectors = get_collectors()
    statuses = get_all_collector_statuses()

    infos: list[CollectorStatusInfo] = []
    for entry in collectors:
        run_status = statuses.get(entry.name, {})
        infos.append(
            CollectorStatusInfo(
                name=entry.name,
                enabled=entry.enabled,
                task_name=entry.task_name,
                status=run_status.get("status", "idle"),
                started_at=run_status.get("started_at"),
                completed_at=run_status.get("completed_at"),
                duration_seconds=run_status.get("duration_seconds"),
                items_collected=run_status.get("items_collected"),
                task_id=run_status.get("task_id"),
                error=run_status.get("error"),
                schedule_interval_seconds=getattr(
                    entry.settings_loader(), "schedule_interval_seconds", None
                ),
                source_type=getattr(entry.settings_loader(), "source_type", None),
                feed_url=getattr(entry.settings_loader(), "feed_url", None),
            )
        )

    return CollectorStatusResponse(collectors=infos)


@router.get(
    "/{collector_name}/status",
    response_model=CollectorStatusInfo,
)
def single_collector_status(collector_name: str) -> CollectorStatusInfo:
    """Return status of a single collector."""
    entry = get_collector(collector_name)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Collector '{collector_name}' not found.")

    run_status = get_collector_status(collector_name) or {}
    s = entry.settings_loader()
    return CollectorStatusInfo(
        name=entry.name,
        enabled=entry.enabled,
        task_name=entry.task_name,
        status=run_status.get("status", "idle"),
        started_at=run_status.get("started_at"),
        completed_at=run_status.get("completed_at"),
        duration_seconds=run_status.get("duration_seconds"),
        items_collected=run_status.get("items_collected"),
        task_id=run_status.get("task_id"),
        error=run_status.get("error"),
        schedule_interval_seconds=getattr(s, "schedule_interval_seconds", None),
        source_type=getattr(s, "source_type", None),
        feed_url=getattr(s, "feed_url", None),
    )
