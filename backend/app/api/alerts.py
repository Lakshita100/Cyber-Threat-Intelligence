"""Level 5 alert center API.

Alerts are derived from critical/high findings and persist analyst
resolution state. GET syncs alerts from the current findings on demand so
the alert center always reflects real intelligence.
"""

from fastapi import APIRouter, HTTPException, Query

from app.core.config import settings
from app.services.findings import FindingsRepository
from app.services.level5 import Level5Store

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _store() -> Level5Store:
    store = Level5Store(settings.postgres_url)
    store.init_schema()
    return store


def _findings() -> FindingsRepository:
    return FindingsRepository(settings.postgres_url)


@router.get("")
def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    store = _store()
    # Sync alerts from real findings (critical/high) so the center is live.
    store.sync_alerts_from_findings(_findings().list(limit=500))
    return store.list_alerts(severity=severity, status=status, limit=limit, offset=offset)


@router.patch("/{alert_id}")
def update_alert(alert_id: int, status: str) -> dict:
    allowed = {"NEW", "ACKNOWLEDGED", "RESOLVED"}
    if status.upper() not in allowed:
        raise HTTPException(status_code=422, detail="status must be NEW/ACKNOWLEDGED/RESOLVED")
    alert = _store().update_alert_status(alert_id, status.upper())
    if not alert:
        raise HTTPException(status_code=404, detail="alert not found")
    return alert


@router.get("/unresolved-count")
def unresolved_count() -> dict:
    _store().sync_alerts_from_findings(_findings().list(limit=500))
    return {"count": _store().unresolved_count()}
