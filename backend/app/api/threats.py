"""Level 5 threat feed API."""

from fastapi import APIRouter, HTTPException, Query

from app.core.config import settings
from app.services.threats import ThreatFeed

router = APIRouter(prefix="/threats", tags=["threats"])


def _feed() -> ThreatFeed:
    return ThreatFeed(settings.postgres_url)


@router.get("")
def list_threats(
    severity: str | None = None,
    indicator_type: str | None = None,
    source_name: str | None = None,
    source_type: str | None = None,
    limit: int = Query(20, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict:
    return _feed().list(
        severity=severity,
        indicator_type=indicator_type,
        source_name=source_name,
        source_type=source_type,
        limit=limit,
        offset=offset,
    )


@router.get("/{event_id}")
def get_threat(event_id: str, source_name: str | None = None) -> dict:
    item = _feed().get(event_id, source_name or "")
    if item is None:
        raise HTTPException(status_code=404, detail="threat event not found")
    return item
