"""Level 5 IOC search + investigation API."""

from fastapi import APIRouter, HTTPException, Query

from app.core.config import settings
from app.services.iocs import IOCSearch

router = APIRouter(prefix="/iocs", tags=["iocs"])


def _search() -> IOCSearch:
    return IOCSearch(settings.postgres_url)


@router.get("/search")
def ioc_search(
    q: str | None = None,
    indicator_type: str | None = None,
    limit: int = Query(20, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict:
    return _search().search(q or "", indicator_type=indicator_type, limit=limit, offset=offset)


@router.get("/stats")
def ioc_stats() -> dict:
    return _search().stats()


@router.get("/suggest")
def ioc_suggest(q: str, limit: int = Query(8, ge=1, le=25)) -> dict:
    return _search().suggest(q, limit=limit)


@router.get("/{indicator_type}/{indicator_value}")
def ioc_detail(indicator_type: str, indicator_value: str) -> dict:
    result = _search().detail(indicator_type, indicator_value)
    if not result.get("found"):
        raise HTTPException(status_code=404, detail="IOC not found")
    return result
