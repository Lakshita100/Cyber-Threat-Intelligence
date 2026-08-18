"""Level 5 global search API."""

from fastapi import APIRouter, Query

from app.core.config import settings
from app.services.iocs import IOCSearch
from app.services.search import GlobalSearch

router = APIRouter(prefix="/search", tags=["search"])


def _search() -> GlobalSearch:
    return GlobalSearch(IOCSearch(settings.postgres_url))


@router.get("")
def global_search(q: str, limit: int = Query(10, ge=1, le=50)) -> dict:
    return _search().search(q, limit=limit)
