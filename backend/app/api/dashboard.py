"""Level 5 dashboard API: aggregates over persisted findings."""

from fastapi import APIRouter, Query

from app.core.config import settings
from app.services.analytics import DashboardAnalytics

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _analytics() -> DashboardAnalytics:
    return DashboardAnalytics(settings.postgres_url)


@router.get("/summary")
def dashboard_summary() -> dict:
    return _analytics().summary()


@router.get("/trends")
def dashboard_trends(hours: int = Query(24, ge=1, le=24 * 365)) -> list[dict]:
    return _analytics().trends(hours=hours)


@router.get("/distribution")
def dashboard_distribution() -> dict:
    return _analytics().distribution()


@router.get("/recent")
def dashboard_recent(limit: int = Query(10, ge=1, le=100)) -> list[dict]:
    return _analytics().recent(limit=limit)


@router.get("/top-iocs")
def dashboard_top_iocs(
    limit: int = Query(10, ge=1, le=50),
    indicator_type: str | None = None,
    hours: int = Query(24, ge=1, le=24 * 365),
) -> dict:
    return _analytics().top_iocs(limit=limit, indicator_type=indicator_type, hours=hours)
