"""Level 5 AI insights API: evidence-based, non-fabricating analysis."""

from fastapi import APIRouter, Query

from app.core.config import settings
from app.services.ai import AIInsights
from app.services.analytics import DashboardAnalytics
from app.services.findings import FindingsRepository
from app.services.iocs import IOCSearch

router = APIRouter(prefix="/ai", tags=["ai"])


def _service() -> AIInsights:
    return AIInsights(
        analytics=DashboardAnalytics(settings.postgres_url),
        findings_repo=FindingsRepository(settings.postgres_url),
        ioc_search=IOCSearch(settings.postgres_url),
    )


@router.get("/insights")
def ai_insights(hours: int = Query(24, ge=1, le=24 * 30)) -> dict:
    return _service().insights(hours=hours)


@router.get("/ioc/{indicator_type}/{indicator_value}")
def ai_ioc_explanation(indicator_type: str, indicator_value: str) -> dict:
    return _service().ioc_explanation(indicator_type, indicator_value)
