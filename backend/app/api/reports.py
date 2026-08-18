"""Level 5 reports API."""

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import PlainTextResponse

from app.core.config import settings
from app.services.analytics import DashboardAnalytics
from app.services.findings import FindingsRepository
from app.services.iocs import IOCSearch
from app.services.level5 import Level5Store
from app.services.reports import REPORT_TYPES, ReportService

router = APIRouter(prefix="/reports", tags=["reports"])


def _service() -> ReportService:
    store = Level5Store(settings.postgres_url)
    store.init_schema()
    return ReportService(
        analytics=DashboardAnalytics(settings.postgres_url),
        findings=FindingsRepository(settings.postgres_url),
        iocs=IOCSearch(settings.postgres_url),
        store=store,
    )


@router.post("")
def generate_report(
    report_type: str,
    hours: int | None = Query(None, ge=1, le=24 * 365),
    ioc_type: str | None = None,
    ioc_value: str | None = None,
    title: str | None = None,
) -> dict:
    if report_type not in REPORT_TYPES:
        raise HTTPException(status_code=422, detail=f"report_type must be one of {sorted(REPORT_TYPES)}")
    try:
        return _service().generate(
            report_type,
            hours=hours,
            ioc_type=ioc_type,
            ioc_value=ioc_value,
            title=title,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.get("")
def list_reports() -> list[dict]:
    return _service().list()


@router.get("/{report_id}")
def get_report(report_id: int) -> dict:
    report = _service().get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="report not found")
    return report


@router.get("/{report_id}/export")
def export_report(report_id: int) -> PlainTextResponse:
    report = _service().get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="report not found")
    csv_text = _service().to_csv(report)
    return PlainTextResponse(csv_text, media_type="text/csv")
