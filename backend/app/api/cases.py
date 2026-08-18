"""Level 5 case management + saved investigations API."""

from fastapi import APIRouter, HTTPException

from app.core.config import settings
from app.services.level5 import Level5Store

router = APIRouter(tags=["cases", "investigations"])


def _store() -> Level5Store:
    store = Level5Store(settings.postgres_url)
    store.init_schema()
    return store


_CASE_STATUSES = {"OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"}


@router.get("/cases")
def list_cases(status: str | None = None) -> list[dict]:
    if status:
        status = status.upper()
        if status not in _CASE_STATUSES:
            raise HTTPException(status_code=422, detail="invalid case status")
    return _store().list_cases(status=status)


@router.post("/cases")
def create_case(title: str, description: str = "", analyst: str = "analyst") -> dict:
    if not title.strip():
        raise HTTPException(status_code=422, detail="title is required")
    return _store().create_case(title.strip(), description=description, analyst=analyst)


@router.get("/cases/{case_id}")
def get_case(case_id: int) -> dict:
    case = _store().get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="case not found")
    return case


@router.patch("/cases/{case_id}")
def update_case(case_id: int, status: str) -> dict:
    status = status.upper()
    if status not in _CASE_STATUSES:
        raise HTTPException(status_code=422, detail="invalid case status")
    case = _store().update_case_status(case_id, status)
    if not case:
        raise HTTPException(status_code=404, detail="case not found")
    return case


@router.post("/cases/{case_id}/items")
def add_case_item(case_id: int, item_type: str, item_ref: str, note: str = "") -> dict:
    item = _store().add_case_item(case_id, item_type, item_ref, note)
    if not item:
        raise HTTPException(status_code=404, detail="case not found")
    return item


@router.get("/investigations")
def list_investigations() -> list[dict]:
    return _store().list_investigations()


@router.post("/investigations")
def create_investigation(
    title: str,
    ioc_type: str | None = None,
    ioc_value: str | None = None,
    finding_id: int | None = None,
    notes: str = "",
    analyst: str = "analyst",
) -> dict:
    if not title.strip():
        raise HTTPException(status_code=422, detail="title is required")
    return _store().create_investigation(
        title.strip(),
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        finding_id=finding_id,
        notes=notes,
        analyst=analyst,
    )


@router.get("/investigations/{investigation_id}")
def get_investigation(investigation_id: int) -> dict:
    item = _store().get_investigation(investigation_id)
    if not item:
        raise HTTPException(status_code=404, detail="investigation not found")
    return item
