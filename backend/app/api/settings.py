"""Level 5 settings/administration API: collector status + source registry."""

from fastapi import APIRouter

from app.services.collector_status import collector_status

router = APIRouter(prefix="/settings", tags=["settings"])


@router.get("/collectors")
def settings_collectors() -> list[dict]:
    return collector_status()