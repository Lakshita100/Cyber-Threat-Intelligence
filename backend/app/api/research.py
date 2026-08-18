"""Level 5 Research & References API."""

from fastapi import APIRouter

from app.services import research

router = APIRouter(prefix="/research", tags=["research"])


@router.get("")
def research_catalog() -> dict:
    return research.catalog()
