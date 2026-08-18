"""Level 5 threat map API."""

from fastapi import APIRouter

from app.core.config import settings
from app.services.geo import GeoService

router = APIRouter(prefix="/geo", tags=["geo"])


@router.get("/distribution")
def geo_distribution() -> dict:
    return GeoService(settings.postgres_url).distribution()
