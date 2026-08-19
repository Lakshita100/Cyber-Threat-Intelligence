"""Level 5 threat map API."""

from fastapi import APIRouter

from app.core.config import settings
from app.services.geo import GeoService

router = APIRouter(prefix="/geo", tags=["geo"])


def _service() -> GeoService:
    return GeoService(settings.postgres_url, enabled=settings.geoip_enabled, base_url=settings.geoip_base_url)


@router.get("/distribution")
def geo_distribution() -> dict:
    return _service().distribution()


@router.get("/markers")
def geo_markers() -> dict:
    return _service().markers()