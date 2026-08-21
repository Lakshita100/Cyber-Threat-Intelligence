"""Investigation API endpoints.

Provides investigation data derived from Neo4j graph clusters.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from app.core.config import settings

router = APIRouter(prefix="/investigations-v2", tags=["investigations-v2"])


def _service():
    from app.services.investigation_service import InvestigationService
    return InvestigationService(
        neo4j_uri=settings.neo4j_uri,
        neo4j_auth=(settings.neo4j_username, settings.neo4j_password),
    )


@router.get("")
def list_investigations(limit: int = Query(50, ge=1, le=100)) -> dict[str, Any]:
    svc = _service()
    try:
        investigations = svc.list_investigations(limit=limit)
        return {
            "count": len(investigations),
            "items": investigations,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    finally:
        svc.close()


@router.get("/{investigation_id}")
def get_investigation(investigation_id: str) -> dict[str, Any]:
    svc = _service()
    try:
        inv = svc.get_investigation(investigation_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="investigation not found")
        return inv
    finally:
        svc.close()


@router.get("/health/check")
def health() -> dict[str, Any]:
    svc = _service()
    try:
        h = svc.health()
        return {"status": "healthy" if h.get("neo4j_connected") else "degraded", **h}
    finally:
        svc.close()
