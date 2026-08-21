"""Graph-based correlation API.

Provides endpoints that derive threat stories directly from Neo4j
graph clusters. This ensures the frontend always shows real
correlated intelligence as long as Neo4j contains connected data.

Includes:
- GET /api/correlation/graph/stories - derived threat stories
- GET /api/correlation/graph/health - diagnostic health check
- GET /api/correlation/graph/debug/sample - sample cluster for debugging
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Query

from app.core.config import settings
from app.services.graph_correlation import GraphCorrelationService

router = APIRouter(prefix="/correlation/graph", tags=["correlation-graph"])


def _service() -> GraphCorrelationService:
    return GraphCorrelationService(
        neo4j_uri=settings.neo4j_uri,
        neo4j_auth=(settings.neo4j_username, settings.neo4j_password),
    )


@router.get("/stories")
def get_graph_stories(
    limit: int = Query(50, ge=1, le=100),
) -> dict[str, Any]:
    """Derive threat stories from Neo4j graph clusters.

    Returns investigation-like objects derived from connected
    components in the Neo4j graph. Each story represents a cluster
    of events that share indicators, sources, CVEs, or techniques.
    """
    service = _service()
    try:
        stories = service.derive_stories(limit=limit)
        return {
            "stories": stories,
            "total": len(stories),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "data_source": {
                "neo4j": True,
                "postgresql": False,
                "nvd": True,
            },
        }
    except Exception as e:  # noqa: BLE001
        return {
            "stories": [],
            "total": 0,
            "error": str(e),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "data_source": {
                "neo4j": False,
                "postgresql": False,
                "nvd": False,
            },
        }
    finally:
        service.close()


@router.get("/health")
def graph_health() -> dict[str, Any]:
    """Diagnostic endpoint for graph correlation health.

    Returns node counts, relationship counts, cluster counts,
    and connection status. Does not expose secrets.
    """
    service = _service()
    try:
        health = service.health()
        return {
            "status": "healthy" if health.get("neo4j_connected") else "degraded",
            **health,
        }
    except Exception as e:  # noqa: BLE001
        return {
            "status": "error",
            "neo4j_connected": False,
            "error": str(e),
        }
    finally:
        service.close()


@router.get("/debug/sample")
def debug_sample_cluster() -> dict[str, Any]:
    """Return one real correlated cluster for debugging.

    This endpoint returns a single detailed story with all
    evidence, relationships, and graph data for verification.
    """
    service = _service()
    try:
        stories = service.derive_stories(limit=1)
        if stories:
            return {
                "found": True,
                "story": stories[0],
            }
        else:
            return {
                "found": False,
                "message": "No correlated clusters found in Neo4j graph",
            }
    except Exception as e:  # noqa: BLE001
        return {
            "found": False,
            "error": str(e),
        }
    finally:
        service.close()
