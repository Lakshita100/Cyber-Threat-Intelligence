"""Read-only Level 3 correlation API.

Computes explainable correlations on demand from the semantic Neo4j graph
and persisted findings. No authentication layer yet, matching the
platform-wide known limitation.

When the semantic graph is unreachable every endpoint degrades to a 503
with a clear message so the UI can surface an honest "graph unavailable"
state instead of a 500.
"""

from fastapi import APIRouter, HTTPException, Query

from app.core.config import settings
from app.services.correlations import CorrelationService
from app.services.findings import FindingsRepository
from processing.correlation.reader import GraphReader

router = APIRouter(prefix="/correlations", tags=["correlations"])

_GRAPH_UNAVAILABLE = "correlation graph (Neo4j) is unreachable"


def _service() -> CorrelationService:
    return CorrelationService(
        reader=GraphReader(
            settings.neo4j_uri,
            auth=(settings.neo4j_username, settings.neo4j_password),
        ),
        repository=FindingsRepository(settings.postgres_url),
    )


def _graph_error(exc: Exception) -> HTTPException:
    name = type(exc).__name__
    return HTTPException(status_code=503, detail=f"{_GRAPH_UNAVAILABLE} ({name})")


@router.get("/findings/{finding_id}")
def correlate_finding(finding_id: int) -> dict:
    service = _service()
    try:
        result = service.correlate_finding(finding_id)
        return result.model_dump(mode="json")
    except ValueError:
        raise HTTPException(status_code=404, detail="finding not found") from None
    except Exception as exc:
        raise _graph_error(exc) from exc
    finally:
        service.close()


@router.get("/indicators/{indicator_type}/{indicator_value}")
def correlate_indicator(indicator_type: str, indicator_value: str) -> dict:
    service = _service()
    try:
        result = service.indicator_correlation(indicator_type, indicator_value)
        return result.model_dump(mode="json")
    except Exception as exc:
        raise _graph_error(exc) from exc
    finally:
        service.close()


@router.get("/attack-patterns/{technique_id}")
def attack_pattern(technique_id: str) -> dict:
    service = _service()
    try:
        result = service.attack_pattern(technique_id)
        return result.model_dump(mode="json")
    except Exception as exc:
        raise _graph_error(exc) from exc
    finally:
        service.close()


@router.get("/sources/{source_name}/relationships")
def source_relationships(
    source_name: str,
    limit: int = Query(100, ge=1, le=500),
) -> dict:
    service = _service()
    try:
        result = service.source_relationships(source_name, limit=limit)
        return result.model_dump(mode="json")
    except Exception as exc:
        raise _graph_error(exc) from exc
    finally:
        service.close()


@router.get("/graph/{entity_type}/{entity_id}/neighbors")
def graph_neighbors(
    entity_type: str,
    entity_id: str,
    depth: int = Query(1, ge=1, le=2),
) -> dict:
    service = _service()
    try:
        result = service.neighbors(entity_type, entity_id, depth=depth)
        return result.model_dump(mode="json")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except Exception as exc:
        raise _graph_error(exc) from exc
    finally:
        service.close()