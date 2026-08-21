"""Level 5 threat feed API.

Provides the standard paginated threat-event list and a combined
``/threats/feed`` endpoint that bundles correlated threat stories,
raw threat events, and aggregate statistics into a single response
so the Threat Feed page can render everything in one request.

When the PostgreSQL investigations table is empty or incomplete,
the endpoint falls back to graph-derived stories computed from
Neo4j connected components.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
from fastapi import APIRouter, HTTPException, Query
from psycopg.rows import dict_row

from app.core.config import settings
from app.services.threat_story import ThreatStoryService
from app.services.threats import ThreatFeed

router = APIRouter(prefix="/threats", tags=["threats"])


def _feed() -> ThreatFeed:
    return ThreatFeed(settings.postgres_url)


def _story_service() -> ThreatStoryService:
    return ThreatStoryService(
        settings.postgres_url,
        neo4j_uri=settings.neo4j_uri,
        neo4j_auth=(settings.neo4j_username, settings.neo4j_password),
    )


def _graph_stories() -> list[dict[str, Any]]:
    """Derive threat stories from Neo4j graph clusters."""
    try:
        from app.services.graph_correlation import GraphCorrelationService
        svc = GraphCorrelationService(
            neo4j_uri=settings.neo4j_uri,
            neo4j_auth=(settings.neo4j_username, settings.neo4j_password),
        )
        try:
            return svc.derive_stories(limit=50)
        finally:
            svc.close()
    except Exception:  # noqa: BLE001
        return []


@router.get("")
def list_threats(
    severity: str | None = None,
    indicator_type: str | None = None,
    source_name: str | None = None,
    source_type: str | None = None,
    limit: int = Query(20, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict:
    return _feed().list(
        severity=severity,
        indicator_type=indicator_type,
        source_name=source_name,
        source_type=source_type,
        limit=limit,
        offset=offset,
    )


@router.get("/feed")
def get_threat_feed(
    severity: str | None = None,
    source_type: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    story_limit: int = Query(20, ge=0, le=100),
) -> dict:
    """Combined endpoint: stories + raw events + statistics.

    Returns everything the Threat Feed page needs in a single request:
    - ``stories``: correlated threat stories (sorted by risk DESC)
    - ``events``: raw grouped threat events
    - ``statistics``: counts of events, stories, critical/high findings, last updated

    Story source priority:
    1. PostgreSQL investigations table (if populated)
    2. Neo4j graph-derived clusters (fallback)
    """
    feed = _feed()

    # Raw events
    event_page = feed.list(
        severity=severity,
        source_type=source_type,
        limit=limit,
        offset=offset,
    )

    # Try PostgreSQL investigations first
    stories: list[dict[str, Any]] = []
    story_source = "postgresql"
    try:
        story_svc = _story_service()
        pg_stories = story_svc.list_investigations(limit=story_limit, status="ACTIVE")
        if pg_stories.get("items"):
            stories = pg_stories["items"]
    except Exception:  # noqa: BLE001
        pass

    # Fall back to graph-derived stories if PG is empty
    if not stories:
        story_source = "neo4j"
        stories = _graph_stories()[:story_limit]

    # Statistics
    stats = _compute_statistics()
    stats["total_stories"] = len(stories)
    stats["story_source"] = story_source

    return {
        "stories": {
            "count": len(stories),
            "items": stories,
        },
        "events": event_page,
        "statistics": stats,
    }


def _compute_statistics() -> dict[str, Any]:
    """Aggregate statistics for the threat feed header."""
    try:
        with psycopg.connect(settings.postgres_url, row_factory=dict_row) as conn:
            # Total threat events (distinct event_id + source_name pairs)
            total_row = conn.execute(
                "SELECT count(DISTINCT (event_id, source_name)) AS cnt FROM findings"
            ).fetchone()
            total_events = int(total_row["cnt"]) if total_row else 0

            # Critical/high finding counts
            severity_row = conn.execute(
                """
                SELECT count(*) AS cnt FROM findings
                WHERE severity IN ('critical', 'high')
                """
            ).fetchone()
            critical_high = int(severity_row["cnt"]) if severity_row else 0

            # Last updated timestamp
            last_row = conn.execute(
                "SELECT max(created_at) AS last_updated FROM findings"
            ).fetchone()
            last_updated = None
            if last_row and last_row["last_updated"]:
                val = last_row["last_updated"]
                last_updated = val.isoformat() if isinstance(val, datetime) else str(val)

            return {
                "total_events": total_events,
                "critical_high_count": critical_high,
                "last_updated": last_updated,
            }
    except Exception:  # noqa: BLE001
        return {
            "total_events": 0,
            "critical_high_count": 0,
            "last_updated": None,
        }


@router.get("/{event_id}")
def get_threat(event_id: str, source_name: str | None = None) -> dict:
    item = _feed().get(event_id, source_name or "")
    if item is None:
        raise HTTPException(status_code=404, detail="threat event not found")
    return item
