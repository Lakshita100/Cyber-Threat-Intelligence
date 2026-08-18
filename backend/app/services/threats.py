"""Threat feed service: findings presented as a curated intelligence feed.

Each threat item groups the findings of a single collection event, exposing
the record title/description when available plus every extracted IOC with its
severity, confidence and risk. Only real persisted data is used.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row


class ThreatFeed:
    """Read the persisted findings as grouped threat-feed items."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def list(
        self,
        *,
        severity: str | None = None,
        indicator_type: str | None = None,
        source_name: str | None = None,
        source_type: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("f.severity = %s")
            params.append(severity)
        if indicator_type:
            clauses.append("f.indicator_type = %s")
            params.append(indicator_type)
        if source_name:
            clauses.append("f.source_name = %s")
            params.append(source_name)
        if source_type:
            clauses.append("f.source_type = %s")
            params.append(source_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            events = conn.execute(
                f"""
                SELECT f.event_id,
                       f.source_name, f.source_type, f.source_url, f.record_id,
                       max(f.created_at) AS created_at,
                       max(f.severity) AS severity
                FROM findings f
                {where}
                GROUP BY f.event_id, f.source_name, f.source_type, f.source_url, f.record_id
                ORDER BY max(f.created_at) DESC, f.event_id
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            ).fetchall()
            count = conn.execute(
                f"""
                SELECT count(DISTINCT (f.event_id, f.source_name))
                FROM findings f {where}
                """,
                params,
            ).fetchone()
            assert count is not None
            total = int(count["count"])

            items: list[dict[str, Any]] = []
            for event in events:
                findings = conn.execute(
                    """
                    SELECT id, event_id, source_name, source_type, source_url,
                           record_id, indicator_type, indicator_value, defanged,
                           confidence, enrichment, risk_score, severity, created_at
                    FROM findings
                    WHERE event_id = %s AND source_name = %s
                    ORDER BY created_at DESC, id DESC
                    """,
                    (event["event_id"], event["source_name"]),
                ).fetchall()
                record = _record_title(conn, event["event_id"], event["source_name"])
                items.append(
                    {
                        "event_id": event["event_id"],
                        "source_name": event["source_name"],
                        "source_type": event["source_type"],
                        "source_url": event["source_url"],
                        "record_id": event["record_id"],
                        "title": record.get("title") or _default_title(event),
                        "description": record.get("description") or "",
                        "severity": _worst_severity([str(f["severity"]) for f in findings]),
                        "created_at": _iso(event["created_at"]),
                        "indicator_count": len(findings),
                        "indicators": [_row(f) for f in findings],
                    }
                )

        return {"count": total, "items": items}

    def get(self, event_id: str, source_name: str) -> dict[str, Any] | None:
        clauses = "event_id = %s"
        params: list[Any] = [event_id]
        if source_name:
            clauses += " AND source_name = %s"
            params.append(source_name)
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            findings = conn.execute(
                f"""
                SELECT id, event_id, source_name, source_type, source_url,
                       record_id, indicator_type, indicator_value, defanged,
                       confidence, enrichment, risk_score, severity, created_at
                FROM findings
                WHERE {clauses}
                ORDER BY created_at DESC, id DESC
                """,
                params,
            ).fetchall()
            if not findings:
                return None
            event = findings[0]
            record = _record_title(conn, event_id, event["source_name"])
        rows = [_row(f) for f in findings]
        return {
            "event_id": event_id,
            "source_name": event["source_name"],
            "source_type": event["source_type"],
            "source_url": event["source_url"],
            "record_id": event["record_id"],
            "title": record.get("title") or f"Threat event {event_id}",
            "description": record.get("description") or "",
            "severity": _worst_severity([str(f["severity"]) for f in findings]),
            "created_at": _iso(event["created_at"]),
            "indicator_count": len(rows),
            "indicators": rows,
        }


def _record_title(conn, event_id: str, source_name: str) -> dict[str, Any]:
    """Best-effort title/description from an event record stored in enrichment."""
    row = conn.execute(
        """
        SELECT enrichment
        FROM findings
        WHERE event_id = %s AND source_name = %s
        LIMIT 1
        """,
        (event_id, source_name),
    ).fetchone()
    if not row:
        return {}
    enrichment = row["enrichment"]
    if isinstance(enrichment, str):
        import json

        try:
            enrichment = json.loads(enrichment)
        except json.JSONDecodeError:
            enrichment = {}
    if not isinstance(enrichment, dict):
        return {}
    title = enrichment.get("title") or enrichment.get("record_title")
    description = enrichment.get("description") or enrichment.get("record_description")
    return {"title": str(title) if title else "", "description": str(description) if description else ""}


_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}


def _worst_severity(severities: list[str]) -> str:
    if not severities:
        return "low"
    return max(severities, key=lambda s: _SEVERITY_ORDER.get(s, 0))


def _default_title(event: dict[str, Any]) -> str:
    return f"Threat event {event['event_id']}"


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _row(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    if isinstance(data.get("created_at"), datetime):
        data["created_at"] = data["created_at"].isoformat()
    if isinstance(data.get("enrichment"), str):
        import json

        try:
            data["enrichment"] = json.loads(data["enrichment"])
        except json.JSONDecodeError:
            data["enrichment"] = {}
    return data


__all__ = ["ThreatFeed"]
