"""Read access to persisted findings in PostgreSQL."""

from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row


class FindingsRepository:
    """Query-only access to the ``findings`` table.

    Written by the persistence stage; this repository only reads, so the
    API layer can never mutate stored intelligence.
    """

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def list(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        indicator_type: str | None = None,
        source_name: str | None = None,
        event_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = %s")
            params.append(severity)
        if indicator_type:
            clauses.append("indicator_type = %s")
            params.append(indicator_type)
        if source_name:
            clauses.append("source_name = %s")
            params.append(source_name)
        if event_id:
            clauses.append("event_id = %s")
            params.append(event_id)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        params.append(offset)

        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                f"""
                SELECT id, event_id, source_name, source_type, source_url,
                       record_id, indicator_type, indicator_value, defanged,
                       confidence, enrichment, risk_score, severity, created_at
                FROM findings
                {where}
                ORDER BY created_at DESC, id DESC
                LIMIT %s OFFSET %s
                """,
                params,
            ).fetchall()

        return [_row_to_dict(r) for r in rows]

    def count(
        self,
        *,
        severity: str | None = None,
        indicator_type: str | None = None,
        source_name: str | None = None,
        event_id: str | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[Any] = []
        for key, value in (
            ("severity", severity),
            ("indicator_type", indicator_type),
            ("source_name", source_name),
            ("event_id", event_id),
        ):
            if value:
                clauses.append(f"{key} = %s")
                params.append(value)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                f"SELECT count(*) AS count FROM findings {where}", params
            ).fetchone()
            assert row is not None
        return int(row["count"])

    def get(self, finding_id: int) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                """
                SELECT id, event_id, source_name, source_type, source_url,
                       record_id, indicator_type, indicator_value, defanged,
                       confidence, enrichment, risk_score, severity, created_at
                FROM findings
                WHERE id = %s
                """,
                (finding_id,),
            ).fetchone()
        return _row_to_dict(row) if row else None

    def summary(self) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            total_row = conn.execute("SELECT count(*) AS total FROM findings").fetchone()
            assert total_row is not None
            total = total_row["total"]
            by_severity = conn.execute(
                "SELECT severity, count(*) AS count FROM findings GROUP BY severity"
            ).fetchall()
            by_type = conn.execute(
                "SELECT indicator_type, count(*) AS count FROM findings GROUP BY indicator_type"
            ).fetchall()
            top_cvss = conn.execute(
                """
                SELECT indicator_value, risk_score, severity, created_at
                FROM findings
                WHERE indicator_type = 'cve'
                ORDER BY risk_score DESC, created_at DESC
                LIMIT 10
                """
            ).fetchall()
        return {
            "total": total,
            "by_severity": {r["severity"]: r["count"] for r in by_severity},
            "by_type": {r["indicator_type"]: r["count"] for r in by_type},
            "top_cvss": [_row_to_dict(r) for r in top_cvss],
        }


def _row_to_dict(row: Any) -> dict[str, Any]:
    d = dict(row)
    if isinstance(d.get("enrichment"), str):
        import json

        d["enrichment"] = json.loads(d["enrichment"])
    if isinstance(d.get("created_at"), datetime):
        d["created_at"] = d["created_at"].isoformat()
    return d


__all__ = ["FindingsRepository"]