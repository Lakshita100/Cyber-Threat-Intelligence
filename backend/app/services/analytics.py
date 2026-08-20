"""Dashboard analytics: aggregates over persisted findings.

Every metric is computed from real persisted findings. No values are
invented. When a store is unavailable the dashboard surfaces an honest
empty/error state rather than placeholder numbers.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from psycopg.rows import dict_row

from app.services.iocs import expand_types

CRITICAL_SEVERITIES = ("critical", "high")
IP_TYPES = ("ipv4", "ipv6")
URL_TYPES = ("url", "uri", "link")


class DashboardAnalytics:
    """Read-only dashboard aggregates over the ``findings`` table."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def summary(self) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            total_row = conn.execute("SELECT count(*) AS c FROM findings").fetchone()
            critical_row = conn.execute(
                "SELECT count(*) AS c FROM findings WHERE severity = ANY(%s)", (list(CRITICAL_SEVERITIES),)
            ).fetchone()
            ioc_row = conn.execute(
                "SELECT count(DISTINCT (indicator_type, indicator_value)) AS c FROM findings"
            ).fetchone()
            ip_row = conn.execute(
                "SELECT count(*) AS c FROM findings WHERE indicator_type = ANY(%s)", (list(IP_TYPES),)
            ).fetchone()
            url_row = conn.execute(
                "SELECT count(*) AS c FROM findings WHERE indicator_type = ANY(%s)", (list(URL_TYPES),)
            ).fetchone()
            event_row = conn.execute("SELECT count(DISTINCT event_id) AS c FROM findings").fetchone()
            risk_row = conn.execute(
                "SELECT max(risk_score) AS max_risk, avg(risk_score) AS avg_risk FROM findings"
            ).fetchone()
            freshness_row = conn.execute(
                "SELECT max(created_at) AS last_updated FROM findings"
            ).fetchone()
            assert total_row is not None
            assert critical_row is not None
            assert ioc_row is not None
            assert ip_row is not None
            assert url_row is not None
            assert event_row is not None
            assert risk_row is not None
            assert freshness_row is not None

        total = int(total_row["c"])
        last_updated = freshness_row["last_updated"]
        return {
            "total_findings": total,
            "critical_threats": int(critical_row["c"]),
            "active_iocs": int(ioc_row["c"]),
            "malicious_ips": int(ip_row["c"]),
            "suspicious_urls": int(url_row["c"]),
            "threat_reports": int(event_row["c"]),
            "ai_risk_score": _risk_to_percent(risk_row["max_risk"]),
            "ai_risk_score_max": _risk_to_percent(risk_row["max_risk"]),
            "ai_risk_score_avg": _risk_to_percent(risk_row["avg_risk"]),
            "last_updated": last_updated.isoformat() if last_updated else None,
        }

    def window_rows(self, hours: int) -> list[dict[str, Any]]:
        """Every finding created within the last ``hours``.

        Used by the AI insights layer so its aggregates cover the full
        window instead of a capped sample.
        """
        since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, source_name, source_type, indicator_type,
                       indicator_value, confidence, enrichment, risk_score,
                       severity, created_at
                FROM findings
                WHERE created_at >= %s
                ORDER BY created_at ASC
                """,
                (since,),
            ).fetchall()
        return [_row(r) for r in rows]

    def trends(self, hours: int = 24) -> list[dict[str, Any]]:
        """Time-series buckets (hourly for <= 48h, daily otherwise)."""
        if hours <= 0:
            hours = 24
        since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        step = "hour" if hours <= 48 else "day"
        bucket = f"date_trunc('{step}', created_at)"
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                f"""
                SELECT {bucket} AS bucket,
                       count(*) AS count,
                       count(*) FILTER (WHERE severity = 'critical') AS critical,
                       count(*) FILTER (WHERE severity = 'high') AS high,
                       count(*) FILTER (WHERE severity = 'medium') AS medium,
                       count(*) FILTER (WHERE severity = 'low') AS low
                FROM findings
                WHERE created_at >= %s
                GROUP BY bucket
                ORDER BY bucket
                """,
                (since,),
            ).fetchall()
        return [
            {
                "time": (r["bucket"].isoformat() if r["bucket"] else None),
                "count": int(r["count"]),
                "critical": int(r["critical"]),
                "high": int(r["high"]),
                "medium": int(r["medium"]),
                "low": int(r["low"]),
            }
            for r in rows
        ]

    def distribution(self) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            by_type = conn.execute(
                "SELECT indicator_type AS key, count(*) AS count FROM findings GROUP BY indicator_type ORDER BY count DESC"
            ).fetchall()
            by_severity = conn.execute(
                "SELECT severity AS key, count(*) AS count FROM findings GROUP BY severity ORDER BY count DESC"
            ).fetchall()
            total_row = conn.execute("SELECT count(*) AS c FROM findings").fetchone()
            assert total_row is not None
        return {
            "total": int(total_row["c"]),
            "by_type": [{**r, "count": int(r["count"])} for r in by_type],
            "by_severity": [{**r, "count": int(r["count"])} for r in by_severity],
        }

    def recent(self, limit: int = 10) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, event_id, source_name, source_type, indicator_type,
                       indicator_value, severity, confidence, risk_score, created_at
                FROM findings
                ORDER BY created_at DESC, id DESC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        return [_row(r) for r in rows]

    def top_iocs(
        self,
        limit: int = 10,
        indicator_type: str | None = None,
        hours: int = 24,
    ) -> dict[str, Any]:
        """Top indicators observed in the last ``hours`` window.

        Applies an optional analyst-facing type filter (``ip``, ``hash``,
        ``domain``, ...) expanded to storage-level indicator types. Each
        returned row aggregates one distinct indicator and carries its real
        provenance: most-recent source plus the full set of sources. The
        response includes the total distinct-indicator count for the window so
        the dashboard can render "Showing top N of M".
        """
        clauses: list[str] = []
        params: list[Any] = []
        if hours and hours > 0:
            since = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
            clauses.append("created_at >= %s")
            params.append(since)
        types = expand_types(indicator_type) if indicator_type else None
        if types:
            clauses.append("indicator_type = ANY(%s)")
            params.append(list(types))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            total_row = conn.execute(
                f"""
                SELECT count(DISTINCT (indicator_type, indicator_value)) AS total
                FROM findings
                {where}
                """,
                params,
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT indicator_type, indicator_value,
                       count(*) AS occurrences,
                       max(risk_score) AS max_risk,
                       max(severity) AS severity,
                       max(created_at) AS last_seen,
                       (array_agg(source_name ORDER BY created_at DESC))[1] AS source_name,
                       array_agg(DISTINCT source_name) AS sources
                FROM findings
                {where}
                GROUP BY indicator_type, indicator_value
                ORDER BY max(risk_score) DESC, count(*) DESC
                LIMIT %s
                """,
                (*params, limit),
            ).fetchall()
            assert total_row is not None

        return {
            "items": [
                {
                    "indicator_type": r["indicator_type"],
                    "indicator_value": r["indicator_value"],
                    "occurrences": int(r["occurrences"]),
                    "max_risk": _risk_to_percent(r["max_risk"]),
                    "severity": r["severity"],
                    "last_seen": r["last_seen"].isoformat() if r["last_seen"] else None,
                    "source_name": r["source_name"],
                    "sources": list(r["sources"] or []),
                }
                for r in rows
            ],
            "total": int(total_row["total"]),
            "limit": limit,
            "window": f"{hours}h" if hours else "all",
        }


def _risk_to_percent(value: Any) -> int | None:
    if value is None:
        return None
    return round(float(value) * 100)


def _row(row: dict[str, Any]) -> dict[str, Any]:
    data = dict(row)
    if isinstance(data.get("created_at"), datetime):
        data["created_at"] = data["created_at"].isoformat()
    return data


__all__ = ["DashboardAnalytics"]
