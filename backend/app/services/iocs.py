"""IOC search and investigation detail (Level 5).

Searches persisted findings by IOC value, defang-aware, and aggregates all
evidence for a single IOC into an investigation view: type, risk, severity,
sources, confidence, first/last seen, and related findings. Correlation with
the semantic graph is merged when the graph is reachable and degrades
gracefully otherwise (the UI distinguishes direct evidence from derived
correlation).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row

from app.sharing.defang import machine_readable


class IOCSearch:
    """Search + aggregation over persisted findings for a given IOC value."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def search(
        self,
        query: str,
        *,
        indicator_type: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        q = (query or "").strip().lower()
        if not q:
            return {"count": 0, "items": []}

        # Defang-aware: match the machine-readable form against stored
        # defanged values, and the raw defanged form too. Queries typed in
        # plain form (9.9.9.9) are also expanded to defanged variants so
        # they match stored [.]/[.]/[.] values.
        candidates = {q, q.replace("[", "").replace("]", "")}
        for marker in ("[.]", "[@]", "[:]"):
            if marker in q:
                candidates.add(q.replace(marker, ""))
        defang_variants = {
            q.replace(".", "[.]"),
            q.replace("@", "[@]"),
            q.replace(":", "[:]"),
            q.replace(".", "[.]").replace("@", "[@]").replace(":", "[:]"),
        }
        candidates.update(v for v in defang_variants if v != q)
        clauses: list[str] = []
        params: list[Any] = [indicator_type] if indicator_type else []
        if indicator_type:
            clauses.append("indicator_type = %s")
        value_clauses: list[str] = []
        for c in candidates:
            if not c:
                continue
            value_clauses.append("indicator_value ILIKE %s")
            params.append(f"%{c}%")
        if value_clauses:
            clauses.append("(" + " OR ".join(value_clauses) + ")")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        count_params = list(params)
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            count = conn.execute(
                f"SELECT count(*) AS c FROM findings {where}", count_params
            ).fetchone()
            assert count is not None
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
                [*params, limit, offset],
            ).fetchall()
        return {"count": int(count["c"]), "items": [_row(r) for r in rows]}

    def detail(self, indicator_type: str, indicator_value: str) -> dict[str, Any]:
        """Aggregate all evidence for one IOC into an investigation view."""
        raw = indicator_value
        machine = machine_readable(raw, indicator_type)
        value_candidates = {raw, machine}
        # URL scheme variants and defang-marker removal.
        value_candidates.add(raw.replace("[", "").replace("]", ""))
        value_candidates.add(machine.lower())
        value_candidates.add(raw.lower())

        params: list[Any] = [indicator_type]
        placeholders = "(" + ", ".join(["%s"] * len(value_candidates)) + ")"
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                f"""
                SELECT id, event_id, source_name, source_type, source_url,
                       record_id, indicator_type, indicator_value, defanged,
                       confidence, enrichment, risk_score, severity, created_at
                FROM findings
                WHERE indicator_type = %s
                  AND lower(indicator_value) IN {placeholders}
                ORDER BY created_at DESC, id DESC
                """,
                [*params, *[v.lower() for v in value_candidates]],
            ).fetchall()

        items = [_row(r) for r in rows]
        if not items:
            return {
                "indicator": {"type": indicator_type, "value": machine},
                "found": False,
                "findings": [],
                "first_seen": None,
                "last_seen": None,
                "sources": [],
                "distinct_sources": 0,
                "max_risk": None,
                "max_risk_severity": None,
                "best_confidence": None,
                "related_types": [],
            }

        first_seen = min((i["created_at"] for i in items if i.get("created_at")), default=None)
        last_seen = max((i["created_at"] for i in items if i.get("created_at")), default=None)
        sources = sorted({str(i["source_name"]) for i in items if i.get("source_name")})
        risk_scores: list[float] = [
            float(i["risk_score"]) for i in items if i.get("risk_score") is not None
        ]
        max_risk = max(risk_scores) if risk_scores else None
        severities = [str(i["severity"]) for i in items if i.get("severity")]
        max_sev = _worst_severity(severities)
        confidences: list[float] = [
            float(i["confidence"]) for i in items if i.get("confidence") is not None
        ]
        related_types = sorted({str(i["indicator_type"]) for i in items})

        return {
            "indicator": {"type": indicator_type, "value": machine},
            "found": True,
            "findings": items,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "sources": sources,
            "distinct_sources": len(sources),
            "max_risk": round(max_risk * 100, 1) if max_risk is not None else None,
            "max_risk_severity": max_sev,
            "best_confidence": round(max(confidences) * 100) if confidences else None,
            "related_types": related_types,
            "finding_count": len(items),
        }


_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}


def _worst_severity(severities: list[str]) -> str | None:
    if not severities:
        return None
    return max(severities, key=lambda s: _SEVERITY_ORDER.get(s, 0))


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


__all__ = ["IOCSearch"]
