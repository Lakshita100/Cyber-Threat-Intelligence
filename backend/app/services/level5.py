"""Level 5 analyst-facing operational store.

Persists analyst workflow state that is *not* produced by the processing
pipeline: alerts (derived from findings, with analyst resolution status),
investigation cases, saved investigations, analyst notes, and generated
reports. Reads/writes only these Level 5 tables; the intelligence itself
continues to live in the ``findings`` table owned by persistence.

Schema creation is idempotent, mirroring ``PostgresWriter.init_schema``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import psycopg
import structlog

logger = structlog.get_logger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            BIGSERIAL PRIMARY KEY,
    finding_id    BIGINT NOT NULL,
    title         TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'high',
    reason        TEXT NOT NULL DEFAULT '',
    source_name   TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'NEW',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at   TIMESTAMPTZ,
    CONSTRAINT uq_alerts_finding UNIQUE (finding_id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status   ON alerts (status);
CREATE INDEX IF NOT EXISTS idx_alerts_created  ON alerts (created_at);

CREATE TABLE IF NOT EXISTS cases (
    id            BIGSERIAL PRIMARY KEY,
    title         TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'OPEN',
    analyst       TEXT NOT NULL DEFAULT 'analyst',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS case_items (
    id            BIGSERIAL PRIMARY KEY,
    case_id       BIGINT NOT NULL,
    item_type     TEXT NOT NULL,
    item_ref      TEXT NOT NULL,
    note          TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_case_items_case ON case_items (case_id);

CREATE TABLE IF NOT EXISTS investigations (
    id                 BIGSERIAL PRIMARY KEY,
    title              TEXT NOT NULL,
    ioc_type           TEXT,
    ioc_value          TEXT,
    finding_id         BIGINT,
    notes              TEXT NOT NULL DEFAULT '',
    analyst            TEXT NOT NULL DEFAULT 'analyst',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    status             VARCHAR(50) NOT NULL DEFAULT 'ACTIVE',
    first_seen         TIMESTAMPTZ,
    last_seen          TIMESTAMPTZ,
    overall_risk       INTEGER CHECK (overall_risk BETWEEN 0 AND 100),
    overall_confidence INTEGER CHECK (overall_confidence BETWEEN 0 AND 100)
);

CREATE TABLE IF NOT EXISTS notes (
    id            BIGSERIAL PRIMARY KEY,
    target_type   TEXT NOT NULL,
    target_id     TEXT NOT NULL,
    author        TEXT NOT NULL DEFAULT 'analyst',
    content       TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notes_target ON notes (target_type, target_id);

CREATE TABLE IF NOT EXISTS reports (
    id            BIGSERIAL PRIMARY KEY,
    report_type   TEXT NOT NULL,
    title         TEXT NOT NULL,
    period_start  TIMESTAMPTZ,
    period_end    TIMESTAMPTZ,
    content       JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reports_created ON reports (created_at);
"""


def _now() -> str:
    return datetime.now().astimezone().isoformat()


class Level5Store:
    """PostgreSQL store for analyst workflow state (Level 5 tables)."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def init_schema(self) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(_SCHEMA)
            conn.commit()

    # ------------------------------------------------------------------ #
    # Alerts
    # ------------------------------------------------------------------ #

    def sync_alerts_from_findings(self, findings: list[dict[str, Any]]) -> int:
        """Derive alerts from critical/high findings, creating only new ones.

        Returns the number of alerts created. An alert exists once per
        finding (unique on finding_id) so analyst resolution state survives
        re-syncs.
        """
        created = 0
        with psycopg.connect(self._dsn) as conn:
            for finding in findings:
                if str(finding.get("severity", "")).lower() not in ("critical", "high"):
                    continue
                finding_id = int(finding["id"])
                row = conn.execute(
                    "SELECT 1 FROM alerts WHERE finding_id = %s", (finding_id,)
                ).fetchone()
                if row:
                    continue
                title = f"{finding.get('indicator_type', 'ioc')}:{finding.get('indicator_value', '')}"
                conn.execute(
                    """
                    INSERT INTO alerts
                        (finding_id, title, indicator_type, indicator_value,
                         severity, reason, source_name)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        finding_id,
                        title,
                        finding.get("indicator_type", ""),
                        finding.get("indicator_value", ""),
                        finding.get("severity", "high"),
                        str(finding.get("reason") or ""),
                        finding.get("source_name", ""),
                    ),
                )
                created += 1
            conn.commit()
        return created

    def list_alerts(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = %s")
            params.append(severity)
        if status:
            clauses.append("status = %s")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            count = conn.execute(
                f"SELECT count(*) AS count FROM alerts {where}", params
            ).fetchone()
            rows = conn.execute(
                f"""
                SELECT id, finding_id, title, indicator_type, indicator_value,
                       severity, reason, source_name, status, created_at, resolved_at
                FROM alerts
                {where}
                ORDER BY created_at DESC, id DESC
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            ).fetchall()
        assert count is not None
        return {"count": int(count["count"]), "items": [dict(r) for r in rows]}

    def update_alert_status(self, alert_id: int, status: str) -> dict[str, Any] | None:
        resolved_at = _now() if status == "RESOLVED" else None
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            conn.execute(
                "UPDATE alerts SET status = %s, resolved_at = %s WHERE id = %s",
                (status, resolved_at, alert_id),
            )
            conn.commit()
            row = conn.execute(
                """
                SELECT id, finding_id, title, indicator_type, indicator_value,
                       severity, reason, source_name, status, created_at, resolved_at
                FROM alerts WHERE id = %s
                """,
                (alert_id,),
            ).fetchone()
        return dict(row) if row else None

    def unresolved_count(self) -> int:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            row = conn.execute(
                "SELECT count(*) AS count FROM alerts WHERE status = 'NEW'"
            ).fetchone()
            assert row is not None
        return int(row["count"])

    # ------------------------------------------------------------------ #
    # Cases
    # ------------------------------------------------------------------ #

    def create_case(
        self, title: str, description: str = "", analyst: str = "analyst"
    ) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            conn.execute(
                """
                INSERT INTO cases (title, description, analyst)
                VALUES (%s, %s, %s) RETURNING id
                """,
                (title, description, analyst),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM cases WHERE title = %s ORDER BY id DESC LIMIT 1",
                (title,),
            ).fetchone()
        assert row is not None
        return dict(row)

    def list_cases(self, *, status: str | None = None) -> list[dict[str, Any]]:
        where = "WHERE status = %s" if status else ""
        params = [status] if status else []
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            rows = conn.execute(
                f"""
                SELECT id, title, description, status, analyst, created_at,
                       updated_at, resolved_at
                FROM cases {where}
                ORDER BY updated_at DESC, id DESC
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def get_case(self, case_id: int) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            row = conn.execute(
                """
                SELECT id, title, description, status, analyst, created_at,
                       updated_at, resolved_at
                FROM cases WHERE id = %s
                """,
                (case_id,),
            ).fetchone()
            if not row:
                return None
            case = dict(row)
            items = conn.execute(
                """
                SELECT id, item_type, item_ref, note, created_at
                FROM case_items WHERE case_id = %s ORDER BY created_at
                """,
                (case_id,),
            ).fetchall()
        case["items"] = [dict(r) for r in items]
        return case

    def update_case_status(self, case_id: int, status: str) -> dict[str, Any] | None:
        resolved_at = _now() if status in ("RESOLVED", "CLOSED") else None
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            conn.execute(
                "UPDATE cases SET status = %s, resolved_at = %s, updated_at = %s WHERE id = %s",
                (status, resolved_at, _now(), case_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM cases WHERE id = %s", (case_id,)).fetchone()
        return dict(row) if row else None

    def add_case_item(self, case_id: int, item_type: str, item_ref: str, note: str = "") -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            exists = conn.execute("SELECT 1 FROM cases WHERE id = %s", (case_id,)).fetchone()
            if not exists:
                return None
            conn.execute(
                """
                INSERT INTO case_items (case_id, item_type, item_ref, note)
                VALUES (%s, %s, %s, %s) RETURNING id
                """,
                (case_id, item_type, item_ref, note),
            )
            conn.commit()
            row = conn.execute(
                """
                SELECT id, case_id, item_type, item_ref, note, created_at
                FROM case_items WHERE case_id = %s ORDER BY created_at DESC LIMIT 1
                """,
                (case_id,),
            ).fetchone()
        assert row is not None
        return dict(row)

    # ------------------------------------------------------------------ #
    # Investigations
    # ------------------------------------------------------------------ #

    def create_investigation(
        self,
        title: str,
        *,
        ioc_type: str | None = None,
        ioc_value: str | None = None,
        finding_id: int | None = None,
        notes: str = "",
        analyst: str = "analyst",
    ) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            conn.execute(
                """
                INSERT INTO investigations (title, ioc_type, ioc_value, finding_id, notes, analyst)
                VALUES (%s, %s, %s, %s, %s, %s) RETURNING id
                """,
                (title, ioc_type, ioc_value, finding_id, notes, analyst),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM investigations WHERE id = (SELECT max(id) FROM investigations)"
            ).fetchone()
        assert row is not None
        return dict(row)

    def list_investigations(self) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, title, ioc_type, ioc_value, finding_id, notes,
                       analyst, created_at, updated_at
                FROM investigations ORDER BY updated_at DESC, id DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_investigation(self, investigation_id: int) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE id = %s", (investigation_id,)
            ).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------ #
    # Notes
    # ------------------------------------------------------------------ #

    def add_note(self, target_type: str, target_id: str, content: str, author: str = "analyst") -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            conn.execute(
                """
                INSERT INTO notes (target_type, target_id, author, content)
                VALUES (%s, %s, %s, %s) RETURNING id
                """,
                (target_type, target_id, author, content),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM notes WHERE id = (SELECT max(id) FROM notes)"
            ).fetchone()
        assert row is not None
        return dict(row)

    def list_notes(self, target_type: str, target_id: str) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, target_type, target_id, author, content, created_at
                FROM notes WHERE target_type = %s AND target_id = %s
                ORDER BY created_at
                """,
                (target_type, target_id),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ #
    # Reports
    # ------------------------------------------------------------------ #

    def create_report(
        self,
        report_type: str,
        title: str,
        content: dict[str, Any],
        period_start: str | None = None,
        period_end: str | None = None,
    ) -> dict[str, Any]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            conn.execute(
                """
                INSERT INTO reports (report_type, title, period_start, period_end, content)
                VALUES (%s, %s, %s, %s, %s) RETURNING id
                """,
                (report_type, title, period_start, period_end, __import__("json").dumps(content)),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM reports WHERE id = (SELECT max(id) FROM reports)"
            ).fetchone()
        assert row is not None
        return _report_dict(row)

    def list_reports(self) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            rows = conn.execute(
                """
                SELECT id, report_type, title, period_start, period_end, created_at, content
                FROM reports ORDER BY created_at DESC, id DESC
                """
            ).fetchall()
        return [_report_dict(r) for r in rows]

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=psycopg.rows.dict_row) as conn:
            row = conn.execute(
                "SELECT * FROM reports WHERE id = %s", (report_id,)
            ).fetchone()
        return _report_dict(row) if row else None


def _report_dict(row: dict[str, Any]) -> dict[str, Any]:
    import json

    data = dict(row)
    if isinstance(data.get("content"), str):
        try:
            data["content"] = json.loads(data["content"])
        except json.JSONDecodeError:
            data["content"] = {}
    return data


__all__ = ["Level5Store"]
