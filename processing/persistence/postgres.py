"""PostgreSQL persistence for processed findings."""

import json
from datetime import datetime

import psycopg
import structlog

logger = structlog.get_logger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id            BIGSERIAL PRIMARY KEY,
    event_id      TEXT NOT NULL,
    source_name   TEXT NOT NULL,
    source_type   TEXT NOT NULL,
    source_url    TEXT,
    record_id     TEXT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    defanged      BOOLEAN NOT NULL DEFAULT TRUE,
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    enrichment    JSONB NOT NULL DEFAULT '{}',
    risk_score    DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    severity      TEXT NOT NULL DEFAULT 'low',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_findings_event_id    ON findings (event_id);
CREATE INDEX IF NOT EXISTS idx_findings_indicator   ON findings (indicator_type, indicator_value);
CREATE INDEX IF NOT EXISTS idx_findings_severity    ON findings (severity);
"""


class PostgresWriter:
    """Writes processed findings into PostgreSQL."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def init_schema(self) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(_SCHEMA)
            conn.commit()

    def write(self, processed: dict) -> int:
        event = processed["event"]
        source = event["source"] or {}
        record = event["record"] or {}
        now = datetime.now().astimezone()

        rows = []
        for finding in processed.get("findings", []):
            indicator = finding["indicator"]
            rows.append(
                (
                    event["event_id"],
                    source.get("name", ""),
                    source.get("type", ""),
                    source.get("url"),
                    record.get("record_id"),
                    indicator["type"],
                    indicator["value"],
                    indicator.get("defanged", True),
                    indicator.get("confidence", 0.0),
                    json.dumps(finding.get("enrichment", {})),
                    finding.get("risk_score", 0.0),
                    finding.get("severity", "low"),
                    now,
                )
            )

        if not rows:
            return 0

        with psycopg.connect(self._dsn) as conn:
            with conn.cursor() as cur:
                cur.executemany(
                    """
                    INSERT INTO findings (
                        event_id, source_name, source_type, source_url,
                        record_id, indicator_type, indicator_value, defanged,
                        confidence, enrichment, risk_score, severity, created_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    rows,
                )
            conn.commit()
        return len(rows)


__all__ = ["PostgresWriter"]