"""PostgreSQL-backed source registry.

A schema-versioned repository that persists sources, their historical
addresses, collected documents, crawl observations and migration candidates.
The registry is the single persistence seam of the subsystem; all consumers
depend on its public interface, never on a storage engine directly.

PostgreSQL replaces the previous container-local SQLite file so the Celery
worker and the FastAPI process share one durable, coherent registry.
Schema is created idempotently via ``init_schema``, matching the existing
``processing.persistence.PostgresWriter`` convention (the project has no
Alembic/migration framework; DDL is versioned and additive only).
"""

from datetime import UTC, datetime

import psycopg
from psycopg.rows import dict_row

from ..errors import RegistryError
from ..models.registry import SourceRecord, SourceStatus

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    source_id           TEXT PRIMARY KEY,
    source_type         TEXT NOT NULL DEFAULT 'unknown',
    current_url         TEXT NOT NULL,
    normalized_url      TEXT NOT NULL DEFAULT '',
    onion_address       TEXT NOT NULL DEFAULT '',
    parser_type         TEXT NOT NULL DEFAULT 'generic_paste',
    status              TEXT NOT NULL,
    discovery_method    TEXT NOT NULL DEFAULT '',
    confidence          DOUBLE PRECISION NOT NULL DEFAULT 0,
    first_seen          TIMESTAMPTZ NOT NULL,
    last_seen           TIMESTAMPTZ,
    last_success        TIMESTAMPTZ,
    last_failure        TIMESTAMPTZ,
    failure_count       INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT NOT NULL DEFAULT '',
    content_fingerprint TEXT NOT NULL DEFAULT '',
    source_fingerprint  TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS source_addresses (
    address_id   SERIAL PRIMARY KEY,
    source_id    TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    status       TEXT NOT NULL,
    first_seen   TIMESTAMPTZ NOT NULL,
    last_seen    TIMESTAMPTZ,
    retired_at   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS documents (
    document_id   TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    source_url    TEXT NOT NULL,
    collected_at  TIMESTAMPTZ NOT NULL,
    published_at  TIMESTAMPTZ,
    title         TEXT NOT NULL DEFAULT '',
    author        TEXT NOT NULL DEFAULT '',
    content_hash  TEXT NOT NULL,
    parser_type   TEXT NOT NULL DEFAULT 'generic_paste'
);

CREATE TABLE IF NOT EXISTS crawl_observations (
    observation_id  SERIAL PRIMARY KEY,
    source_id       TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    crawled_at      TIMESTAMPTZ NOT NULL,
    success         INTEGER NOT NULL,
    status_code     INTEGER,
    latency_ms      INTEGER,
    content_hash    TEXT NOT NULL DEFAULT '',
    parser_type     TEXT NOT NULL DEFAULT 'generic_paste',
    error_category  TEXT NOT NULL DEFAULT '',
    error_message   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS migration_candidates (
    candidate_id    SERIAL PRIMARY KEY,
    old_source_id   TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    new_source_id   TEXT,
    new_url         TEXT NOT NULL,
    status          TEXT NOT NULL,
    confidence      DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence        TEXT NOT NULL DEFAULT '',
    detected_at     TIMESTAMPTZ NOT NULL,
    resolved_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_sources_addresses_source
    ON source_addresses(source_id);
CREATE INDEX IF NOT EXISTS idx_sources_documents_source
    ON documents(source_id);
CREATE INDEX IF NOT EXISTS idx_sources_observations_source
    ON crawl_observations(source_id, crawled_at);
"""

#: Columns of migration_candidates that update_migration_candidate may set.
#: Kept as an explicit allowlist so no caller-supplied key is ever
#: interpolated into SQL.
_MIGRATION_CANDIDATE_FIELDS = frozenset(
    {"status", "confidence", "evidence", "resolved_at", "new_source_id"}
)


def init_schema(dsn: str) -> None:
    """Create the registry tables idempotently (safe to call on every start)."""
    with psycopg.connect(dsn) as conn:
        conn.execute(_SCHEMA)
        conn.commit()


class SourceRegistry:
    """Persistent store for source lifecycle data."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        init_schema(dsn)

    # ---------------- sources ----------------

    def upsert_source(self, source: SourceRecord) -> SourceRecord:
        now = datetime.now(UTC)
        existing = self.get_source(source.source_id)
        if existing:
            updated = source.model_copy(update={"updated_at": now})
            with psycopg.connect(self._dsn) as conn:
                conn.execute(
                    """
                    UPDATE sources SET
                        source_type=%s, current_url=%s, normalized_url=%s,
                        onion_address=%s, parser_type=%s, status=%s,
                        discovery_method=%s, confidence=%s, last_seen=%s,
                        last_success=%s, last_failure=%s, failure_count=%s,
                        consecutive_failures=%s, last_error=%s,
                        content_fingerprint=%s, source_fingerprint=%s, updated_at=%s
                    WHERE source_id=%s
                    """,
                    (
                        updated.source_type.value,
                        updated.current_url,
                        updated.normalized_url,
                        updated.onion_address,
                        updated.parser_type,
                        updated.status.value,
                        updated.discovery_method,
                        updated.confidence,
                        updated.last_seen,
                        updated.last_success,
                        updated.last_failure,
                        updated.failure_count,
                        updated.consecutive_failures,
                        updated.last_error,
                        updated.content_fingerprint,
                        updated.source_fingerprint,
                        updated.updated_at,
                        updated.source_id,
                    ),
                )
                conn.commit()
        else:
            with psycopg.connect(self._dsn) as conn:
                conn.execute(
                    """
                    INSERT INTO sources (
                        source_id, source_type, current_url, normalized_url,
                        onion_address, parser_type, status, discovery_method,
                        confidence, first_seen, last_seen, last_success,
                        last_failure, failure_count, consecutive_failures,
                        last_error, content_fingerprint, source_fingerprint,
                        created_at, updated_at
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (
                        source.source_id,
                        source.source_type.value,
                        source.current_url,
                        source.normalized_url,
                        source.onion_address,
                        source.parser_type,
                        source.status.value,
                        source.discovery_method,
                        source.confidence,
                        source.first_seen,
                        source.last_seen,
                        source.last_success,
                        source.last_failure,
                        source.failure_count,
                        source.consecutive_failures,
                        source.last_error,
                        source.content_fingerprint,
                        source.source_fingerprint,
                        source.created_at,
                        source.updated_at,
                    ),
                )
                conn.commit()
        return self.get_source(source.source_id) or source

    def get_source(self, source_id: str) -> SourceRecord | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                "SELECT * FROM sources WHERE source_id=%s", (source_id,)
            ).fetchone()
        return self._row_to_source(row) if row else None

    def list_sources(self, status: SourceStatus | None = None) -> list[SourceRecord]:
        if status:
            with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
                rows = conn.execute(
                    "SELECT * FROM sources WHERE status=%s ORDER BY first_seen",
                    (status.value,),
                ).fetchall()
        else:
            with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
                rows = conn.execute(
                    "SELECT * FROM sources ORDER BY first_seen"
                ).fetchall()
        return [self._row_to_source(row) for row in rows]

    def sources_by_status(self) -> dict[SourceStatus, list[SourceRecord]]:
        result: dict[SourceStatus, list[SourceRecord]] = {}
        for source in self.list_sources():
            result.setdefault(source.status, []).append(source)
        return result

    def delete_source(self, source_id: str) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute("DELETE FROM sources WHERE source_id=%s", (source_id,))
            conn.commit()

    def update_source_status(
        self, source_id: str, status: SourceStatus, **fields: object
    ) -> SourceRecord | None:
        source = self.get_source(source_id)
        if not source:
            raise RegistryError(f"source not found: {source_id}")
        updated = source.model_copy(update={"status": status, **fields})
        return self.upsert_source(updated)

    # ---------------- addresses ----------------

    def add_address(self, source_id: str, url: str, status: str = "current") -> None:
        now = datetime.now(UTC)
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                """
                INSERT INTO source_addresses (source_id, url, status, first_seen, last_seen)
                VALUES (%s,%s,%s,%s,%s)
                """,
                (source_id, url, status, now, now),
            )
            conn.commit()

    def list_addresses(self, source_id: str) -> list[dict]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                "SELECT * FROM source_addresses WHERE source_id=%s ORDER BY first_seen",
                (source_id,),
            ).fetchall()
        return [_as_iso_dict(row) for row in rows]

    # ---------------- documents ----------------

    def record_document(
        self,
        document_id: str,
        source_id: str,
        source_url: str,
        collected_at: datetime,
        content_hash: str,
        title: str = "",
        author: str = "",
        parser_type: str = "generic_paste",
        published_at: datetime | None = None,
    ) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                """
                INSERT INTO documents (
                    document_id, source_id, source_url, collected_at, published_at,
                    title, author, content_hash, parser_type
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    document_id,
                    source_id,
                    source_url,
                    collected_at,
                    published_at,
                    title,
                    author,
                    content_hash,
                    parser_type,
                ),
            )
            conn.commit()

    def has_document(self, content_hash: str) -> bool:
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT 1 AS found FROM documents WHERE content_hash=%s LIMIT 1",
                (content_hash,),
            ).fetchone()
        return row is not None

    def last_document(self, source_id: str) -> dict | None:
        """Most recently collected document for a source."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                """
                SELECT * FROM documents
                WHERE source_id=%s ORDER BY collected_at DESC LIMIT 1
                """,
                (source_id,),
            ).fetchone()
        return _as_iso_dict(row) if row else None

    # ---------------- observations ----------------

    def record_observation(
        self,
        source_id: str,
        success: bool,
        crawled_at: datetime | None = None,
        status_code: int | None = None,
        latency_ms: int | None = None,
        content_hash: str = "",
        parser_type: str = "generic_paste",
        error_category: str = "",
        error_message: str = "",
    ) -> None:
        crawled_at = crawled_at or datetime.now(UTC)
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                """
                INSERT INTO crawl_observations (
                    source_id, crawled_at, success, status_code, latency_ms,
                    content_hash, parser_type, error_category, error_message
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    source_id,
                    crawled_at,
                    1 if success else 0,
                    status_code,
                    latency_ms,
                    content_hash,
                    parser_type,
                    error_category,
                    error_message,
                ),
            )
            conn.commit()

    def recent_observations(self, source_id: str, limit: int = 20) -> list[dict]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                """
                SELECT * FROM crawl_observations
                WHERE source_id=%s ORDER BY crawled_at DESC LIMIT %s
                """,
                (source_id, limit),
            ).fetchall()
        return [_as_iso_dict(row) for row in rows]

    # ---------------- migrations ----------------

    def add_migration_candidate(
        self,
        old_source_id: str,
        new_url: str,
        confidence: float,
        evidence: str,
        new_source_id: str | None = None,
    ) -> int:
        now = datetime.now(UTC)
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                """
                INSERT INTO migration_candidates (
                    old_source_id, new_source_id, new_url, status, confidence,
                    evidence, detected_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s)
                RETURNING candidate_id
                """,
                (
                    old_source_id,
                    new_source_id,
                    new_url,
                    "PENDING",
                    confidence,
                    evidence,
                    now,
                ),
            ).fetchone()
            conn.commit()
        return int(row["candidate_id"]) if row else 0

    def migration_candidates(self, status: str | None = None) -> list[dict]:
        if status:
            with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
                rows = conn.execute(
                    "SELECT * FROM migration_candidates WHERE status=%s ORDER BY detected_at",
                    (status,),
                ).fetchall()
        else:
            with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
                rows = conn.execute(
                    "SELECT * FROM migration_candidates ORDER BY detected_at"
                ).fetchall()
        return [_as_iso_dict(row) for row in rows]

    def update_migration_candidate(
        self, candidate_id: int, **fields: object
    ) -> None:
        unexpected = set(fields) - _MIGRATION_CANDIDATE_FIELDS
        if unexpected:
            raise RegistryError(
                f"unsupported migration candidate field(s): {sorted(unexpected)}"
            )
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                "SELECT * FROM migration_candidates WHERE candidate_id=%s",
                (candidate_id,),
            ).fetchone()
            if not row:
                raise RegistryError(f"migration candidate not found: {candidate_id}")
            set_clause = ", ".join(f"{key}=%s" for key in fields)
            conn.execute(
                f"UPDATE migration_candidates SET {set_clause} WHERE candidate_id=%s",
                (*fields.values(), candidate_id),
            )
            conn.commit()

    # ---------------- helpers ----------------

    def close(self) -> None:
        """Interface compatibility; connections are short-lived per operation."""

    @staticmethod
    def _row_to_source(row: dict) -> SourceRecord:
        def _parse(value) -> datetime | None:
            if value is None:
                return None
            if isinstance(value, datetime):
                return value
            return datetime.fromisoformat(str(value))

        return SourceRecord(
            source_id=row["source_id"],
            source_type=row["source_type"],
            current_url=row["current_url"],
            normalized_url=row["normalized_url"],
            onion_address=row["onion_address"],
            parser_type=row["parser_type"],
            status=SourceStatus(row["status"]),
            discovery_method=row["discovery_method"],
            confidence=float(row["confidence"]),
            first_seen=_parse(row["first_seen"]) or datetime.now(UTC),
            last_seen=_parse(row["last_seen"]),
            last_success=_parse(row["last_success"]),
            last_failure=_parse(row["last_failure"]),
            failure_count=int(row["failure_count"]),
            consecutive_failures=int(row["consecutive_failures"]),
            last_error=row["last_error"],
            content_fingerprint=row["content_fingerprint"],
            source_fingerprint=row["source_fingerprint"],
            created_at=_parse(row["created_at"]) or datetime.now(UTC),
            updated_at=_parse(row["updated_at"]) or datetime.now(UTC),
        )


def _as_iso_dict(row: dict) -> dict:
    """Serialize a psycopg dict row so values match the previous SQLite shapes.

    psycopg returns ``datetime`` for TIMESTAMPTZ; the API and tests consume
    ISO strings and plain 0/1 integers, so normalize before returning.
    """
    if row is None:
        return {}
    out: dict = {}
    for key, value in row.items():
        if isinstance(value, datetime):
            out[key] = value.isoformat()
        else:
            out[key] = value
    return out


__all__ = ["SourceRegistry", "init_schema"]
