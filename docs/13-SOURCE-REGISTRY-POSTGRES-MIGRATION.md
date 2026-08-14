# Source Registry — SQLite to PostgreSQL Migration Plan

Status: **Accepted / Implemented** (2026-08-14)

Date: 2026-08-14

---

## 1. Current Architecture

The resilient Darknet Paste source subsystem lives in
`collectors/darknet_sources` and treats sources as dynamic data managed by a
**persistent Source Registry** (`registry/repository.py`).

The registry is the single persistence seam of the subsystem. Every consumer
depends on its public interface, never on a storage engine directly:

```text
tasks.py (discover/crawl/health/migration Celery tasks)
    -> SourceRegistry
    -> health/lifecycle.py (SourceHealth)
    -> migration/lifecycle.py (MigrationDetector/MigrationService)
    -> service.py (DarknetSourceCrawler)
    -> backend/app/api/sources.py (/sources API, one registry per request)
```

### Storage engine today

- `SourceRegistry.__init__(db_path)` opens a **SQLite** file.
- `DarknetSourcesSettings.db_path` defaults to `data/darknet_sources.db`
  (env prefix `DARKNET_SOURCES_`, so `DARKNET_SOURCES_DB_PATH`).
- Schema version 1 via `PRAGMA user_version`, created idempotently
  (`CREATE TABLE IF NOT EXISTS`).

### Registry tables

| Table | Purpose |
|---|---|
| `sources` | lifecycle record per logical source (`source_id` PK) |
| `source_addresses` | historical address history (never deleted) |
| `documents` | collected documents with content dedup hash |
| `crawl_observations` | health/observation history per source |
| `migration_candidates` | pending/confirmed/rejected migrations |

### Public interface (must be preserved exactly)

`upsert_source`, `get_source`, `list_sources`, `sources_by_status`,
`delete_source`, `update_source_status`, `add_address`, `list_addresses`,
`record_document`, `has_document`, `last_document`, `record_observation`,
`recent_observations`, `add_migration_candidate`, `migration_candidates`,
`update_migration_candidate`, `close`.

---

## 2. Problem

1. **No shared state.** The `worker` and `api` containers each run their own
   SQLite copy at `data/darknet_sources.db`, baked into the image at build
   time. The worker writes a source (`cfg-0`, ACTIVE) that the API can never
   see; `/sources` returns `[]` in the API while the worker's registry is
   populated.
2. **No durability.** Registry state lives in a container-local file. Recreating
   either container destroys the registry. There is no restart persistence.
3. **No multi-process safety.** A connection is held per process and the file
   lives per container; concurrent readers/writers are not coherent.

---

## 3. Target Architecture

The Source Registry becomes **PostgreSQL-backed**, using the same tables the
project already manages for `findings` (`processing/persistence/postgres.py`)
and the same DSN the worker/API already receive (`POSTGRES_URL`).

```text
worker (Celery)  ─┐
                  ├─> SourceRegistry(postgres_url) -> PostgreSQL `cti` DB
api (FastAPI)    ─┘
```

- One PostgreSQL service (the existing `postgres` compose service). No new DB
  service, no SQLite/PostgreSQL sync.
- Single `SourceRegistry` implementation over `psycopg`. No second registry,
  no SQLite fallback retained in production.
- Schema managed the same way the project already manages its one existing
  PostgreSQL table: an idempotent `init_schema()`/DDL module
  (`CREATE TABLE IF NOT EXISTS` + indexes). The project has **no Alembic and no
  migration framework**; introducing Alembic would be a larger change than the
  existing pattern, so we follow the established `PostgresWriter` convention
  and record that decision.

### Data model (PostgreSQL)

Timestamps become `TIMESTAMPTZ`; auto-increment keys become `SERIAL`.
Foreign keys are enforced natively (SQLite required `PRAGMA foreign_keys=ON`);
child rows use `ON DELETE CASCADE` so `delete_source` removes a source's full
history atomically (documented improvement over the SQLite plain `DELETE`).

```sql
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

CREATE INDEX IF NOT EXISTS idx_sources_addresses_source  ON source_addresses(source_id);
CREATE INDEX IF NOT EXISTS idx_sources_documents_source  ON documents(source_id);
CREATE INDEX IF NOT EXISTS idx_sources_observations_src  ON crawl_observations(source_id, crawled_at);
```

Behavior notes to preserve:

- `success` stays `INTEGER` 0/1 so existing dict shapes (e.g.
  `recent_observations`) are unchanged.
- `add_migration_candidate` uses `INSERT ... RETURNING candidate_id` instead
  of SQLite `lastrowid`.
- `_row_to_source` must accept both `datetime` (psycopg `TIMESTAMPTZ`) and ISO
  strings, so conversion is unchanged for callers.
- `update_source_status` keeps raising `RegistryError` for unknown sources
  (existing behavior, out of scope to change here).
- `close()` becomes a no-op for interface compatibility; the registry opens a
  short-lived connection per operation (thread-safe for Celery), matching
  `PostgresWriter`.

---

## 4. Migration Impact

### Configuration

- `DarknetSourcesSettings`: replace `db_path` with
  `postgres_url: str = "postgresql://cti:cti@postgres:5432/cti"` (env
  `DARKNET_SOURCES_POSTGRES_URL`).
- `docker-compose.yml`: add `DARKNET_SOURCES_POSTGRES_URL` to both `worker` and
  `api` (same value as their existing `POSTGRES_URL`).
- `.env.example`: drop `DARKNET_SOURCES_DB_PATH` (if present), document the new
  var.

### Call sites

- `collectors/darknet_sources/tasks.py` `_registry()` and
  `backend/app/api/sources.py` `_registry()`: pass `_settings().postgres_url`.
- `service.py`, `health/`, `migration/` need **no changes** (registry is
  injected).

### Tests

- `tmp_db` (SQLite path) fixture in `conftest.py` becomes a PostgreSQL test
  database fixture. It reads `DARKNET_SOURCES_TEST_DATABASE_URL` (default the
  compose DSN), ensures `init_schema()`, and truncates tables between tests.
- If the test database is unreachable the fixture `pytest.skip`s with a clear
  message; CI and in-container runs execute the real PostgreSQL-backed tests.
- New tests:
  - **Restart persistence**: write via one `SourceRegistry`, then read via a
    brand-new `SourceRegistry` instance against the same DSN (simulates process
    restart since state lives in PostgreSQL, not a file/connection).
  - **API/worker shared state**: write with a worker-style registry, then read
    through the `/sources` router using the same DSN — proves the API sees
    worker writes.
- The host cannot reach the compose PostgreSQL directly (a local PostgreSQL
  shadows `127.0.0.1:5432` and has no `cti` role), so PostgreSQL-backed tests
  run in the worker container or CI, matching how the platform is already
  verified.

### CI

- Add a `services: postgres` block to the CI job that runs
  `collectors/darknet_sources/tests` (and `backend/tests` if the shared-state
  test lives there), so the registry tests exercise real PostgreSQL.

---

## 5. Execution Order

1. Audit (done — this document).
2. `registry/repository.py`: PostgreSQL-backed `SourceRegistry` (same interface,
   `psycopg`, idempotent DDL, `dict_row`), plus `init_schema(dsn)`.
3. Config + compose env wiring.
4. Call-site updates (`tasks.py`, `api/sources.py`).
5. Test fixture conversion + new shared-state and restart-persistence tests.
6. CI postgres service + documentation updates (CURRENT-STATE, ROADMAP,
   TESTING, subsystem README, this plan → accepted).
7. Rebuild `worker` + `api`; verify live that `/sources` shows worker writes.
8. Restart-persistence verification on the live stack (recreate containers).
9. Full suite + ruff + mypy; document honest status and limitations.

## 6. Out of Scope

- Changing the registry interface or lifecycle semantics.
- Migrating historical SQLite data into PostgreSQL (no production data should
  exist yet; both registries are container-local scratch state).
- Adding authentication to `/sources`.
- Introducing Alembic or another migration tool (recorded as a decision above).
