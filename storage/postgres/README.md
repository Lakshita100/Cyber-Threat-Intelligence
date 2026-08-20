# PostgreSQL

**Purpose:** the platform's relational store for structured, analyst-facing
intelligence. Runs as the `postgres` docker compose service (`postgres:16`,
port 5432, database/user/password `cti`).

## What lives here

| Data | Implementation | Tables |
|---|---|---|
| Findings (pipeline output) | `processing/persistence/postgres.py` (`PostgresWriter`) | `findings` — one row per `(event_id, indicator_type, indicator_value)` with severity, risk score, enrichment JSONB (NVD + ATT&CK) |
| Darknet source registry | `collectors/darknet_sources/registry/repository.py` | `sources`, `source_addresses`, `documents`, `crawl_observations`, `migration_candidates` |
| Level 5 analyst data | `backend/app/services/level5.py` (`Level5Store`) | `alerts`, `cases`, `case_items`, `investigations`, `notes`, `reports` |

## How it works

- **Schema init is idempotent**: every writer runs `CREATE TABLE IF NOT EXISTS`
  + indexes on startup (no Alembic — this is a deliberate, recorded decision,
  see `docs/13-SOURCE-REGISTRY-POSTGRES-MIGRATION.md`).
- **Idempotent writes**: `INSERT ... ON CONFLICT DO NOTHING`, plus the unique
  constraint `uq_findings_event_indicator(event_id, indicator_type, indicator_value)`.
- **Connection pattern**: short-lived connections per operation (thread-safe
  for the Celery worker), `psycopg` v3.

## Config

`POSTGRES_URL` (default `postgresql://cti:cti@postgres:5432/cti`). The compose
file provisions the `cti` role/database via `infrastructure/postgres/provision.sql`;
`scripts/provision-postgres.*` re-run it idempotently.

## Verify

```bash
docker compose exec postgres psql -U cti -d cti -c "SELECT count(*) FROM findings;"
```