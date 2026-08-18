# Operations Runbook

Practical procedures for running and troubleshooting the platform stack. These
reflect the "Verify & Harden" pass and the verified live E2E.

## 1. Stack health

```text
docker compose ps                       # all 7 services healthy
curl localhost:8000/health              # {"status":"ok"}
curl localhost:3000/api/findings?limit=1  # frontend -> nginx -> API proxy
```

Expected services: `redis`, `postgres`, `neo4j`, `tor`, `worker`,
`api` (:8000), `frontend` (:3000).

## 2. Watching the pipeline end-to-end

Push a synthetic event through the real pipeline:

```text
docker compose exec -T redis redis-cli -x RPUSH cti:ingestion:events \
  '{"schema_version":"1.0","event_id":"e2e-manual-001",\
    "source":{"name":"darknet_paste","type":"darknet","url":"http://x.invalid/"},\
    "collected_at":"2026-08-16T00:00:00+00:00",\
    "record":{"record_id":"p-1","title":"t","content":"test 192[.]0[.]2[.]1 CVE-2024-3094"},\
    "indicators":[],"content_hash":"sha256:demo","collector_version":"0.1.0"}'
```

Within ~30s the worker should drain the queue, process (extract -> normalize ->
NVD enrich -> score), and persist:

```text
docker compose exec -T redis redis-cli LLEN cti:ingestion:events      # -> 0
docker compose exec -T postgres psql -U cti -d cti \
  -c "SELECT event_id, indicator_type, indicator_value, risk_score FROM findings WHERE event_id='e2e-manual-001';"
docker compose exec -T redis redis-cli LLEN cti:ingestion:dead_letter # -> 0 (no failures)
```

## 3. Enabling admin authentication

1. Set `API_KEY=<value>` in `.env` (and optionally
   `API_ADMIN_RATE_LIMIT_PER_MINUTE=30`).
2. Recreate the API container: `docker compose up -d --build api`.
3. Mutations now require the header:

```text
curl -X POST localhost:8000/sources/<id>/disable -H "X-API-Key: <value>"
# without the header -> 401; past the rate limit -> 429
```

Read endpoints (`GET /findings`, `GET /sources*`) stay open for the dashboard.

## 4. Dead-letter queue

Events that permanently fail processing land in `cti:ingestion:dead_letter`.
Inspect and replay them:

```text
docker compose exec -T redis redis-cli LLEN cti:ingestion:dead_letter
docker compose exec -T redis redis-cli LRANGE cti:ingestion:dead_letter 0 -1
# replay one payload back into the source queue:
docker compose exec -T redis redis-cli -x RPUSH cti:ingestion:events < <(echo '<payload>')
```

## 5. Duplicate-findings protection

Three layers prevent duplicate rows:

- Redis SET dedup (`cti:dedup:paste_hashes`) keyed on content hash (fail-closed).
- DB unique constraint `uq_findings_event_indicator(event_id, indicator_type, indicator_value)`.
- `INSERT ... ON CONFLICT DO NOTHING` in `PostgresWriter`.

Reconcile if duplicates were inserted before the migration:

```text
docker compose exec -T postgres psql -U cti -d cti \
  -c "DELETE FROM findings a USING findings b WHERE a.id > b.id \
        AND a.event_id=b.event_id AND a.indicator_type=b.indicator_type \
        AND a.indicator_value=b.indicator_value;"
```

## 6. Redis / worker timeouts

All Redis clients use `redis_connect_timeout_seconds` (5s) and
`redis_timeout_seconds` (30s) so a hung/dead Redis never blocks a worker
forever. Tune via the `DARKNET_PASTE_REDIS_*`, `DARKNET_SOURCES_REDIS_*` and
`INGESTION_REDIS_*` environment variables.

## 7. Dependency security scans

```text
python -m pip_audit -r backend/requirements.txt -r backend/requirements-dev.txt
cd frontend && npm audit --audit-level=high
```

Both run in CI and fail the build on known vulnerabilities. The frontend was
last bumped to vite 6.4.3 (previous 5.4.x had high-severity dev-server CVEs).

## 8. Troubleshooting

- **Postgres on 127.0.0.1:5432 is "wrong" DB**: a host PostgreSQL can shadow
  the docker `postgres` container on the same port. Query the project DB via
  `docker compose exec -T postgres psql -U cti -d cti` instead of a host client.
- **NVD enrichment is slow/failing**: transient; `NvdService` retries 429/5xx
  with backoff and caches. Confirm `NVD_API_KEY` (optional, free) and
  `NVD_TIMEOUT_SECONDS`.
- **Sources stay empty**: the registry starts empty; seed URLs come from
  `DARKNET_SOURCES_SEED_URLS` / `DARKNET_SOURCES_SEED_FILE_PATH` (see
  `collectors/darknet_sources/README.md`).
- **Health check re-activated a disabled source**: fixed in
  `health_check_source` (skips DISABLED/BLOCKED). Verify statuses via
  `GET /sources`.

## 9. Provisioning the cti role/database

The compose file expects a `cti` superuser-equivalent role owning the `cti`
database (`postgresql://cti:cti@postgres:5432/cti`). Fresh volumes get this
from `POSTGRES_USER`/`POSTGRES_DB`, but pre-existing volumes may still hold the
default `postgres` superuser, which makes the postgres healthcheck
(`pg_isready -U cti -d cti`) fail. Both states converge with an idempotent
script:

```text
docker compose exec -T postgres psql -U postgres -f /provision.sql
# or:
./scripts/provision-postgres.ps1        # Windows
./scripts/provision-postgres.sh         # Linux/macOS
```

The script creates the `cti` role if missing, creates the `cti` database if
missing, and fixes schema ownership. It is safe to re-run at any time. The
scripts auto-detect the superuser: fresh compose volumes name it `cti`, while
pre-existing volumes may keep the default `postgres` role — both are tried.