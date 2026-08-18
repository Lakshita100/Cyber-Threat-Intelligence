# OSINT-Based Cyber Threat Intelligence Platform

A modular OSINT-based Cyber Threat Intelligence platform for collecting public
threat data, extracting indicators, enriching and scoring intelligence,
correlating relationships, storing results, exposing APIs, and presenting
analyst-facing dashboards.

## Repository rule

This repository is the **shared base** for all six team members. Do not create
a separate project structure for individual modules.

## Architecture

```text
                PUBLIC SOURCES
                     |
        +------------+------------+
        |                         |
     CLEAR WEB                 DARK WEB
        |                         |
     Scrapers                    Tor
        |                         |
        +------------+------------+
                     |
              CELERY + REDIS
                     |
              RAW INGESTION
                     |
        +------------+-------------+
        |                          |
   EXTRACTION                  SANITIZATION
        |                          |
        +------------+-------------+
                     |
              IOC / ENTITY DATA
                     |
          ENRICHMENT + AI/NLP
                     |
                RISK SCORE
                     |
          +----------+----------+
          |                     |
      PostgreSQL             Neo4j
          |                     |
          +----------+----------+
                     |
               FastAPI Backend
                     |
          +----------+----------+
          |                     |
       Dashboard            STIX/TAXII
```

## Stack

- **Collectors** (`collectors/`): darknet paste (Tor SOCKS5, fail-closed),
  Feodo Tracker (implemented + tested, not yet pipeline-integrated), plus
  stubs/audits for RSS, OTX, clear web, darknet forums.
- **Darknet source subsystem** (`collectors/darknet_sources/`): resilient
  Postgres-backed source registry with discovery -> validation -> crawl ->
  health -> migration lifecycle. See its `README.md`.
- **Processing** (`processing/`): ingestion (Redis -> Celery), sanitization,
  extraction, normalization, NVD CVE enrichment, scoring, persistence
  (PostgreSQL + Neo4j, idempotent inserts).
- **API** (`backend/app/api/`): read-oriented FastAPI (`/findings`,
  `/sources`) with opt-in admin auth + rate limiting on mutations.
- **Frontend** (`frontend/`): React + Vite dashboard, served behind nginx that
  proxies `/api`.

## Quickstart

```text
docker compose up --build
```

Services: `redis`, `postgres`, `neo4j`, `tor`, `worker` (Celery + beat),
`api` (port 8000), `frontend` (port 3000). Health checks: `GET /health`.

Run the full offline E2E (push a synthetic event through Redis -> worker ->
Postgres -> API):

```text
docker compose exec -T redis redis-cli -x RPUSH cti:ingestion:events \
  '<observation-event JSON>'
curl localhost:8000/findings?limit=50
```

## Configuration

Copy `.env.example` to `.env` and adjust. Key variables:

- `TOR_SOCKS_URL`, `DARKNET_PASTE_TOR_SOCKS_URL`, `DARKNET_SOURCES_TOR_SOCKS_URL`
- `POSTGRES_URL`, `DARKNET_SOURCES_POSTGRES_URL`, `PERSISTENCE_POSTGRES_URL`
- `REDIS_HOST`, `INGESTION_*`, `NVD_API_KEY` (optional, free key)
- `API_KEY` (empty = no auth) and `API_ADMIN_RATE_LIMIT_PER_MINUTE`

All timeouts, retries, size limits, health thresholds and migration thresholds
are configurable; no source-specific value is hard-coded.

## Security

- Fetchers **fail closed** through Tor; no direct-connectivity fallback (no SSRF).
- Sanitizer strips executable tags/attributes and dangerous URL schemes; stored
  content is plain text (no stored XSS).
- All SQL/Cypher is parameterized; dynamic columns are allow-listed.
- `API_KEY` gates the five `/sources` mutation endpoints (`X-API-Key` header),
  plus per-IP rate limiting.
- Dead-letter queue (`cti:ingestion:dead_letter`) captures events that
  permanently fail processing; `process_event` autoretries before dead-lettering.
- Persistent dedup (Redis SET) + a DB unique constraint prevent duplicate findings.

## Testing

```text
# backend + processing unit tests
PYTHONPATH=backend pytest backend/tests
pytest processing/ingestion/tests processing/tests

# darknet paste collector
pytest collectors/darknet_paste/tests

# feodo collector (no Redis needed)
pytest collectors/feodo/tests

# darknet sources (needs a reachable PostgreSQL test DB)
DARKNET_SOURCES_TEST_DATABASE_URL=postgresql://cti:cti@localhost:5432/cti \
  pytest collectors/darknet_sources/tests

# lint / type-check
ruff check backend processing collectors
mypy -p app -p collectors -p processing

# frontend build + unit tests (Vitest + React Testing Library)
cd frontend
npm run build
npm test
```

Security scans: `pip-audit -r backend/requirements.txt` and
`npm audit --audit-level=high` (both run in CI).

## Development rule

Before parallel development, the team must agree on:

- shared observation/event schema
- shared finding schema
- API contract
- source naming convention
- severity vocabulary
- logging format
- branch/PR rules

See `docs/` (`docs/01-SETUP.md` .. `docs/14-OPERATIONS-RUNBOOK.md`).