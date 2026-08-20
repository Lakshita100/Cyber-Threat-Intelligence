# OSINT-Based Cyber Threat Intelligence Platform

A modular OSINT-based Cyber Threat Intelligence platform for collecting public
threat data, extracting indicators, enriching and scoring intelligence,
correlating relationships, storing results, exposing APIs, and presenting
analyst-facing dashboards.

## Repository rule

This repository is the **shared base** for all six team members. Do not create
a separate project structure for individual modules.

## Architecture

The system is organized into five logical levels (see `docs/02-ARCHITECTURE.md`
for a detailed description of every component):

```text
                  PUBLIC SOURCES
                       |
      +----------------+----------------+
      |                                 |
   CLEAR WEB                        DARK WEB
   (RSS, OTX, Feodo,                (Tor SOCKS5)
    clearweb scraper)                |
      |                     darknet_paste / darknet_forum /
      |                     darkweb search / darknet_sources
      +----------------+----------------+
                       |
                CELERY + REDIS            Level 1 — Ingestion
                       |
                 RAW INGESTION
                       |
      +----------------+----------------+
      |                                 |
   EXTRACTION                     SANITIZATION
      |                                 |
      +----------------+----------------+
                       |
                IOC / ENTITY DATA
                       |
       ENRICHMENT (NVD CVE, ATT&CK,      Level 2 — Processing
        source reliability) + NLP
                       |
                   RISK SCORE
                       |
         +-------------+-------------+
         |                           |
     PostgreSQL                  Neo4j      Level 3 — Storage + Correlation
     (findings, source              (semantic graph: events ->
      registry, Level 5)              indicators -> sources -> CVEs)
         |                           |
         +-------------+-------------+
                       |
                FastAPI Backend               Level 4/5 — API + Presentation
                       |
      +----------------+----------------+
      |                                 |
   React dashboard                STIX 2.1 / TAXII 2.1
   (nginx :3000)                   sharing server
```

## Stack

- **Collectors** (`collectors/`): eight implemented collectors that all emit the
  shared `ObservationEvent` and publish to Redis:
  - `darknet_paste/` — onion paste-site harvester (Tor SOCKS5, fail-closed,
    live-verified).
  - `darknet_sources/` — resilient PostgreSQL-backed **source registry** with a
    discovery → validation → crawl → health → migration lifecycle.
  - `darkweb/` — dark-web search via onion search engines (Ahmia, OnionLand…).
  - `darknet_forum/` — controlled onion-forum harvester (**disabled by default**).
  - `feodo/` — Abuse.ch Feodo Tracker C2 blocklist.
  - `clearweb/` — generic SSRF-safe clear-web scraper.
  - `rss/` — RSS security-blog feeds (e.g. The Hacker News).
  - `otx/` — AlienVault OTX pulses (requires `OTX_API_KEY`).
- **Processing** (`processing/`): Celery + Redis ingestion boundary, then a
  pipeline of sanitization, IOC extraction, normalization, enrichment
  (NVD CVE + MITRE ATT&CK + source reliability), risk scoring, and persistence
  into PostgreSQL (findings) and Neo4j (semantic graph). Includes the
  **explainable Level 3 correlation engine**.
- **API** (`backend/app/api/`): read-oriented FastAPI service (18 routers:
  findings, sources, correlations, dashboard, iocs, threats, alerts, reports,
  knowledge, research, ai, cases, notes, search, geo, settings, plus
  STIX/TAXII discovery and api-root).
- **Sharing** (`backend/app/sharing/`): deterministic STIX 2.1 export + a
  read-only TAXII 2.1 server (`/taxii/`, `/osint-cti/`).
- **Frontend** (`frontend/`): React + Vite + TypeScript analyst dashboard
  served behind nginx that proxies `/api`; includes graph exploration,
  IOC search, live threat map, knowledge base, alerts, cases and reporting.

## Quickstart

```text
docker compose up --build
```

Services: `redis`, `postgres`, `neo4j`, `tor`, `worker` (Celery + beat),
`api` (port 8000), `frontend` (port 3000). Health checks: `GET /health`.

Verify the stack:

```text
docker compose ps                             # all 7 services healthy
curl localhost:8000/health                    # {"status":"ok"}
curl localhost:3000/api/findings?limit=1      # frontend -> nginx -> API proxy
```

### Push a synthetic event through the full pipeline

```text
docker compose exec -T redis redis-cli -x RPUSH cti:ingestion:events \
  '{"schema_version":"1.0","event_id":"e2e-manual-001",\
    "source":{"name":"darknet_paste","type":"darknet","url":"http://x.invalid/"},\
    "collected_at":"2026-08-16T00:00:00+00:00",\
    "record":{"record_id":"p-1","title":"t","content":"test 192[.]0[.]2[.]1 CVE-2024-3094"},\
    "indicators":[],"content_hash":"sha256:demo","collector_version":"0.1.0"}'
```

Within ~30 seconds the worker drains the queue, extracts → normalizes →
enriches → scores → persists, and the finding appears in the API:

```text
docker compose exec -T redis redis-cli LLEN cti:ingestion:events   # -> 0
curl "localhost:8000/findings?limit=50"
docker compose exec -T redis redis-cli LLEN cti:ingestion:dead_letter  # -> 0
```

## How the pipeline works

1. **Collectors** fetch a public source, parse it **without executing
   content** (selectolax), sanitize it (strip scripts/iframes/event handlers,
   reject dangerous URL schemes), extract IOCs, **defang** them
   (`192[.]0[.]2[.]1`), deduplicate against a Redis SET, and publish a
   normalized `ObservationEvent` to Redis (`cti:ingestion:events`, via RPUSH).
2. **Celery Beat** runs `dispatch_ingestion_queue`, which `LPOP`s raw events
   and hands each to `ingest_event` on the `cti.ingestion` queue.
3. **`process_event`** runs extraction → normalization → enrichment (NVD CVE
   lookup, ATT&CK mapping, source reliability) → risk scoring (0–1 score,
   severity low/medium/high).
4. **`persist_event`** writes idempotently to PostgreSQL (`findings` table,
   `INSERT ... ON CONFLICT DO NOTHING`) and to the Neo4j graph (MERGE-based:
   `ObservationEvent`-CONTAINS->`Indicator`, -REPORTED_BY->`Source`,
   CVE indicators -MAPPED_TO->`Vulnerability`/`AttackPattern`). Each store is
   written independently (best-effort).
5. **Correlation** (Level 3) is computed **on demand** from the graph with
   named, explained contributions (`shared_indicator`, `same_vulnerability`,
   `shared_technique`, `temporal_proximity`, `co_occurrence`,
   `source_diversity`).
6. **The API** reads the persisted intelligence; **the dashboard** visualizes
   it; **the TAXII server** re-exports findings as STIX 2.1.

Failed events that permanently fail processing land in the dead-letter queue
`cti:ingestion:dead_letter` (see `docs/14-OPERATIONS-RUNBOOK.md`).

## Configuration

Copy `.env.example` to `.env` and adjust:

```text
cp .env.example .env
```

Key variables:

- **Tor / darknet**: `TOR_SOCKS_URL`, `DARKNET_PASTE_*`,
  `DARKNET_SOURCES_TOR_SOCKS_URL`, `DARKNET_SOURCES_POSTGRES_URL`,
  `DARKNET_FORUM_ENABLED` (false by default).
- **Databases**: `POSTGRES_URL`, `PERSISTENCE_POSTGRES_URL`, `NEO4J_URI`,
  `PERSISTENCE_NEO4J_URI`/`_USERNAME`/`_PASSWORD`.
- **Queue**: `REDIS_HOST`, `INGESTION_*` (source queue, dead-letter queue,
  poll interval).
- **Enrichment**: `NVD_API_KEY` (optional, free key from nvd.nist.gov),
  `NVD_TIMEOUT_SECONDS`, `NVD_CACHE_TTL_SECONDS`.
- **Collector credentials**: `OTX_API_KEY`, `RSS_FEED_URLS`/`RSS_FEEDS`,
  `CLEARWEB_SEED_URLS`, `DARKWEB_SEARCH_QUERY`, `DARKNET_PASTE_SEED_URLS`.
- **Security**: `API_KEY` (empty = no auth on admin mutations) and
  `API_ADMIN_RATE_LIMIT_PER_MINUTE` (default 30).
- **Sharing**: `TAXII_ENABLED`, `TAXII_API_ROOT_PATH`, `TAXII_COLLECTION_ID`,
  `TAXII_API_KEY` (optional Bearer key).

All timeouts, retries, size limits, health thresholds and migration thresholds
are configurable; no source-specific value is hard-coded.

## Security

- Fetchers **fail closed** through Tor; no direct-connectivity fallback (no SSRF).
- Sanitizer strips executable tags/attributes and dangerous URL schemes; stored
  content is plain text (no stored XSS).
- All SQL/Cypher is parameterized; dynamic columns and graph `entity_type`
  values are allow-listed.
- `API_KEY` gates the source-registry mutation endpoints (`X-API-Key` header),
  plus per-IP rate limiting (429 on excess).
- Dead-letter queue (`cti:ingestion:dead_letter`) captures events that
  permanently fail processing; `process_event` auto-retries before dead-lettering.
- Persistent dedup (Redis SET) + a DB unique constraint prevent duplicate findings.
- TAXII 2.1 and the read API are unauthenticated by default — a documented
  platform limitation (opt-in `TAXII_API_KEY` / `API_KEY`).

## Testing

```text
# backend + processing unit tests
PYTHONPATH=backend pytest backend/tests
pytest processing/ingestion/tests processing/tests

# per-collector tests
pytest collectors/darknet_paste/tests collectors/feodo/tests
pytest collectors/rss/tests collectors/otx/tests
pytest collectors/clearweb/tests collectors/darkweb/tests
pytest collectors/darknet_forum/tests

# darknet sources (needs a reachable PostgreSQL test DB; skipped otherwise)
DARKNET_SOURCES_TEST_DATABASE_URL=postgresql://cti:cti@localhost:5432/cti \
  pytest collectors/darknet_sources/tests

# multi-source fixture E2E (every collector through process_event)
PYTHONPATH=backend pytest processing/tests/test_multi_source_e2e.py

# lint / type-check
ruff check backend processing collectors
mypy -p app -p collectors -p processing

# frontend build + unit tests (Vitest + React Testing Library)
cd frontend
npm run build
npm test
```

Security scans: `pip-audit -r backend/requirements.txt -r backend/requirements-dev.txt`
and `npm audit --audit-level=high` (both run in CI).

Run the same checks locally with `scripts/verify.ps1` (Windows) or
`scripts/verify.sh` (Linux/macOS).

## Development rule

Before parallel development, the team must agree on:

- shared observation/event schema
- shared finding schema
- API contract
- source naming convention
- severity vocabulary
- logging format
- branch/PR rules

See `docs/` (`docs/01-SETUP.md` .. `docs/17-SHARING-STIX-TAXII.md`).