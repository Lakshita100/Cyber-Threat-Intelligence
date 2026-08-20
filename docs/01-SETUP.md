# Development Setup

This guide gets a fresh checkout running end-to-end: the Docker infrastructure,
the Python backend, the Celery worker, and the React frontend.

## Prerequisites

Install:

- **Git** (any recent version)
- **Python 3.11+** (the project targets 3.11; Docker images and CI use 3.11)
- **Docker Desktop** (with Docker Compose v2; on Windows use WSL2 backend)
- **WSL2** on Windows (required by Docker Desktop; the `scripts/*.ps1` helpers
  also assume a PowerShell environment)
- **Node.js LTS** (18+; frontend builds with Node 22 in CI/Docker)
- **VS Code** (optional; recommended)

Python dependencies are managed with `venv` + `pip` (no `poetry`/`uv`).
`backend/requirements.txt` is the canonical pinned dependency list; the frontend
uses `npm` (`frontend/package.json` + `package-lock.json`).

## 1. Clone

```bash
git clone <TEAM_REPOSITORY_URL>
cd osint-cti-platform
```

## 2. Python environment

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source .venv/bin/activate
```

Then install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
# optional, for lint/type-check/test tooling:
pip install -r backend/requirements-dev.txt
```

Verify:

```bash
python --version   # 3.11+
pip --version
```

## 3. Frontend

```bash
cd frontend
npm install
cd ..
```

## 4. Environment

```bash
cp .env.example .env
```

`.env.example` is the canonical configuration contract (every variable, with
its default, is documented there). Copy it and adjust values as needed. The
local `.env` is **gitignored** — never commit it.

Key groups (see `.env.example` for the full list):

| Group | Purpose |
|---|---|
| `POSTGRES_URL`, `NEO4J_URI`, `REDIS_HOST` | Infrastructure connection strings |
| `TOR_SOCKS_URL` | Tor SOCKS5 proxy for darknet collectors |
| `<PREFIX>_ENABLED` | Per-collector master switches (e.g. `DARKNET_FORUM_ENABLED=false`) |
| `<PREFIX>_SEED_URLS` / `_FEED_URLS` / `_FORUM_URLS` | Source lists per collector |
| `OTX_API_KEY` | Required for the OTX collector |
| `NVD_API_KEY` | Optional free key; speeds up CVE enrichment |
| `API_KEY` | Opt-in key for admin mutation endpoints (empty = no auth) |
| `TAXII_*` | STIX/TAXII sharing server settings |

## 5. Start the infrastructure

The full stack is defined in `docker-compose.yml` (7 services):

```bash
docker compose up --build -d
```

The first build pulls images and compiles the frontend, so it can take several
minutes. To build/start everything interactively and watch logs:

```bash
docker compose up --build
```

Check status:

```bash
docker compose ps
```

All 7 services should report `healthy`: `redis`, `postgres`, `neo4j`, `tor`,
`worker`, `api`, `frontend`.

If a pre-existing postgres volume leaves the wrong superuser role, provision
the `cti` role/database with:

```powershell
./scripts/provision-postgres.ps1    # Windows
```

```bash
./scripts/provision-postgres.sh     # Linux/macOS
```

## 6. Verify the stack

```bash
curl localhost:8000/health                     # {"status":"ok"}
curl localhost:8000/docs                       # OpenAPI docs
curl localhost:3000/api/findings?limit=1       # frontend -> nginx -> API
```

Redis ping:

```bash
docker compose exec redis redis-cli ping
```

Expected: `PONG`.

Postgres:

```bash
docker compose exec postgres psql -U cti -d cti -c "SELECT count(*) FROM findings;"
```

## 7. Run the pipeline end-to-end (optional but recommended)

Push a synthetic event into the ingestion queue; the worker should process and
persist it within ~30 seconds:

```bash
docker compose exec -T redis redis-cli -x RPUSH cti:ingestion:events \
  '{"schema_version":"1.0","event_id":"e2e-manual-001",\
    "source":{"name":"darknet_paste","type":"darknet","url":"http://x.invalid/"},\
    "collected_at":"2026-08-16T00:00:00+00:00",\
    "record":{"record_id":"p-1","title":"t","content":"test 192[.]0[.]2[.]1 CVE-2024-3094"},\
    "indicators":[],"content_hash":"sha256:demo","collector_version":"0.1.0"}'
```

Then:

```bash
docker compose exec redis redis-cli LLEN cti:ingestion:events       # -> 0
curl "localhost:8000/findings?limit=50"                              # contains the finding
```

## 8. Run the tests

```bash
# backend + processing
PYTHONPATH=backend pytest backend/tests
pytest processing/ingestion/tests processing/tests

# collectors
pytest collectors/darknet_paste/tests collectors/feodo/tests
pytest collectors/rss/tests collectors/otx/tests
pytest collectors/clearweb/tests collectors/darkweb/tests
pytest collectors/darknet_forum/tests

# darknet sources (needs a reachable PostgreSQL; skipped otherwise)
DARKNET_SOURCES_TEST_DATABASE_URL=postgresql://cti:cti@localhost:5432/cti \
  pytest collectors/darknet_sources/tests

# lint / type-check
ruff check backend processing collectors
mypy -p app -p collectors -p processing

# frontend
cd frontend && npm run build && npm test
```

Or run the whole suite with the pre-push verification script
(`scripts/verify.ps1` / `scripts/verify.sh`), which mirrors CI.

## 9. Local development (optional)

Instead of the dockerized `api`, `worker`, and `frontend`, you can run each
service on the host against the dockerized infrastructure:

```bash
# backend API on localhost:8000
PYTHONPATH=backend uvicorn app.main:app --reload --port 8000

# worker + beat
celery -A processing.ingestion.celery_app:celery_app worker --beat -l info -Q cti.ingestion,celery

# frontend dev server on localhost:5173 (proxies /api to localhost:8000)
cd frontend && npm run dev
```

## Stop infrastructure

```bash
docker compose down
```

Add `-v` to also delete the `redis_data`/`postgres_data`/`neo4j_data` volumes
(irrecoverable — only for a clean reset).

## First development target

Do not start by connecting every external source.

First verify:

```text
fixture -> collector -> normalized event -> Redis
```

Then add real sources one at a time. Fixtures live in `tests/fixtures/`
(e.g. `sample_paste.html`) and `data/fixtures/`; every collector has fixture
tests that run in CI without any live network source.

## Troubleshooting

- **Host PostgreSQL shadows the container on `5432`** — always query through
  `docker compose exec postgres psql -U cti -d cti`, not a host client.
- **NVD enrichment slow/failing** — transient; the NVD client retries 429/5xx
  with backoff and caches. Set a free `NVD_API_KEY` for higher rate limits.
- **`/sources` returns `[]`** — the source registry starts empty; seed URLs
  come from `DARKNET_SOURCES_SEED_URLS` / `DARKNET_SOURCES_SEED_FILE_PATH`.
- **Darknet collectors skip** — they require a reachable Tor SOCKS5 proxy
  (`TOR_SOCKS_URL`) and **fail closed** without it; that is intentional.