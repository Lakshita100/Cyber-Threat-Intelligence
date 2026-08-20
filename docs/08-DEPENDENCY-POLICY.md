# Dependency Policy

Keep dependencies boring, explicit, and pinned.

## Backend baseline (runtime — `backend/requirements.txt`)

The project does **not** use Scrapy. Fetches use `requests[socks]` (SOCKS5 for
Tor); HTML parsing uses `selectolax` (fast, non-executing, safe); feeds use
`feedparser`.

- FastAPI 0.141 + uvicorn — HTTP API server
- Pydantic 2 + pydantic-settings — validation + env config
- redis 8 — queue + dedup store
- Celery 5 — worker + Beat scheduling
- requests[socks] — HTTP + SOCKS5 proxy support
- selectolax — non-executing HTML parsing
- psycopg (v3) — PostgreSQL driver
- neo4j 6 — graph driver
- structlog, tenacity — structured logging + retries
- feedparser — RSS parsing
- stix2, taxii2-client — STIX 2.1 / TAXII 2.1 sharing

## Backend baseline (dev — `backend/requirements-dev.txt`)

- pytest, pytest-cov
- ruff (lint), mypy (strict type-check)
- httpx (test client)

## Frontend (`frontend/package.json`)

- react / react-dom, react-router-dom (hash routing)
- recharts (charts), leaflet + react-leaflet + react-leaflet-cluster (threat map)
- vite, typescript, vitest, @testing-library/* (dev)

## Rules

- All runtime and dev dependencies are **version-pinned** in
  `backend/requirements*.txt` and `frontend/package-lock.json`.
- Do not add a dependency merely because it is popular.
- Every new dependency must pass:

  1. clear purpose
  2. license compatibility check
  3. maintenance check
  4. security review
  5. version pin/range decision

- **Never** change a dependency version silently; update `.env.example`/docs if
  a configuration surface changes, and record the change in the PR.
- Security scans run in CI and fail the build on known vulnerabilities:
  `pip-audit -r backend/requirements.txt -r backend/requirements-dev.txt` and
  `npm audit --audit-level=high` (see `docs/14-OPERATIONS-RUNBOOK.md` §7).