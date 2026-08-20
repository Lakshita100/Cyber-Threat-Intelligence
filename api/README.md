# API

**Purpose:** the FastAPI service boundary for the OSINT CTI platform.

## What this directory is

This directory is a **documentation placeholder** in the repository layout. The
actual API service lives in `backend/app/` and is built/deployed from the
`infrastructure/api/Dockerfile` as the `api` docker compose service (port 8000).

## What the API does

- Exposes the platform's persisted intelligence through **18 FastAPI routers**
  (findings, sources, correlations, dashboard, iocs, threats, alerts, reports,
  knowledge, research, ai, cases, notes, search, geo, settings, plus TAXII
  discovery and api-root).
- Serves OpenAPI docs at `/docs` and `/redoc`, and liveness at `/health`.
- Is read-oriented: the persistence stage (`processing/`) is the only writer;
  the only mutations are the source-registry admin endpoints (gated by
  `X-API-Key` + rate limit) and Level 5 CRUD (cases, notes, investigations).

See `docs/09-API-CONTRACT.md` for the full endpoint inventory and
`docs/02-ARCHITECTURE.md` for where the API sits in the platform.