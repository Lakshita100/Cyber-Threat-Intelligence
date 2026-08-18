# Backend API Contract

The platform exposes a read-oriented FastAPI backend. Collectors never call
the backend directly: collectors publish events to Redis, the ingestion
worker validates and processes them, and the API reads the persisted
intelligence.

## Endpoints

```text
GET  /health                          service liveness

# Findings (produced by the processing pipeline)
GET  /findings                        list with filters + pagination
GET  /findings/summary                aggregates by severity and type
GET  /findings/{id}                   single finding

# Source registry / migration (darknet paste subsystem)
GET  /sources                         list sources
GET  /sources/summary                 counts by status
GET  /sources/migrations              pending migration candidates
POST /sources/{id}/activate           set source ACTIVE            [ADMIN]
POST /sources/{id}/disable            set source DISABLED          [ADMIN]
POST /sources/migrations/{id}/confirm confirm migration            [ADMIN]
POST /sources/migrations/{id}/reject  reject migration             [ADMIN]
POST /sources/{id}/health-check       schedule a health probe      [ADMIN]
GET  /sources/{id}/history            addresses + observations
```

`/findings` accepts `severity`, `indicator_type`, `source_name`, `event_id`,
`limit` (1-500), and `offset` query parameters.

Interactive docs are served at `/docs` (OpenAPI).

## Admin (mutation) endpoints

The five `[ADMIN]` endpoints change source/migration state and are protected
by an opt-in shared API key:

- Set `API_KEY` (e.g. `API_KEY=change-me`) to enable; leave empty to keep the
  no-auth local workflow.
- Present the key as the `X-API-Key` header:
  `curl -X POST localhost:8000/sources/<id>/activate -H "X-API-Key: change-me"`
- Without a valid key these endpoints return `401`.
- Admin endpoints are also rate limited per client IP to
  `API_ADMIN_RATE_LIMIT_PER_MINUTE` (default 30); excess requests return `429`.
- Read endpoints (`GET /sources*`, `/findings*`) never require a key so the
  analyst dashboard works unauthenticated.

## Contract rule

- The API is read-only for findings; the persistence stage is the only writer.
- Collectors publish events; backend workers consume and process them.
- API schemas must be versioned before major changes.
- Authentication was added in the "Verify & Harden" pass; it is intentionally
  opt-in so local/demo deployments stay unchanged.