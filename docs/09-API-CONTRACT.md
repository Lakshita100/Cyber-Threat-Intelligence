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
POST /sources/{id}/activate           set source ACTIVE
POST /sources/{id}/disable            set source DISABLED
POST /sources/migrations/{id}/confirm confirm migration
POST /sources/migrations/{id}/reject  reject migration
POST /sources/{id}/health-check       schedule a health probe
GET  /sources/{id}/history            addresses + observations
```

`/findings` accepts `severity`, `indicator_type`, `source_name`, `event_id`,
`limit` (1-500), and `offset` query parameters.

Interactive docs are served at `/docs` (OpenAPI).

## Contract rule

- The API is read-only for findings; the persistence stage is the only writer.
- Collectors publish events; backend workers consume and process them.
- API schemas must be versioned before major changes.
- There is no authentication layer yet; this is a known limitation.