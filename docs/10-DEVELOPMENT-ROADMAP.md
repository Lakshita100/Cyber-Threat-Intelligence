# Development Roadmap

Status summary of each phase. All phases are implemented; entries marked
**reserved** are designed for but not yet built.

## Phase 0 — Foundation ✅

- repository + folder structure + environment
- Docker Compose: `redis`, `postgres`, `neo4j`, `tor`, `worker`, `api`,
  `frontend`
- shared schemas (`backend/app/models/events.py`)
- CI (`.github/workflows/ci.yml`)

## Phase 1 — Ingestion ✅

All six collectors + the source subsystem are implemented and emit the shared
`ObservationEvent`:

- Feodo, RSS, OTX, generic clear web, darknet paste, darknet forum (disabled by
  default)
- Dark web search collector (`collectors/darkweb/`)
- Resilient source registry (`collectors/darknet_sources/`): discovery →
  validation → crawl → health → migration lifecycle, PostgreSQL-backed

Live verification status: darknet paste verified live; RSS + Feodo verified
against real feeds (see `docs/09-E2E-VERIFICATION.md`).

## Phase 2 — Processing ✅

- parsing (non-executing, selectolax)
- sanitization (in collectors; see `processing/sanitization/README.md`)
- IOC extraction + defanging
- deduplication (Redis SET + DB constraint + idempotent writes)
- normalization

## Phase 3 — Intelligence ✅

- enrichment providers (NVD CVE mapping, MITRE ATT&CK mapping, source
  reliability) — never fail the pipeline
- risk score (0–1) + severity (low/medium/high)
- NLP / threat intent — **reserved** (see `processing/nlp/README.md`,
  `ml/README.md`)

## Phase 4 — Correlation ✅

- PostgreSQL findings + Neo4j semantic graph
- explainable, on-demand correlation engine (`processing/correlation/`)
- ATT&CK relationships (`docs/16-LEVEL3-ATTACK.md`)
- graph neighbors API + dashboard graph page

## Phase 5 — Sharing ✅

- STIX 2.1 export (`backend/app/sharing/`)
- TAXII 2.1 read-only server (`/taxii/`, `/osint-cti/`)

## Phase 6 — Product ✅

- FastAPI backend (18 routers; see `docs/09-API-CONTRACT.md`)
- React dashboard: dashboard grid, findings, threat feed, IOC search + detail,
  correlation graph, live threat map, AI insights, reports, knowledge base,
  research, alerts, cases, investigations, settings
- admin auth (opt-in `API_KEY`) + rate limiting

## Next candidates (not committed)

- Elasticsearch indexing layer (`storage/elasticsearch/README.md`)
- MinIO raw snapshot storage (`storage/minio/README.md`)
- NLP / threat-intent stage (`processing/nlp/README.md`)
- ML models / evaluation (`ml/README.md`)