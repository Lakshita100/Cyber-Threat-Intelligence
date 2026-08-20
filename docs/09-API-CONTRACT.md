# Backend API Contract

The platform exposes a read-oriented FastAPI backend ("OSINT CTI Platform",
v0.1.0) at port 8000. Collectors never call the backend directly: collectors
publish events to Redis, the ingestion worker validates and processes them, and
the API reads the persisted intelligence. The persistence stage is the only
writer; every endpoint below except the source-registry admin mutations and
Level 5 CRUD is read-only.

Interactive docs are served at `/docs` (OpenAPI) and `/redoc`.

## General conventions

- **Pagination:** list endpoints accept `limit` (bounded per endpoint) and
  `offset`, and return `{"count": ..., "items": [...]}`.
- **Authentication:** read endpoints are unauthenticated (documented platform
  limitation). Source-registry admin mutations are gated by an opt-in shared
  key (`X-API-Key` header) plus per-IP rate limiting.
- **Errors:** `404` for missing entities, `422` for invalid filter values,
  `401`/`429` for admin auth/rate-limit failures.

## Health

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Service liveness; returns `{"status":"ok"}` (used by the docker healthcheck). |

## Findings

Findings are the persisted output of the processing pipeline — one row per
`(event, indicator)` with severity, risk score, and enrichment.

| Method | Path | Purpose |
|---|---|---|
| GET | `/findings` | List findings. Filters: `severity`, `indicator_type`, `source_name`, `event_id`; `limit` 1–500, `offset`. Returns `{count, items}`. |
| GET | `/findings/summary` | Aggregates by severity and indicator type. |
| GET | `/findings/{finding_id}` | Single finding detail (includes NVD + ATT&CK enrichment). |
| GET | `/findings/{finding_id}/related` | Explainable correlations for a finding (shared IOCs, sources, CVEs, techniques, temporal proximity); reads Neo4j. |

## IOC search

| Method | Path | Purpose |
|---|---|---|
| GET | `/iocs/search` | IOC search. `q` (defang-aware, browse mode without `q`), `indicator_type`; `limit` 1–200, `offset`. |
| GET | `/iocs/stats` | Counts by indicator type and severity. |
| GET | `/iocs/suggest` | Autocomplete suggestions for a query (`q`, `limit` 1–25). |
| GET | `/iocs/{indicator_type}/{indicator_value}` | IOC detail: occurrences, sources, risk, related CVEs/techniques. |

## Dashboard

| Method | Path | Purpose |
|---|---|---|
| GET | `/dashboard/summary` | KPI summary cards (totals by severity/type). |
| GET | `/dashboard/trends` | Time-series trend data. |
| GET | `/dashboard/distribution` | Distribution by type/severity/source. |
| GET | `/dashboard/recent` | Recent activity/events. |
| GET | `/dashboard/top-iocs` | Most-observed indicators. |

## Threats

| Method | Path | Purpose |
|---|---|---|
| GET | `/threats` | Threat feed grouped by event. Filters: `severity`, `indicator_type`, `source_name`, `source_type`; `limit` 1–200, `offset`. |
| GET | `/threats/{event_id}` | Single threat event (optional `source_name`). |

## Correlations (Level 3)

Correlation is computed on demand from the Neo4j graph + findings; queries are
path-bounded and parameterized. Returns `503` when Neo4j is unreachable.

| Method | Path | Purpose |
|---|---|---|
| GET | `/correlations/findings/{finding_id}` | Full explainable correlation for a finding. |
| GET | `/correlations/indicators/{indicator_type}/{indicator_value}` | Events/sources/techniques observing an indicator. |
| GET | `/correlations/attack-patterns/{technique_id}` | Technique details + mapped indicators/events. |
| GET | `/correlations/sources/{source_name}/relationships` | Events reported by a source. |
| GET | `/correlations/graph/{entity_type}/{entity_id}/neighbors?depth=1..2` | Bounded graph neighborhood. |

## Source registry / migration (darknet sources subsystem)

| Method | Path | Purpose |
|---|---|---|
| GET | `/sources` | List sources with lifecycle status. |
| GET | `/sources/summary` | Counts by status. |
| GET | `/sources/migrations` | Pending migration candidates. |
| GET | `/sources/{source_id}` | Single source detail. |
| GET | `/sources/{source_id}/history` | Address history + crawl observations. |
| POST | `/sources/{source_id}/activate` | Set source ACTIVE. **[ADMIN]** |
| POST | `/sources/{source_id}/disable` | Set source DISABLED. **[ADMIN]** |
| POST | `/sources/migrations/{candidate_id}/confirm` | Confirm a migration. **[ADMIN]** |
| POST | `/sources/migrations/{candidate_id}/reject` | Reject a migration. **[ADMIN]** |
| POST | `/sources/{source_id}/health-check` | Schedule a health probe. **[ADMIN]** |

## Level 5 — cases & investigations

| Method | Path | Purpose |
|---|---|---|
| GET | `/cases` | List cases (optional `status` filter). |
| POST | `/cases` | Create a case (`title`, `description`, `analyst`). |
| GET | `/cases/{case_id}` | Case detail. |
| PATCH | `/cases/{case_id}` | Update case status (OPEN/IN_PROGRESS/RESOLVED/CLOSED). |
| POST | `/cases/{case_id}/items` | Attach an item (`item_type`, `item_ref`, `note`) to a case. |
| GET | `/investigations` | List saved investigations. |
| POST | `/investigations` | Create an investigation (title, optional IOC/finding/notes/analyst). |
| GET | `/investigations/{investigation_id}` | Investigation detail. |

## Level 5 — alerts

Alerts are derived from critical/high findings; `GET` syncs them from the
current findings on demand so the center is always live.

| Method | Path | Purpose |
|---|---|---|
| GET | `/alerts` | List alerts. Filters: `severity`, `status`; `limit` 1–500, `offset`. |
| PATCH | `/alerts/{alert_id}` | Update alert status (NEW/ACKNOWLEDGED/RESOLVED). |
| GET | `/alerts/unresolved-count` | Count of unresolved alerts (drives the top bar badge). |

## Level 5 — notes

| Method | Path | Purpose |
|---|---|---|
| POST | `/notes` | Create a note (`target_type`, `target_id`, `content`, `author`). Content is HTML-escaped server-side (max 10,000 chars). |
| GET | `/notes` | List notes for a target (`target_type`, `target_id`). |

## Level 5 — reports

| Method | Path | Purpose |
|---|---|---|
| POST | `/reports` | Generate a report (`report_type`, optional `hours`, `ioc_type`/`ioc_value`, `title`). |
| GET | `/reports` | List generated reports. |
| GET | `/reports/{report_id}` | Report detail. |
| GET | `/reports/{report_id}/export` | CSV export (`text/csv`). |

## Level 5 — knowledge base, research, AI, search

| Method | Path | Purpose |
|---|---|---|
| GET | `/knowledge` | Knowledge base catalog; `?q=` searches article content. |
| GET | `/knowledge/{article_id}` | Single article. |
| GET | `/research` | Research references catalog. |
| GET | `/ai/insights` | Deterministic, evidence-based insights (`hours`, 1–720). |
| GET | `/ai/ioc/{indicator_type}/{indicator_value}` | Per-IOC explanation. |
| GET | `/search` | Global search across findings/knowledge/research (`q`, `limit` 1–50). |
| GET | `/geo/distribution` | GeoIP distribution of source IPs. |
| GET | `/geo/markers` | Map markers for the live threat map. |
| GET | `/settings/collectors` | Collector status snapshot (enabled/disabled, schedule) for the dashboard. |

## Sharing — STIX 2.1 / TAXII 2.1

Served by `backend/app/sharing/taxii_server.py` (read-only). See
`docs/17-SHARING-STIX-TAXII.md`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/taxii/` | TAXII 2.1 discovery. |
| GET | `/osint-cti/` | API root info (default `TAXII_API_ROOT_PATH`). |
| GET | `/osint-cti/collections/` | Collections list. |
| GET | `/osint-cti/collections/{collection_id}/` | Collection detail. |
| GET | `/osint-cti/collections/{collection_id}/objects/` | STIX objects; TAXII filters (`match[severity]`, `match[indicator_type]`, `match[source_name]`, `match[event_id]`, `added_after`) + `limit`/`next` pagination. |
| GET | `/osint-cti/collections/{collection_id}/manifest/` | Object manifest. |

## Admin (mutation) endpoints

The `[ADMIN]` source-registry endpoints change source/migration state and are
protected by an opt-in shared API key:

- Set `API_KEY` (e.g. `API_KEY=change-me`) to enable; leave empty to keep the
  no-auth local workflow.
- Present the key as the `X-API-Key` header:
  `curl -X POST localhost:8000/sources/<id>/activate -H "X-API-Key: change-me"`
- Without a valid key these endpoints return `401`.
- Admin endpoints are also rate limited per client IP to
  `API_ADMIN_RATE_LIMIT_PER_MINUTE` (default 30); excess requests return `429`.
- Read endpoints (`GET /sources*`, `/findings*`, etc.) never require a key so
  the analyst dashboard works unauthenticated.

## Contract rules

- The API is read-only for findings; the persistence stage is the only writer.
- Collectors publish events; backend workers consume and process them.
- API schemas must be versioned before major changes.
- Authentication is intentionally opt-in so local/demo deployments stay
  unchanged; unauthenticated read APIs are a documented platform limitation.