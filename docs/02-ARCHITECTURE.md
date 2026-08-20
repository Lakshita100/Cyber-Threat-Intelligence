# System Architecture

This document describes the platform as **implemented**. The system is
organized into five logical levels; each level's components, purpose, and how
they work are described below. The shared data contract between levels is
`backend/app/models/events.py` (`ObservationEvent`) — every collector emits it,
ingestion validates it, and everything downstream consumes it.

## End-to-end data flow

```text
collector -> Redis (cti:ingestion:events)
         -> dispatch_ingestion_queue (Celery Beat)
         -> ingest_event (validates ObservationEvent)
         -> process_event (extract -> normalize -> enrich -> score)
         -> persist_event (PostgreSQL + Neo4j, best-effort)
         -> correlation (on demand, Neo4j + findings)
         -> FastAPI -> React dashboard / STIX 2.1 / TAXII 2.1
```

## Level 1 — Ingestion (collectors)

**Purpose:** gather public threat data from clear-web and dark-web sources and
turn it into normalized, validated events.

**How it works:** every collector implements the same pipeline
`source -> fetch -> parse -> normalize -> publish` and emits a normalized
`ObservationEvent` to Redis via `RPUSH`. All collectors share:

- `collectors/common/base.py` — `BaseCollector` ABC and `run_collector` error
  isolation.
- `collectors/common/utils.py` — `defang_ip`, `defang_domain`, `compute_hash`.
- pydantic-settings config with a per-collector prefix (e.g. `DARKNET_PASTE_*`),
  an `<PREFIX>_ENABLED` master switch, persistent Redis dedup
  (`<PREFIX>_REDIS_DEDUP_KEY`), bounded retry/timeout settings, and a Celery
  Beat schedule interval.

Collectors:

| Component | Purpose | Notable behavior |
|---|---|---|
| `collectors/darknet_paste/` | Harvest onion paste sites | Tor SOCKS5, **fail-closed** (no direct fallback), non-executing parse (selectolax), sanitize, extract, defang, dedup. Live-verified. |
| `collectors/darknet_sources/` | Resilient **source registry** + crawler | PostgreSQL-backed lifecycle `DISCOVERED → VALIDATING → ACTIVE → DEGRADED → OFFLINE → MIGRATION_CANDIDATE → MIGRATED`; discovery providers, health checks, migration detection. See its README. |
| `collectors/darkweb/` | Dark-web search via onion search engines | Queries Ahmia/OnionLand/Torgle etc., caps results, fetches onion pages through Tor. |
| `collectors/darknet_forum/` | Controlled onion-forum harvester | Explicit `.onion` allow-list only, bounded pagination. **Disabled by default** (`DARKNET_FORUM_ENABLED=false`). |
| `collectors/feodo/` | Abuse.ch Feodo Tracker C2 blocklist | Fetches `ipblocklist.json`, builds defanged IP/domain indicators. |
| `collectors/clearweb/` | Generic clear-web scraper | SSRF-safe seeded fetches, size-capped, sanitized with `ClearwebSanitizer`. |
| `collectors/rss/` | RSS security-blog feeds | `feedparser`, one event per article, SSRF-safe. |
| `collectors/otx/` | AlienVault OTX pulses | Requires `OTX_API_KEY`; maps OTX types to the platform vocabulary. |

**Service boundaries:** collectors only publish normalized events. They never
write to the API, the database, or the graph.

## Level 2 — Processing

**Purpose:** transform raw collected content into structured, enriched,
scored intelligence.

**How it works:** the Celery worker consumes validated events from the
`cti.ingestion` queue and runs the pipeline in
`processing/ingestion/pipeline.py::process_event`:

```text
raw content
 -> extraction       re-runs IOC extraction on content, merges collector IOCs
 -> normalization    canonicalizes + dedupes values to one (type, value)
 -> enrichment       pluggable providers: NVD CVE lookup, MITRE ATT&CK
                     mapping, source reliability (never fail the pipeline)
 -> scoring          0-1 risk score (type weight + source reliability + CVSS),
                     severity low/medium/high at 0.5/0.8
 -> persist_event    writes ProcessedEvent to PostgreSQL and Neo4j
```

Components:

| Component | Purpose |
|---|---|
| `processing/ingestion/` | Boundary: `celery_app.py` (Celery app + Beat schedule), `tasks.py` (`dispatch_ingestion_queue`, `ingest_event`, `dead_letter_event`), `pipeline.py` (`process_event`). |
| `processing/extraction/` | `ExtractionService` re-runs `IocExtractor` on raw content, defangs, merges with collector-attached indicators. |
| `processing/normalization/` | `NormalizationService` canonicalizes values (lowercase domains/onion/email, strip) and dedupes. |
| `processing/enrichment/` | `SourceReliabilityProvider`, `CveMappingProvider` (NVD API 2.0 client with TTL cache), `AttackMappingProvider` (MITRE ATT&CK catalog + documented CVE→technique table). Providers are pluggable and never fail the pipeline. |
| `processing/scoring/` | `ScoringService` — deterministic risk score + severity. |
| `processing/persistence/` | `PostgresWriter` (idempotent `findings` inserts) and `GraphWriter` (MERGE-based semantic Neo4j graph). `persist_event` writes each store independently (best-effort). |
| `processing/sanitization/`, `deduplication/`, `nlp/` | Architecture stubs — see their READMEs; sanitization lives in the collectors, dedup in Redis + DB constraints, NLP is reserved. |

**Sanitization** (stripping scripts/iframes/event handlers and dangerous URL
schemes) happens inside each collector before content is stored, so no
executable HTML ever reaches persistence.

**Deduplication** is three-layered: Redis SET dedup on content hash (fail-closed
at collection time), a DB unique constraint
`uq_findings_event_indicator(event_id, indicator_type, indicator_value)`, and
`INSERT ... ON CONFLICT DO NOTHING` at write time.

## Level 3 — Storage and Correlation

**Purpose:** persist structured intelligence and derive explainable
relationships between findings.

### PostgreSQL (`processing/persistence/postgres.py`)

The relational store for analyst-facing intelligence:

- `findings` — one row per `(event, indicator)` with severity, risk score,
  enrichment JSONB (NVD + ATT&CK), source metadata.
- Source registry tables (`collectors/darknet_sources/registry/repository.py`):
  `sources`, `source_addresses`, `documents`, `crawl_observations`,
  `migration_candidates`.
- Level 5 tables (`backend/app/services/level5.py`): alerts, cases,
  investigations, notes, reports.

### Neo4j (`processing/persistence/graph.py`)

The semantic graph stores relationships:

```text
ObservationEvent -CONTAINS-> Indicator
ObservationEvent -REPORTED_BY-> Source
Indicator(cve)   -MAPPED_TO-> Vulnerability (NVD ok)
Indicator        -MAPPED_TO-> AttackPattern (evidence only)
```

Writes are MERGE-based on stable keys (see `docs/05-LEVEL3-CONTRACT.md`), so
re-ingestion is idempotent. Only evidence-backed edges are written.

### Correlation (`processing/correlation/`)

**Purpose:** explain to an analyst *why* two findings are related.

**How it works:** correlation is computed **on demand** from the graph
(`reader.py`, bounded/parameterized Cypher) and merged with persisted findings.
Each relationship gets a score that is the sum of named contributions
(see `docs/15-LEVEL3-CORRELATION.md`): `shared_indicator` 0.50,
`same_vulnerability` 0.15, `shared_technique` 0.15, `temporal_proximity` 0.15,
`co_occurrence` 0.10, `source_diversity` 0.15/extra source (max 2), capped at
1.0. Every point of score carries a concrete `evidence` string.

## Level 4 — Sharing (STIX 2.1 / TAXII 2.1)

**Purpose:** expose persisted intelligence to external consumers in an
industry-standard format.

**How it works:** `backend/app/sharing/` maps findings to STIX 2.1 objects with
deterministic ids (uuid5 over the platform key), defangs values back to
machine-readable form, and serves them through a read-only TAXII 2.1 server:

- `GET /taxii/` — discovery
- `GET /osint-cti/` — api root
- `GET /osint-cti/collections/`, `/collections/{id}/`, `/objects/`, `/manifest/`

Only entities backed by platform evidence are exported — `ThreatActor`,
`Malware`, `Campaign`, `Tool` are reserved and never fabricated. See
`docs/17-SHARING-STIX-TAXII.md`.

## Level 5 — Presentation (FastAPI + React)

**Purpose:** let analysts query, investigate, and visualize the intelligence.

### API (`backend/app/main.py`)

FastAPI app "OSINT CTI Platform" (v0.1.0), served by uvicorn on :8000, with 18
routers (see `docs/09-API-CONTRACT.md` for the full inventory):

- **Read/analyst:** `/findings`, `/dashboard`, `/iocs`, `/threats`, `/alerts`,
  `/reports`, `/knowledge`, `/research`, `/ai`, `/search`, `/geo`,
  `/correlations`, `/settings`.
- **Level 5 CRUD:** `/cases`, `/investigations`, `/notes`.
- **Source registry:** `/sources` (admin mutations gated by `X-API-Key` +
  rate limit).
- **Sharing:** `/taxii/`, `/osint-cti/`.

`GET /health` reports liveness (used by the docker healthcheck). Interactive
docs are at `/docs`. The API is read-oriented; the persistence stage is the
only writer.

### Frontend (`frontend/`)

React 18 + TypeScript + Vite dashboard (see `frontend/README.md`): summary
cards, findings table, IOC search, correlation graph, live threat map
(Leaflet), AI insights, reports, knowledge base, research references, alert
center, cases, investigations, and settings. In production it is served by
nginx (:3000) which proxies `/api` to the `api` service.

## Service boundaries

```text
collector -> queue -> processing -> storage -> API -> frontend
```

- Collectors publish normalized events; they do not modify frontend state or
  duplicate backend business logic.
- Processing is the only writer to PostgreSQL/Neo4j.
- The API is read-oriented (except the source-registry admin mutations).
- Darknet-related collectors fail closed through Tor.