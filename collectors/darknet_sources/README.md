# Resilient Darknet Paste Source Subsystem

A production-oriented subsystem that treats darknet paste sources as dynamic
data managed by a persistent Source Registry — no single hard-coded `.onion`
URL is required for the system to keep working.

## Why it exists

Darknet sources move. They go offline, change addresses, and get replaced.
The `darknet_paste` collector handles the transport/sanitization/extraction
mechanics for one configured site. This subsystem adds the *lifecycle*
around sources so a dead or relocated source never takes the pipeline down.

## Pipeline

```text
Discovery -> Validation -> Source Registry -> Crawler Worker
   -> Tor SOCKS5 -> source -> Safe capture -> Sanitization
   -> Generic/Custom parser -> Dedup -> Evidence-preserving SourceDocument
   -> shared ObservationEvent -> existing ingestion pipeline
```

## What it provides

- **Source Registry** (`registry/repository.py`): PostgreSQL-backed
  persistence with full history, sharing the platform's existing `postgres`
  service so the Celery worker and the FastAPI API read and write one
  coherent, durable registry. Sources have a lifecycle status:
  `DISCOVERED`, `VALIDATING`, `ACTIVE`, `DEGRADED`, `OFFLINE`,
  `MIGRATION_CANDIDATE`, `MIGRATED`, `BLOCKED`, `DISABLED`.
  Historical addresses are never deleted; migration is recorded as a
  relationship, not a deletion. Schema is created idempotently via
  `init_schema` (matching the `PostgresWriter` convention; the project has no
  Alembic migration framework).
- **Discovery** (`discovery/`): pluggable providers (`configured` seed URLs,
  `seed_file`) that propose candidates. Discovery never auto-activates.
- **Candidate validation** (`discovery/validator.py`): passive structural
  checks (scheme, host, .onion validity, type, parser compatibility).
- **Parsing** (`parsers/`): `BaseParser` interface, `GenericPasteParser`,
  and a `ParserRegistry` for configuration-driven parser selection.
- **Sanitization** (`sanitization.py`): reuses the proven
  `DarknetPasteSanitizer`; raw and sanitized content are kept separate and
  evidence is preserved.
- **Evidence-preserving extraction** (`extraction.py`): deterministic IOC
  extraction (IPv4/IPv6/domain/URL/email/hashes/CVE/onion) with provenance
  spans; keeps raw, normalized and defanged values. Extraction never implies
  malice.
- **Health lifecycle** (`health/`): ACTIVE -> DEGRADED -> OFFLINE from
  consecutive failures, with recovery on success. Thresholds are
  configurable, never constants.
- **Migration detection** (`migration/`): title similarity + structural
  fingerprint identify when a source has moved. Old source is marked
  `MIGRATED` (history kept), the new address becomes active — no silent
  overwrite, no code change required.
- **Transport** (`transport/`): fail-closed `TorTransport` reusing the
  collector fetcher, plus a `FakeTransport` for offline/CI runs.
- **Celery tasks** (`tasks.py`): `discover_sources`, `crawl_source`,
  `health_check_source`, `investigate_migration` registered on the shared
  `cti` app with idempotency and backoff.
- **API** (`backend/app/api/sources.py`): read (registry, history,
  migrations) and admin (activate/disable/confirm/reject/health-check)
  endpoints under `/sources`.

## Offline fixture mode

Set `DARKNET_SOURCES_TOR_SOCKS_URL=__offline__` and provide responses through
`FakeTransport` to run the whole pipeline without a live Tor connection.
Fixtures live in `tests/fixtures/`:

- `paste_basic.html` — normal paste with indicators
- `paste_malformed.html` — broken markup
- `paste_malicious_html.html` — scripts/iframes/forms to be removed
- `paste_duplicate.html` — same content for dedup tests
- `migrated_source_old.html` / `migrated_source_new.html` — migration flow

## Running tests

```text
DARKNET_SOURCES_TEST_DATABASE_URL=postgresql://cti:cti@postgres:5432/cti \
  pytest collectors/darknet_sources/tests
```

The registry tests run against real PostgreSQL (the default DSN resolves
inside the docker network). They are skipped, not failed, when the test
database is unreachable so host-side `pytest` runs stay green. On Windows
hosts run them inside the worker container
(`docker compose exec -T worker python -m pytest collectors/darknet_sources/tests`)
since a local PostgreSQL usually shadows `127.0.0.1:5432`.

The end-to-end migration acceptance test in `test_e2e.py` exercises the full
lifecycle offline (FakeTransport) while persisting to PostgreSQL.

## Configuration

All values are configurable via `DARKNET_SOURCES_*` environment variables
(see `.env.example`): Tor proxy, timeouts, size limits, the shared
PostgreSQL URL (`DARKNET_SOURCES_POSTGRES_URL`), Redis queue, health
thresholds, discovery providers, migration thresholds and seed URLs.
No source-specific value is hard-coded.
