# Darknet Paste Sites Collector

Owner: Member 1 / Darknet collector owner
Status: implemented (fixture-tested, live ingestion verified via Tor/Redis)

The Darknet Paste Sites collector gathers intelligence from approved darknet
paste-site sources, normalizes it into the shared `ObservationEvent`, and
publishes it to the ingestion queue.

## Security requirements

- Uses the approved Tor SOCKS5 route (`socks5h://tor:9050`).
- Fails closed: if Tor is unavailable the collector stops; it never falls
  back to direct internet connectivity.
- Parses HTML without executing content (selectolax, non-executing parser).
- Sanitizes collected content before publishing: removes scripts, iframes,
  forms, objects, embeds, style/link/meta, media elements, unsafe URL
  schemes (`javascript:`, `vbscript:`, `data:`, `file:`), and inline event
  handlers.
- Never logs raw collected content or secrets.
- Treats all external content as untrusted.

## Pipeline

```text
Frontier
  -> Tor SOCKS5 healthcheck
  -> Fetch (timeouts, response-size limit, retries)
  -> Parse (non-executing)
  -> Sanitize
  -> IOC extraction
  -> Defang
  -> Deduplication (content hash)
  -> Normalize into ObservationEvent
  -> Publish to Redis
```

## Module layout

```text
collectors/darknet_paste/
  collector.py      – pipeline orchestrator
  config.py         – pydantic-settings configuration
  dedupe.py         – content-hash deduplication
  defanger.py       – defang indicator representations
  errors.py         – domain error types
  fetcher.py        – Tor SOCKS5 aware fetching
  frontier.py       – seed/URL queue management
  healthcheck.py    – Tor availability check (fail closed)
  ioc_extractor.py  – indicator extraction
  models.py         – source-specific models
  parser.py         – non-executing HTML parsing
  publisher.py      – build ObservationEvent and publish to Redis
  sanitizer.py      – remove dangerous HTML before persistence
  tests/            – unit tests
```

## Configuration

Environment variables (prefix `DARKNET_PASTE_`), see `.env.example`:

- `DARKNET_PASTE_TOR_SOCKS_URL`
- `DARKNET_PASTE_REDIS_HOST` / `DARKNET_PASTE_REDIS_PORT`
- `DARKNET_PASTE_REDIS_QUEUE`
- `DARKNET_PASTE_SEED_URLS`
- `DARKNET_PASTE_MAX_RESPONSE_SIZE_BYTES`
- `DARKNET_PASTE_REQUEST_TIMEOUT_SECONDS`

## Running the pipeline

```bash
PYTHONPATH=.:backend python -m collectors.darknet_paste
```

The collector requires `backend/` on `PYTHONPATH` so the shared
`ObservationEvent` model under `app.models.events` can be imported, and
requires a running Tor proxy (`tor:9050`) and Redis.

Events land in the Redis source queue `cti:ingestion:events` and are
consumed by the Celery ingestion worker (`processing/ingestion`).

## Tests

```bash
PYTHONPATH=. pytest collectors/darknet_paste/tests
```

Tests use the synthetic fixture `tests/fixtures/sample_paste.html`; no live
sources and no Tor connection are required. All indicators extracted are
defanged before publishing. Publishing requires a running Redis only in
integration runs, not in the unit tests.