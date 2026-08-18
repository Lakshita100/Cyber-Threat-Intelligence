# Collectors

All collectors follow the same conceptual contract:

```text
source -> fetch -> parse -> normalize -> publish
```

Each collector must produce the shared `ObservationEvent`.

Collectors:

- `feodo/`
- `rss/`
- `otx/`
- `clearweb/`
- `darknet_paste/`
- `darknet_forum/`

The resilient source subsystem lives in `darknet_sources/` and manages the
lifecycle of darknet paste sources (registry, health, migration, discovery)
while reusing `darknet_paste/` for transport, sanitization and IOC
extraction. See `darknet_sources/README.md`.

## Implementation status

| Collector | Status | Celery task | Beat schedule | Publisher | Persistent dedup |
|---|---|---|---|---|---|
| `darknet_paste/` | Implemented, live verified | via ingest pipeline | — | `RedisPublisher` | `RedisDeduplicator` |
| `darknet_sources/` | Implemented | `discover_sources`, `crawl_active_sources`, `health_check_active_sources`, `investigate_migration` | yes | `SourceEventPublisher` | content hashes |
| `feodo/` | Implemented, integrated | `collectors.feodo.tasks.collect_feodo` | `FEODO_SCHEDULE_INTERVAL_SECONDS` (3600) | `FeodoPublisher` | `RedisDeduplicator` |
| `clearweb/` | Implemented, integrated | `collectors.clearweb.tasks.collect_clearweb` | `CLEARWEB_SCHEDULE_INTERVAL_SECONDS` (1800) | `ClearwebPublisher` | `RedisDeduplicator` |
| `otx/` | Implemented, integrated | `collectors.otx.tasks.collect_otx` | `OTX_SCHEDULE_INTERVAL_SECONDS` (3600) | `OtxPublisher` | `RedisDeduplicator` |
| `darkweb/` | Implemented, integrated | `collectors.darkweb.tasks.collect_darkweb` | `DARKWEB_SCHEDULE_INTERVAL_SECONDS` (86400) | `DarkwebPublisher` | `RedisDeduplicator` |
| `rss/` | Implemented, integrated | `collectors.rss.tasks.collect_rss` | `RSS_SCHEDULE_INTERVAL_SECONDS` (1800) | `RssPublisher` | `RedisDeduplicator` |
| `darknet_forum/` | Implemented, integrated | `collectors.darknet_forum.tasks.collect_darknet_forum` | `DARKNET_FORUM_SCHEDULE_INTERVAL_SECONDS` (3600) | `ForumPublisher` | `RedisDeduplicator` |

## Configuration

Every collector reads its configuration through a `pydantic-settings`
`BaseSettings` class with a dedicated env prefix and an optional `.env` file.
See `.env.example` at the repository root for the full variable list.

Common settings every integrated collector honours:

- `<PREFIX>_ENABLED` — master switch; `false` makes the beat task skip
  collection entirely (returns 0 without contacting any source).
- `<PREFIX>_REDIS_QUEUE` — the shared ingestion queue
  (`cti:ingestion:events`).
- `<PREFIX>_REDIS_DEDUP_KEY` — the Redis SET used for persistent content
  deduplication.
- `<PREFIX>_REDIS_CONNECT_TIMEOUT_SECONDS` / `<PREFIX>_REDIS_TIMEOUT_SECONDS`
  — Redis socket timeouts (fail-closed).
- `<PREFIX>_REQUEST_TIMEOUT_SECONDS`, `<PREFIX>_MAX_RETRIES`,
  `<PREFIX>_RETRY_BACKOFF_SECONDS` — bounded fetch retry policy.
- `<PREFIX>_SCHEDULE_INTERVAL_SECONDS` — how often Celery Beat runs the
  collector task.

Collectors that require credentials gate on an empty credential
(`OTX_API_KEY`, `DARKWEB_SEARCH_QUERY`) and log `..._skipped` instead of
failing the beat task. Secrets are only ever read from the environment and
never logged.
