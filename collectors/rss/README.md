# RSS / Security Blogs Collector

Owner: Member 1
Status: implemented + integrated

Collects articles from configured RSS/Atom feeds, sanitizes the content,
extracts and defangs indicators, deduplicates persistently and publishes a
shared `ObservationEvent` per article to the ingestion queue.

## Flow

```text
RSS feed (HTTP(S), SSRF-safe bounded fetch)
  -> feedparser parse
  -> article extraction (title / description / link / published_at / author)
  -> sanitize (ClearwebSanitizer)
  -> IOC extraction (IocExtractor) + defang (Defender)
  -> persistent dedup (RedisDeduplicator)
  -> RssPublisher -> cti:ingestion:events
```

## Configuration

Prefix: `RSS_`. See `.env.example` for the full list.

- `RSS_ENABLED` — master switch (default `true`).
- `RSS_FEED_URLS` — JSON array of feed URLs; source names are derived from
  the feed hostname/metadata.
- `RSS_FEEDS` — optional JSON array of `{"name": ..., "url": ...}` for
  explicit source identities (overrides `RSS_FEED_URLS` when set).
- `RSS_REDIS_*` — Redis host/port/queue/dedup key/timeouts.
- `RSS_REQUEST_TIMEOUT_SECONDS`, `RSS_MAX_RESPONSE_SIZE_BYTES`,
  `RSS_MAX_RETRIES`, `RSS_RETRY_BACKOFF_SECONDS` — bounded fetch policy.
- `RSS_SCHEDULE_INTERVAL_SECONDS` — Celery Beat interval (default 1800).

## Celery

- Task: `collectors.rss.tasks.collect_rss`
- Beat entry: `rss-collect`
- The task skips (logged) when disabled or when no feeds are configured.

## Notes

- The fetch is delegated to the clear-web fetcher (SSRF protection, response
  size cap, bounded retries) so RSS behaves like every other clear-web source.
- `articles.json` is no longer used as an integration mechanism.