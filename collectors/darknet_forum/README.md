# Darknet Forum Collector

Harvests posts from configured onion forums over the Tor SOCKS5 proxy and
publishes normalized intelligence events to the shared ingestion queue.

## Safety model

This is a **controlled, respectful crawler**, not an uncontrolled scraper:

- **Onion-only, fail-closed**: only `http(s)` URLs whose hostname ends in
  `.onion` are ever fetched, and every request goes through the configured Tor
  SOCKS5 proxy (`DARKNET_FORUM_TOR_SOCKS_URL`). Collection refuses to start if
  the Tor proxy cannot be reached.
- **Explicit configuration only**: the collector fetches exactly the forum
  URLs configured via `DARKNET_FORUM_FORUM_URLS` (or the named
  `DARKNET_FORUM_FORUMS`). It never discovers or crawls new forums.
- **Bounded pagination**: pagination links are followed only when they stay on
  the same forum host, and never more than `DARKNET_FORUM_MAX_PAGES_PER_FORUM`
  pages per forum per run.
- **Non-executing parsing**: HTML is parsed as data with `selectolax`; script
  and other executable content is never evaluated.

## Pipeline

```
Tor check -> fetch forum page -> parse posts -> sanitize -> IOC extraction
-> defang -> deduplicate -> normalize -> publish
```

- `fetcher.py` — Tor-proxied, size-bounded, retrying fetch (fail-closed).
- `parser.py` — heuristic structural extraction of posts, author, date, post
  URL, and next-page link.
- `collector.py` — orchestrates the pipeline and enforces crawl bounds.
- `publisher.py` — builds the shared `ObservationEvent` and pushes it to
  Redis (`cti:ingestion:events`).
- `tasks.py` — Celery beat task `collect_darknet_forum`, gated by
  `DARKNET_FORUM_ENABLED` and isolated through `run_collector`.

Each post becomes one `ObservationEvent` under the `darknet` source type.
Content is sanitized with the shared clear-web sanitizer, indicators are
extracted and defanged, and persistent Redis dedup prevents re-publishing
identical posts across runs.

## Configuration

Environment variables (prefix `DARKNET_FORUM_`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `DARKNET_FORUM_ENABLED` | `false` | Master switch for the beat task |
| `DARKNET_FORUM_TOR_SOCKS_URL` | `socks5h://tor:9050` | Tor SOCKS5 proxy |
| `DARKNET_FORUM_FORUM_URLS` | `[]` | JSON array of onion forum URLs |
| `DARKNET_FORUM_FORUMS` | `[]` | JSON array of `{"name","url"}` |
| `DARKNET_FORUM_MAX_PAGES_PER_FORUM` | `3` | Crawl budget per forum per run |
| `DARKNET_FORUM_SCHEDULE_INTERVAL_SECONDS` | `3600` | Beat interval |
| `DARKNET_FORUM_REDIS_DEDUP_KEY` | `cti:dedup:darknet_forum_hashes` | Dedup set key |

The collector is disabled by default; enable it only in environments where
forum harvesting is authorized.

## CLI

```bash
# Dry run (no Redis publish; still requires the Tor proxy)
PYTHONPATH=backend python -m collectors.darknet_forum --dry-run
```

## Tests

```bash
pytest collectors/darknet_forum/tests
```

Covers parsing, per-post author/date/URL extraction, pagination bounds,
cross-host pagination blocking, dedup across runs, defanging, per-forum error
isolation, and fail-closed behavior when Tor is unavailable.
