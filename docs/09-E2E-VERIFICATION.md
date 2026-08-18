# Multi-Source E2E Verification

This document records the end-to-end verification of the collector pipeline
with an honest, explicit separation between **fixture-based** evidence and
**live-source** evidence. No live result is claimed where only fixture tests
ran, and every live run below was executed against a real public source.

## What is verified

Each collector must produce events that:

1. conform to the shared `ObservationEvent` contract (schema round-trip),
2. carry defanged indicators in the platform vocabulary,
3. flow through the processing chain (`extract -> normalize -> enrich ->
   score`) into a valid `ProcessedEvent` with bounded risk scores and
   findings,
4. deduplicate persistently across collector runs.

## Fixture-based E2E (automated, always run in CI)

`processing/tests/test_multi_source_e2e.py` runs every collector against
controlled fixture content with in-memory dedup and a capture publisher, then
feeds the events through `process_event`:

| Collector | Fixture source | Events asserted | Pipeline asserted |
| --- | --- | --- | --- |
| clearweb | `collectors/clearweb/test_smoke.py::TEST_HTML` | 1 | findings >= 1, valid severity/score |
| feodo | inline blocklist record | 1 | findings >= 1 |
| otx | inline pulse | 1 | findings >= 1 |
| darknet_paste | inline paste HTML | 1 | findings >= 1 |
| rss | `collectors/rss/tests/fixtures/test_feed.xml` | 2 | findings >= 1 |
| darknet_forum | `collectors/darknet_forum/tests/fixtures/forum_page.html` | 3 | findings >= 1 |

Each test also validates the shared-contract round trip
(`ObservationEvent -> JSON -> model_validate`) and that every event source
type is preserved (`clearweb`, `rss`, `darknet`).

Run:

```bash
PYTHONPATH=backend pytest processing/tests/test_multi_source_e2e.py
```

## Live-source verification (manual, requires network)

Live runs were executed against real public sources with a capture publisher
in place of Redis. Redis publishing itself is not exercised without the
running service (see the docker compose stack for the full live path).

### RSS — The Hacker News (feeds.feedburner.com/TheHackersNews)

- Date: 2026-08-18
- Result: fetched the live feed, parsed **50 articles**, extracted IOC-bearing
  articles (e.g. one article yielded 1 indicator). Sanitization, defanging and
  dedup all ran on real content. Publishing required the capture publisher
  because no Redis instance was running locally.
- Evidence: `rss_article_processed` logs with `feed_url`,
  `record_id`, `indicator_count`; `LIVE RSS: 50 events published`.

### Feodo Tracker blocklist (feodotracker.abuse.ch)

- Date: 2026-08-18
- Result: fetched the live abuse.ch JSON blocklist, produced **5 events**
  (5 known botnet C2 IPs). Indicators were defanged correctly
  (`162[.]243[.]103[.]246`), record ids were stable
  (`feodo_162.243.103.246`), content hashes prefixed with `sha256:`.
- Evidence: `LIVE FEODO: 5 events published`.

### Dark web / onion sources

The dark web search, darknet paste and darknet forum collectors require the
Tor SOCKS5 proxy, which is only reachable through the docker compose stack.
Their live behavior is covered by the fail-closed guard (they refuse to start
without Tor) plus the fixture-based E2E tests; no live onion content is
claimed here.

## Full live stack E2E (docker compose)

The complete collector -> redis -> celery -> postgres -> neo4j -> API path is
exercised with the docker compose stack once services are running:

```bash
docker compose up --build -d
docker compose exec worker celery -A processing.ingestion.celery_app:celery_app inspect registered
```

Then confirm ingestion with:

```bash
docker compose exec redis redis-cli LLEN cti:ingestion:events
docker compose exec worker celery -A processing.ingestion.celery_app:celery_app \
    call processing.ingestion.tasks.dispatch_ingestion_queue
```

## Boundary statement

- Fixture E2E: **verified automatically** in CI on every push/PR.
- Live source (RSS, Feodo): **verified manually** on 2026-08-18; results
  recorded above.
- Live onion/Tor: **not exercised** locally (no Tor proxy); fail-closed
  behavior and fixture coverage apply.
