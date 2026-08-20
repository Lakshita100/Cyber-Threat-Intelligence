# Deduplication

**Status:** architecture placeholder — implemented across three layers.

## Purpose

Prevent the same intelligence from being collected, processed, or stored more
than once — across collector runs, redeliveries, and overlapping sources.

## How it works (three layers)

1. **Collection-time, fail-closed Redis dedup** — each collector maintains a
   Redis SET (`<PREFIX>_REDIS_DEDUP_KEY`, e.g. `cti:dedup:paste_hashes`) keyed
   on a `content_hash` of the collected record
   (`collectors/darknet_paste/dedupe.py` implements `RedisDeduplicator` and the
   `content_hash` helper; other collectors reuse the pattern). If Redis is
   unreachable the collector **fails closed** rather than risk duplicates.
2. **DB unique constraint** — `uq_findings_event_indicator(event_id,
   indicator_type, indicator_value)` on the `findings` table guarantees
   uniqueness at the row level regardless of upstream behavior.
3. **Idempotent writes** — `PostgresWriter` uses
   `INSERT ... ON CONFLICT DO NOTHING`, and the Neo4j `GraphWriter` uses
   MERGE on stable keys, so redelivery updates `last_seen_at` only.

## Reconciliation

If duplicates were inserted before the constraint existed, see the cleanup
query in `docs/14-OPERATIONS-RUNBOOK.md` §5.