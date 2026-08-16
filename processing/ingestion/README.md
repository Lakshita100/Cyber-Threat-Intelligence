# Ingestion layer

Implements the boundary between collectors and downstream processing,
as described in `docs/02-ARCHITECTURE.md` (``collector -> queue -> processing``).

## Responsibilities

- Consume normalized ``ObservationEvent`` payloads published by collectors.
- Validate each event against the shared data contract
  (``backend/app/models/events.py``).
- Hand validated events to the processing pipeline.

## How it works

Collectors publish normalized events to a Redis source queue
(``cti:ingestion:events``) using ``RPUSH`` (see
``collectors/darknet_paste/publisher.py``).

A Celery Beat schedule runs ``dispatch_ingestion_queue`` periodically; it
``LPOP``s raw events from the source queue and delivers each one as a
Celery task (``ingest_event``) on the ``cti.ingestion`` queue. The
``ingest_event`` task validates the payload against ``ObservationEvent``
and chains it into the processing pipeline.

## Processing pipeline

``ingest_event`` chains two tasks for every validated event:

1. ``processing.pipeline.process_event`` - runs the full chain
   (extraction -> normalization -> enrichment -> scoring) and emits a
   ``ProcessedEvent`` payload:
   - ``processing/extraction`` - re-runs IOC extraction on raw content and
     merges with collector-attached indicators.
   - ``processing/normalization`` - canonicalizes values and deduplicates.
   - ``processing/enrichment`` - adds source reliability and CVE mapping
     via pluggable providers.
   - ``processing/scoring`` - computes a per-finding and per-event risk
     score (0-1) and severity.
2. ``processing.persistence.persist_event`` - writes the ``ProcessedEvent``
   into PostgreSQL (``findings`` table) and Neo4j
   (``ObservationEvent`` -> ``Indicator`` graph). Best-effort: each store
   is written independently and failures are retried by Celery.

## Running

With Redis running (``docker compose up redis``):

```text
celery -A processing.ingestion.celery_app:celery_app worker --beat -l info -Q cti.ingestion,celery
```

Or via Docker Compose:

```text
docker compose up --build worker
```

The worker needs PostgreSQL and Neo4j reachable for the persistence stage
(``docker compose up postgres neo4j``).

## Tests

```text
pytest processing/ingestion/tests processing/tests
```