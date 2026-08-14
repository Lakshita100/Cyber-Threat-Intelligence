# Darknet Paste Sites — Team Member Guide

The Darknet Paste collector is one of the six collectors.

## Pipeline

```text
seed
 -> frontier
 -> Tor SOCKS5
 -> fetch
 -> parse
 -> sanitize
 -> IOC extraction
 -> defang
 -> deduplicate
 -> normalized event
 -> Redis
```

## Security requirements

The supplied architecture specifies:

- isolated/untrusted environment for scraping nodes
- strict egress rules
- SOCKS5 hostname resolution
- non-executing HTML parsing
- removal of scripts/iframes/forms/external resources before persistence
- isolated raw storage if raw snapshots are retained

## Important implementation rule

The collector must fail closed.

```text
Tor unavailable
      |
      +--> no direct request
      |
      +--> record error
      |
      +--> retry according to policy
```

## Recommended first milestone

Use a harmless local HTML fixture before any live source.

```text
tests/fixtures/sample_paste.html
```

Prove:

1. parser works
2. scripts do not execute
3. sanitization works
4. indicators are extracted
5. indicators are defanged
6. event validates
7. event reaches Redis

## Milestone status

```text
[ x ] 1. parser works
[ x ] 2. scripts do not execute
[ x ] 3. sanitization works
[ x ] 4. indicators are extracted
[ x ] 5. indicators are defanged
[ x ] 6. event validates
[ x ] 7. event reaches Redis (proven with live Tor, see below)
```

## Ingestion integration

Events published to Redis are consumed by the Celery ingestion worker in
`processing/ingestion/` (see its README). The worker drains the
`cti:ingestion:events` queue, validates each event against the shared
contract, and hands it to the processing layer.

```text
collector -> Redis (cti:ingestion:events)
         -> dispatch_ingestion_queue (Celery Beat)
         -> ingest_event -> processing
```

Unit tests live in `collectors/darknet_paste/tests/` and are covered in
`.github/workflows/ci.yml`.
