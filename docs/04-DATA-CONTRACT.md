# Shared Data Contract

This is the most important contract in the repository.

Every collector must produce a normalized event.

## Observation Event

```json
{
  "schema_version": "1.0",
  "event_id": "uuid",
  "source": {
    "name": "darknet_paste",
    "type": "darknet",
    "url": "hxxp://example[.]onion/paste/1"
  },
  "collected_at": "2026-08-13T00:00:00Z",
  "record": {
    "record_id": "source-specific-id",
    "title": "Example",
    "content_clean": "sanitized content",
    "published_at": null,
    "author": null
  },
  "indicators": [],
  "content_hash": "sha256:...",
  "collector_version": "0.1.0"
}
```

## Indicator

```json
{
  "type": "ipv4",
  "value": "192[.]0[.]2[.]10",
  "confidence": 0.99,
  "defanged": true
}
```

Allowed initial indicator types:

- ipv4
- ipv6
- domain
- url
- md5
- sha1
- sha256
- cve
- onion
- email

## Contract rule

Collectors extract and normalize evidence.

They do not claim an indicator is malicious merely because it was found.

Enrichment and risk scoring are downstream responsibilities.
