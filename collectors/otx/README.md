# AlienVault OTX Collector

Owner: Member 1

Status: IMPLEMENTED + TESTED

Fetches subscribed pulses from the AlienVault OTX API
(`/api/v1/pulses/subscribed`), maps OTX indicator types onto the platform
vocabulary (IPv4/IPv6/domain/hostname/URL/email/hash/CVE), defangs values,
deduplicates, and publishes normalized `ObservationEvent`s to the shared
Redis ingestion queue (`cti:ingestion:events`).

## Configuration (`OTX_` env prefix)

- `OTX_API_KEY` — OTX API key (required; fetch raises if empty)
- `OTX_API_BASE_URL` — default `https://otx.alienvault.com/api/v1/pulses/subscribed`
- `OTX_PAGE_SIZE`, `OTX_MAX_PAGES` — pagination limits
- `OTX_REDIS_HOST`, `OTX_REDIS_PORT`, `OTX_REDIS_QUEUE`
- `OTX_REQUEST_TIMEOUT_SECONDS`, `OTX_MAX_RETRIES`, `OTX_RETRY_BACKOFF_SECONDS`

## Run

```text
python -m collectors.otx
```

## Tests

```text
pytest collectors/otx/tests
```