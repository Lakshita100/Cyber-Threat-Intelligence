# Enrichment Stage

Adds external context to indicators and events before scoring. Providers are
pluggable and never fail the pipeline; a provider error is logged and the
event continues.

## Providers

- `source_reliability` - heuristic reliability baseline from source type.
- `cve_mapping` - real CVE metadata (CVSS, severity, description, references)
  from the NVD API 2.0 via `processing/enrichment/nvd.py`. Responses are
  cached for `NVD_CACHE_TTL_SECONDS` to respect rate limits; failures degrade
  to an `error` marker.

## Configuration

All settings use the `NVD_` prefix (see `.env.example`). An optional NVD API
key (`NVD_API_KEY`) raises the rate limit; without one the API is usable but
slower under load.

## Tests

```text
pytest processing/tests/test_enrichment.py processing/tests/test_nvd.py
```