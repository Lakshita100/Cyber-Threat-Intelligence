# Testing Strategy

## Unit tests

Every module gets tests.

```text
tests/
  unit/
  integration/
  fixtures/
```

Minimum collector tests:

- malformed HTML
- empty page
- missing title
- duplicate content
- invalid URL
- timeout
- Tor unavailable
- oversized response
- script/iframe/form sanitization
- IOC extraction
- defanging
- event schema validation

## Integration test

```text
fixture
 -> collector
 -> Redis
 -> consumer
```

No live darknet source is required for CI.

## Security test

The collector must prove that a failed Tor connection cannot cause a direct network fallback.

## CI

GitHub Actions should run:

```bash
python -m pytest
```

and lint/type checks as they are added.
