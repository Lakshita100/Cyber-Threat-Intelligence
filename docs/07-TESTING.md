# Testing Strategy

The repository uses pytest for Python and Vitest + React Testing Library for the
frontend. All tests run in CI (`.github/workflows/ci.yml`); run them locally
with `scripts/verify.ps1` / `scripts/verify.sh` (mirrors CI).

## Layout

```text
backend/tests/                  FastAPI + services + sharing unit tests
processing/ingestion/tests/     ingestion tasks
processing/tests/               pipeline, enrichment, scoring, persistence,
                                correlation, multi-source fixture E2E
collectors/<name>/tests/        per-collector unit + fixture tests
frontend/src/pages/*.test.tsx   page tests (Vitest + RTL)
tests/e2e/, tests/integration/  placeholders (real suites live inline,
                                e.g. processing/tests/test_multi_source_e2e.py)
tests/fixtures/                 shared synthetic fixtures (sample_paste.html)
data/fixtures/, data/labelled/  synthetic inputs / evaluation datasets
```

## How to run

```bash
# backend + processing
PYTHONPATH=backend pytest backend/tests
pytest processing/ingestion/tests processing/tests

# per-collector suites (fixture-based, no live network needed)
pytest collectors/darknet_paste/tests collectors/feodo/tests
pytest collectors/rss/tests collectors/otx/tests
pytest collectors/clearweb/tests collectors/darkweb/tests
pytest collectors/darknet_forum/tests

# darknet sources registry (needs PostgreSQL; skipped when unreachable)
DARKNET_SOURCES_TEST_DATABASE_URL=postgresql://cti:cti@localhost:5432/cti \
  pytest collectors/darknet_sources/tests

# multi-source fixture E2E: every collector -> process_event
PYTHONPATH=backend pytest processing/tests/test_multi_source_e2e.py

# frontend
cd frontend && npm test
```

## Minimum collector test coverage

- malformed HTML, empty page, missing title
- duplicate content (dedup)
- invalid URL, timeout, oversized response
- Tor unavailable (must not cause a direct fallback — the fail-closed security test)
- script/iframe/form sanitization
- IOC extraction and defanging
- event schema validation against the shared `ObservationEvent` model

## Integration / E2E

- **Fixture E2E** (`processing/tests/test_multi_source_e2e.py`): runs every
  collector against controlled fixtures with a capture publisher, then feeds
  events through `process_event` and asserts valid findings. Always run in CI;
  no live source required.
- **Live-source E2E**: manual, recorded in `docs/09-E2E-VERIFICATION.md`
  (RSS + Feodo verified against real feeds on 2026-08-18; Tor-based collectors
  verified only via fixtures — fail-closed guards prevent live onion testing
  without the compose stack).
- **Source registry tests** (`collectors/darknet_sources/tests/`): exercise real
  PostgreSQL — shared state (worker write visible through the `/sources` API)
  and restart persistence. Skipped when no test DB is reachable; CI provisions
  a `postgres` service and runs them for real.

## Security tests

- The fail-closed Tor test proves a failed Tor connection cannot cause a direct
  network fallback.
- Sanitizer tests prove scripts/iframes/forms/event handlers are removed.
- Correlation tests verify parameterized, bounded graph queries.

## Lint / type-check

```bash
ruff check backend processing collectors
mypy -p app -p collectors -p processing
```

`ruff.toml` and `mypy.ini` at the repo root define the rules (mypy is strict).

## CI

GitHub Actions runs: `pip install -r backend/requirements-dev.txt`, `ruff`,
`mypy`, `pip-audit` (dependency security), all pytest suites (with
Postgres/Redis/Neo4j service containers), and the frontend build + tests +
`npm audit`. The pre-push hook (`scripts/install-hooks.*`) runs the same checks
before pushing.