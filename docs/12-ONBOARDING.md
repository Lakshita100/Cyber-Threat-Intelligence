# New Developer Onboarding

## Day 1

```bash
git clone <repo>
cd osint-cti-platform
python -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
docker compose up -d
```

Then run the test suite:

```bash
PYTHONPATH=backend pytest backend/tests
pytest processing/ingestion/tests processing/tests
```

Or the whole CI-equivalent suite via `scripts/verify.ps1` (Windows) /
`scripts/verify.sh` (Linux/macOS).

## Before coding

Read, in order:

1. `README.md` — overview, quickstart, how the pipeline works
2. `docs/03-REPOSITORY-RULES.md` — branch/PR/commit rules
3. `docs/04-DATA-CONTRACT.md` — the shared `ObservationEvent` contract (most
   important)
4. `docs/02-ARCHITECTURE.md` — how the five levels fit together
5. your module README (`collectors/*/README.md`, `processing/*/README.md`,
   `frontend/README.md`, etc.)
6. `docs/05-LEVEL3-CONTRACT.md` if you touch storage/correlation

## Working locally

Set up your environment: `cp .env.example .env` and adjust. Bring up the stack
with `docker compose up --build -d`, then verify `curl localhost:8000/health`
and `curl localhost:3000/api/findings?limit=1`.

Frontend dev server (hot reload, proxies `/api` to localhost:8000):
`cd frontend && npm install && npm run dev`.

## Before opening a PR

```bash
git status
git diff
scripts/verify.ps1          # ruff + mypy + all pytest suites (Windows)
```

Confirm that:

- no `.env` is committed
- no credentials are present
- schema changes are documented (data contract / API contract first)
- tests are included and passing
- your module uses shared models (`app.models.events.ObservationEvent`)
- `ruff` and `mypy` are clean (CI enforces them)

Follow the PR checklist in `docs/03-REPOSITORY-RULES.md` (what changed, why,
tests, screenshots for UI changes, breaking changes).