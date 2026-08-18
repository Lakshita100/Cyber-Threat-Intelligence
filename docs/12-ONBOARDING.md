# New Developer Onboarding

## Day 1

```bash
git clone <repo>
cd osint-cti-platform
python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
docker compose up -d
```

Then run tests:

```bash
pytest
```

## Before coding

Read:

1. README
2. repository rules
3. data contract
4. architecture
5. your module README

## Before opening a PR

```bash
git status
pytest
```

Confirm that:

- no `.env` is committed
- no credentials are present
- schema changes are documented
- tests are included
- your module uses shared models
