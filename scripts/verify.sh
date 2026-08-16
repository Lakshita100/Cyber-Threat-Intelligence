#!/usr/bin/env bash
# Pre-push verification for the OSINT CTI platform.
# Mirrors the backend job in .github/workflows/ci.yml so a green local run
# means a green CI run.
#
# Prerequisites:
#   - a Python environment with backend/requirements-dev.txt installed
#     (activate the venv first, or have ruff/mypy/pytest on PATH)
#   - PostgreSQL only if you want the darknet_sources + persistence suites to
#     actually execute instead of skip (docker compose up -d postgres)
#   - Redis is NOT required: ingestion tests use mocks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Prefer the repo venv if present; otherwise fall back to PATH python.
PY="python"
if [ -x "$ROOT/.venv/bin/python" ]; then PY="$ROOT/.venv/bin/python"; fi
if [ -x "$ROOT/.venv/Scripts/python.exe" ]; then PY="$ROOT/.venv/Scripts/python.exe"; fi

run() {
  printf '\n==> %s\n' "$*"
  "$@"
}

run "$PY" -m ruff check backend processing collectors

PYTHONPATH=backend run "$PY" -m mypy -p app -p collectors -p processing

run "$PY" -m pytest backend/tests

run "$PY" -m pytest collectors/darknet_paste/tests

run "$PY" -m pytest collectors/feodo/tests

run "$PY" -m pytest collectors/clearweb

run "$PY" -m pytest collectors/darkweb/tests

# DB-backed suites skip automatically when PostgreSQL is unreachable.
run "$PY" -m pytest collectors/darknet_sources/tests

INGESTION_REDIS_HOST=localhost run "$PY" -m pytest processing/ingestion/tests

run "$PY" -m pytest processing/tests

printf '\nAll checks passed.\n'