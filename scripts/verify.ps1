# Pre-push verification for the OSINT CTI platform (Windows / PowerShell).
# Mirrors the backend job in .github/workflows/ci.yml so a green local run
# means a green CI run.
#
# Prerequisites:
#   - a Python environment with backend/requirements-dev.txt installed
#     (activate the venv first, or have ruff/mypy/pytest on PATH)
#   - PostgreSQL only if you want the darknet_sources + persistence suites to
#     actually execute instead of skip (docker compose up -d postgres)
#   - Redis is NOT required: ingestion tests use mocks.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    # Prefer the repo venv if present; otherwise fall back to PATH python.
    $py = "python"
    if (Test-Path "$root\.venv\Scripts\python.exe") { $py = "$root\.venv\Scripts\python.exe" }

    function Run([string]$Desc, [scriptblock]$Body) {
        Write-Host "==> $Desc"
        & $Body
        if ($LASTEXITCODE -ne 0) { throw "Failed: $Desc" }
    }

    Run "ruff check backend processing collectors" { & $py -m ruff check backend processing collectors }

    $env:PYTHONPATH = "backend"
    Run "mypy -p app -p collectors -p processing" { & $py -m mypy -p app -p collectors -p processing }

    Run "pytest backend/tests" { & $py -m pytest backend/tests }
    Run "pytest collectors/darknet_paste/tests" { & $py -m pytest collectors/darknet_paste/tests }
    Run "pytest collectors/feodo/tests" { & $py -m pytest collectors/feodo/tests }
    Run "pytest collectors/clearweb" { & $py -m pytest collectors/clearweb }
    Run "pytest collectors/darkweb/tests" { & $py -m pytest collectors/darkweb/tests }

    # DB-backed suites skip automatically when PostgreSQL is unreachable.
    Run "pytest collectors/darknet_sources/tests" { & $py -m pytest collectors/darknet_sources/tests }

    $env:INGESTION_REDIS_HOST = "localhost"
    Run "pytest processing/ingestion/tests" { & $py -m pytest processing/ingestion/tests }
    Remove-Item Env:INGESTION_REDIS_HOST -ErrorAction SilentlyContinue

    Run "pytest processing/tests" { & $py -m pytest processing/tests }

    Write-Host "All checks passed."
}
finally {
    Pop-Location
}