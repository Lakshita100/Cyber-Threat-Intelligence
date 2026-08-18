# Provision the cti role/database in a running postgres container.
# Usage: ./scripts/provision-postgres.ps1
$ErrorActionPreference = "Stop"

Write-Host "Provisioning cti role/database in the postgres container..."
docker compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 -f /provision.sql
if ($LASTEXITCODE -ne 0) {
    throw "Provisioning failed (exit $LASTEXITCODE). Is the postgres container running?"
}
Write-Host "Provisioning complete."