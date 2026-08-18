# Provision the cti role/database in a running postgres container.
# Usage: ./scripts/provision-postgres.ps1
$ErrorActionPreference = "Continue"

Write-Host "Provisioning cti role/database in the postgres container..."

# The superuser differs between volumes: fresh compose volumes use the cti
# role, pre-existing ones may keep the default postgres role. Try both.
$superusers = @("postgres", "cti")
$ran = $false
foreach ($user in $superusers) {
    docker compose exec -T postgres psql -U $user -v ON_ERROR_STOP=1 -f /provision.sql 2>$null
    if ($LASTEXITCODE -eq 0) {
        $ran = $true
        break
    }
}
if (-not $ran) {
    throw "Provisioning failed. Is the postgres container running?"
}
Write-Host "Provisioning complete."