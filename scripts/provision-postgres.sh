#!/usr/bin/env sh
# Provision the cti role/database in a running postgres container.
# Usage: ./scripts/provision-postgres.sh
set -eu

echo "Provisioning cti role/database in the postgres container..."
docker compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 -f /provision.sql
echo "Provisioning complete."