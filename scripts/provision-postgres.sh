#!/usr/bin/env sh
# Provision the cti role/database in a running postgres container.
# Usage: ./scripts/provision-postgres.sh
set -eu

echo "Provisioning cti role/database in the postgres container..."

# The superuser differs between volumes: fresh compose volumes use the cti
# role, pre-existing ones may keep the default postgres role. Try both.
for user in postgres cti; do
    if docker compose exec -T postgres psql -U "$user" -v ON_ERROR_STOP=1 -f /provision.sql; then
        echo "Provisioning complete."
        exit 0
    fi
done

echo "Provisioning failed. Is the postgres container running?" >&2
exit 1