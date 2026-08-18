-- Idempotent provisioning of the platform database role and database.
--
-- The compose file assumes a ``cti`` superuser-equivalent role owning a ``cti``
-- database. Fresh volumes get this for free via POSTGRES_USER/POSTGRES_DB, but
-- pre-existing volumes may have been initialised with the default
-- ``postgres``/``postgres`` superuser. This script makes both states converge.
--
-- Run with: docker compose exec -T postgres psql -U postgres -f /provision.sql
-- or via scripts/provision-postgres.ps1 / scripts/provision-postgres.sh

-- 1) Create the cti role if missing; otherwise align its password/login.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cti') THEN
    CREATE ROLE cti LOGIN PASSWORD 'cti';
  ELSE
    ALTER ROLE cti WITH LOGIN PASSWORD 'cti';
  END IF;
END
$$;

-- 2) Create the cti database if missing (CREATE DATABASE cannot run inside a
--    transaction or DO block, so the statement is expanded via \gexec).
SELECT 'CREATE DATABASE cti OWNER cti'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'cti')\gexec

-- 3) Align ownership if the database already existed.
SELECT format('ALTER DATABASE cti OWNER TO cti')
WHERE EXISTS (SELECT 1 FROM pg_database WHERE datname = 'cti')\gexec

-- 4) Make the cti role the owner of the public schema it will use.
\connect cti
ALTER SCHEMA public OWNER TO cti;