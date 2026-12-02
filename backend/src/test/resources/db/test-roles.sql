-- Mirrors deploy/postgres/init/01-roles.sh: tests run as the same least-privilege runtime role as
-- production (no table ownership, NOBYPASSRLS), while Liquibase migrates as the owner.
CREATE ROLE paybridge_app LOGIN PASSWORD 'app-test-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO paybridge_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO paybridge_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO paybridge_app;
