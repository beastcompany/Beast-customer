# BEAST Phase 1 recovery review package

This package contains:
- `server/database/migrations/003_customer_auth.sql`
- `server/src/migrate.js`

IMPORTANT:
1. Migration 003 is a reconstruction from the files supplied for review. It is not the original missing Phase 1 artifact.
2. The runner defaults to READ-ONLY status mode.
3. It changes the database only when invoked with `--apply`.
4. `--apply` applies schema.sql and migrations 001, 002, 003, and 004 in order, skipping migrations already recorded in `schema_migrations`.
5. Do not use `--apply` until you have verified a current Neon backup and reviewed the migration SQL.
6. The existing migration 002 contains role/grant operations and may require database-owner privileges.
7. This package does not include `.env`, credentials, or secrets.
