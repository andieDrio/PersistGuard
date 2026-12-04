# Dedicated suppression regression database

Verified prior baseline: commit 8761859, 76 backend tests passed, migration 0024 at head and Alembic check clean (operator logs). Operator logs dated 2026-11-28 confirm scenarios A01–E03 passed 20/20 in 2.433 s and full regression passed 96/96 in 6.872 s, no skips or failures. Migration 0024 at head, Alembic check and Python compilation passed. Two psycopg ResourceWarnings and a Starlette/httpx deprecation warning remain. Local Git SHA is not printed in the supplied run log. Do not mark production readiness verified.

Use a new empty database named persistguard_regression, owned by a dedicated non-superuser login. Never reuse persistguard or persistguard_test. In psql as postgres, inspect existing roles/databases first; if either name already exists, stop and inspect rather than overwrite. Create role with CREATE ROLE persistguard_regression LOGIN; set its password interactively with \\password persistguard_regression; then CREATE DATABASE persistguard_regression OWNER persistguard_regression; . Do not store credentials in Git. Set both PERSISTGUARD_DATABASE_URL and PERSISTGUARD_TEST_DATABASE_URL to the new database in a dedicated shell, verify actual database and user via SQL, run alembic upgrade head, alembic check, then unittest discover -s tests -v. Stop other workers against this database. No existing database is modified.

Tests use synthetic startup reports and real worker transactions. Equal scan completion timestamps deliberately hold baseline comparisons stable for most scenarios; A02 uses increasing timestamps and a warm-up scan because baseline_status participates in the fingerprint. C01 uses independent workers and a barrier, not a deterministic lock-acquisition hook. Tests require an empty organizations table and clean up only their fixture tenants. Target 96 tests, no skips or failures. Live VM validation remains pending.

## 2026-12-02 verified local regression run

- Existing database and dedicated non-superuser owner were inspected and authenticated before use; no existing database was overwritten or recreated.
- Applied Alembic revisions `0025_tenant_groups_categories` and `0026_alert_resolution_audit`; final revision is `0026_alert_resolution_audit` (head). `alembic check`: `No new upgrade operations detected`.
- Both `PERSISTGUARD_DATABASE_URL` and `PERSISTGUARD_TEST_DATABASE_URL` must target the isolated `persistguard_regression` database. Setting only the test URL is insufficient for AUTH provisioning and Stage A/Stage B database fixture setup.
- `tests.test_case_findings`: 1/1 passed. Full backend `python -m unittest discover -s tests -v`: **206 tests passed, 0 failures, 0 errors, 34.506 seconds**.
- Keep credentials out of source control; use secure interactive entry and clear `PGPASSWORD` and both database URL environment variables after testing. Do not point this procedure at Stage B candidate or production databases.


## 2026-12-02 account lifecycle PostgreSQL regression run

- Created a temporary PostgreSQL 18.6 cluster on loopback only, with an isolated
  `persistguard_regression` database owned by a dedicated role verified as
  `NOSUPERUSER`, `NOCREATEDB`, and `NOCREATEROLE`. This temporary cluster is not
  the existing local PostgreSQL service or the Stage B candidate database.
- Applied Alembic through `0027_user_account_lifecycle`; verified both lifecycle
  columns (`is_active NOT NULL DEFAULT true`, `auth_changed_at NOT NULL DEFAULT now()`)
  and confirmed the active migration revision. `alembic check` reported no new
  upgrade operations.
- PostgreSQL-backed authentication, management, readiness and lifecycle checks
  were run with both `PERSISTGUARD_DATABASE_URL` and
  `PERSISTGUARD_TEST_DATABASE_URL` pointed only at this temporary regression DB.
  The full pytest run passed: 223 tests and 93 subtests. A dedicated PostgreSQL
  lifecycle integration test verifies deactivation, stale-token rejection after
  reactivation, and fresh-token acceptance. `unittest discover -s tests -q` also
  completed 223 tests with `OK` (exit code 0).
- Dashboard management GUI suite: 14/14 passed, including tenant account role
  and activation/deactivation controls.
- Stop and remove the temporary cluster after final verification. Never reuse this
  procedure against Stage B candidate or production databases.
