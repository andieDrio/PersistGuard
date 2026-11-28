# Database lifecycle hardening

Baseline: 3337e05; operator diagnostic 96/96 in 27.598 seconds, two psycopg ResourceWarnings at interpreter shutdown. Allocation traceback absent; cached engine is a candidate, not a proven exclusive cause.

The process-local manager serializes engine creation and retains engines by URL until the last application lifespan exits. URL changes are not a hot-reload feature: old pools remain owned until a quiescent boundary to avoid interrupting consumers. Alert and scheduler tasks finish before disposal. An interpreter-exit fallback covers non-lifespan consumers. No schema, RBAC or detection changes. Direct test clients with dependency overrides remain worker-free.

Acceptance pending: 12 lifecycle tests, 108 total tests, no skips or unclosed connection warnings. DB06/07 use SQLite to test generic session semantics; DB08/09 use controlled worker doubles; DB12 checks a real PostgreSQL pooled connection. This is not a production load or cancellation stress test.

Run only in the dedicated regression environment after verifying both URLs and database identity:
```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_database_lifecycle.py" -v
& .\.venv\Scripts\python.exe -X tracemalloc=10 -W always::ResourceWarning -m unittest discover -s tests -v
& .\.venv\Scripts\python.exe -m alembic check
```
