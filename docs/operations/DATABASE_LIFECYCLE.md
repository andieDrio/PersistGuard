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


### Final regression acceptance (2026-11-28)

Operator-verified Windows/Python 3.12 compatibility environment at `f2a9943`: dedicated dependency tests 8/8 in 1.200s; full backend regression 116/116 in 29.577s, exit code 0, no skips or failures, zero targeted ResourceWarning/StarletteDeprecationWarning or connection closure errors. Both database URLs verified as `persistguard_regression`, non-superuser role of the same name. pip check and compileall passed; Alembic current `0024_alert_suppression (head)` and check reported no new upgrade operations. DEP04 fixture correction allows sequential SQLite cross-thread closure; no production change. Database lifecycle and dependency compatibility regression acceptance complete for this environment; live production load and Windows endpoint validation remain separate. Phase 2 GUI is approved but not implemented.
