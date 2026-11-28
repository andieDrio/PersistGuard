# Dependency compatibility hardening

Owner approved Option A. Operator reported Python 3.12.10, FastAPI 0.163.1, Starlette 1.10.0, HTTPX 0.28.1 and pip check clean at 1461f48. Isolated smoke test passed with HTTPX2 2.16.2; TestClient selected HTTPX2, mocked production HTTPX transport remained functional, and no targeted deprecation warning was observed. Operator inventory adds only httpx2 2.16.2, httpcore2 2.16.2 and truststore 0.10.5. No baseline package version changed. These are observed versions, not a vulnerability audit or cross-platform lock.

## Installation

From backend, use the separate operator-created compatibility environment (outside repository). For a fresh Python 3.12 environment, install runtime dependencies with `python -m pip install -c constraints.txt -r requirements.txt`, or development dependencies with `python -m pip install -r requirements-dev.txt`. Run `python -m pip check`. Constraints do not install packages by themselves; HTTPX2 is a development requirement only. Original runtime manifest and VirusTotal implementation remain unchanged. Keep the original .venv as rollback; do not uninstall packages from it.

## Acceptance

Use only the dedicated persistguard_regression database with both database URLs pointing to it and non-superuser credentials. Verify actual database identity before running tests. Run:
- python -m unittest discover -s tests -p test_dependency_compatibility.py -v
- python -X tracemalloc=10 -W always::ResourceWarning -m unittest discover -s tests -v
- python -m alembic current
- python -m alembic check

Target 8/8 new and 116/116 full, no skips, no actual resource or targeted TestClient warnings, revision 0024 at head and no schema drift. Match actual warning lines, not echoed command flags. DEP03 tests unauthenticated rejection; full existing suite covers authenticated RBAC and tenant boundaries. DEP04 tests SQLite lifecycle; existing DB12 covers PostgreSQL. VirusTotal requests are mocked. No live provider or production load validation. Full acceptance pending. Previous 108/108 run passed but final Alembic verification was not supplied.


### Final regression acceptance (2026-11-28)

Operator-verified Windows/Python 3.12 compatibility environment at `f2a9943`: dedicated dependency tests 8/8 in 1.200s; full backend regression 116/116 in 29.577s, exit code 0, no skips or failures, zero targeted ResourceWarning/StarletteDeprecationWarning or connection closure errors. Both database URLs verified as `persistguard_regression`, non-superuser role of the same name. pip check and compileall passed; Alembic current `0024_alert_suppression (head)` and check reported no new upgrade operations. DEP04 fixture correction allows sequential SQLite cross-thread closure; no production change. Database lifecycle and dependency compatibility regression acceptance complete for this environment; live production load and Windows endpoint validation remain separate. Phase 2 GUI is approved but not implemented.
