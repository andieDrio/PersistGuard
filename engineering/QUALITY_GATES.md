# PersistGuard Project-Wide Quality Gates

Status: Initial gate specification. This document does not imply that any gate has passed.

| Gate | Scope | Required evidence | Blocking condition |
|---|---|---|---|
| PG-QG-00 Source integrity | All components | Main commit, source identity, baseline docs, complete diff | Unknown source or unauthorized baseline change |
| PG-QG-01 Reproducibility | Python, Go, Node, Windows packaging | Declared runtimes, lockfiles/constraints, reproducible install/build | Dependency drift or undocumented environment |
| PG-QG-02 Database safety | Backend, gateway, migrations | Explicit disposable DB identity, role, host, least privilege, migration target | Target cannot be positively verified or is live |
| PG-QG-03 Backend correctness | API, services, persistence | Backend unit/integration suite, migration head/drift evidence | Any unexplained failure or skip |
| PG-QG-04 Supervisor reliability | Windows supervisor and candidate | Windows lifecycle, child ownership, failed secret transfer, bounded restart, shutdown, recovery tests | Ambiguous ownership or unsafe recovery |
| PG-QG-05 Agent and gateway | Go agent and gateway | Supported OS tests, TLS/mTLS, identity, heartbeat, replay and lifecycle tests | Security or lifecycle regression |
| PG-QG-06 Dashboard | React/TypeScript dashboard | Typecheck, browser E2E, production build and tenant/session checks | Type, E2E, or build failure |
| PG-QG-07 Security and supply chain | All components | Secret scan, dependency review, static analysis, artifact hashes/signatures | Secret exposure or unresolved critical/high finding without approved disposition |
| PG-QG-08 Integrated candidate | Full isolated stack | Candidate-only DB/API/gateway/dashboard integration evidence | Cross-component readiness or isolation unverified |
| PG-QG-09 Operational acceptance | Deployment/recovery | Approved controlled drill, recovery and rollback evidence, operator sign-off | Missing authorization or incomplete recovery evidence |

## Enforcement notes
- The CI workflow enforces backend tests, a disposable PostgreSQL regression identity check, Windows supervisor tests, Linux/Windows Go tests, Windows agent package/upgrade checks, and dashboard typecheck/E2E. Other listed checks remain planned until added and observed passing.
- The backend migration job targets only the ephemeral PostgreSQL service created for that CI job.
- No production database or running service is a CI target.
- Do not invent numerical coverage/performance thresholds. Measure a baseline and obtain maintainer approval before introducing a blocking ratchet.
- Gate results must be marked PASS only with actual run evidence; otherwise use NOT RUN, BLOCKED, or FAIL.
- Passing CI does not equal production acceptance or operational authorization.
