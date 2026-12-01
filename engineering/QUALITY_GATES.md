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
- Local Windows supervisor verification on 2026-12-01: 245 tests passed, including child ownership after password-transfer failure and structured diagnostic correlation/redaction. This is local evidence only; hosted CI rerun is pending.
- PG-QG-04 is locally regression-tested but is not a hosted-CI or integrated-candidate acceptance result. Dedicated Stage B/C database targets and Windows service identities are now verified; PG-QG-08 and PG-QG-09 remain NOT VERIFIED pending candidate runtime/API validation and representative recovery evidence.
- Pre-provisioning read-only discovery was superseded by subsequent provisioning. On 2026-12-01, separate PostgreSQL clusters, candidate artifacts, synthetic restore, dedicated Windows virtual service identities, and per-environment ACLs were verified. Stage B runtime/API and representative non-synthetic recovery remain NOT VERIFIED.
- The backend migration job targets only the ephemeral PostgreSQL service created for that CI job.
- No production database or running service is a CI target.
- Do not invent numerical coverage/performance thresholds. Measure a baseline and obtain maintainer approval before introducing a blocking ratchet.
- Gate results must be marked PASS only with actual run evidence; otherwise use NOT RUN, BLOCKED, or FAIL.
- Passing CI does not equal production acceptance or operational authorization.


## 2026-12-01 Stage B / Stage C provisioning status

- Stage B and Stage C have separate filesystem roots, PostgreSQL 18.6 data directories, databases, bootstrap roles, non-superuser application roles, and distinct Windows virtual service accounts. Both listeners bind only to loopback ports 55432/55433 and use SCRAM-SHA-256.
- These are provisioned database targets; Stage B has a committed source archive, agent/gateway binaries, dashboard production build, and SHA-256 manifest. Stage C has a restored synthetic-only backup with row-count evidence across all 21 public tables.
- Existing PostgreSQL 18 Windows service on TCP 5432 was not connected to or modified. New Stage B/C services use distinct virtual accounts with separate cluster/log ACLs. Both are demand-start/manual.
- Stage B runtime/API acceptance remains BLOCKED; Stage C synthetic restore is verified but representative/production recovery remains PRELIMINARY / NOT ACCEPTED. No operational drill or production-data restore was run.
- Provisioning acceptance criteria are in `docs/operations/STAGE_ENVIRONMENT_PROVISIONING.md`.


## 2026-12-01 cross-platform acceptance status

- The cross-platform support matrix is documented in `docs/operations/CROSS_PLATFORM_SUPPORT_MATRIX.md`.
- Go agent and gateway test binaries compile for Windows/amd64, Linux/amd64+arm64, Darwin/amd64+arm64, and Android/arm64 using Go 1.27.4 with CGO disabled. This is compile-only evidence, not runtime support.
- iOS/arm64 test-binary compilation is blocked by the required external cgo linker/toolchain on the current Windows host.
- Linux/macOS share `!windows` fallback implementations that explicitly reject core Windows-only capabilities; Android lacks a dedicated mobile agent implementation. No non-Windows platform is accepted as functionally supported.
- Stage B API and Stage C representative recovery remain BLOCKED; PG-QG-08/09 remain NOT VERIFIED. No operational drill authorization exists.


## 2026-12-01 product security baseline

Canonical requirements and evidence classifications are in `docs/security/SECURITY_FEATURES.md`. SEC-01 through SEC-11 are required product security gates covering threat modeling, identity, transport, data/keys, agent integrity, ingestion, web/API, audit/response, supply chain, resilience and cross-platform parity. OS-specific acceptance criteria are in `docs/platforms/`. Existing controls are mixed IMPLEMENTED/VERIFIED and IMPLEMENTED/PARTIAL; the baseline must not be treated as evidence of complete implementation. No SEC gate is marked PASS by documentation alone.

## 2026-12-01 local integration results — endpoint groups and dashboard

- PG-QG-02: PASS for the disposable PostgreSQL regression target only. Migration `0025_tenant_groups_categories` applied successfully as a non-superuser; the existing PostgreSQL 18 service/data directory was not used.
- PG-QG-03: PASS for the local regression suite on the disposable PostgreSQL target: 203 tests and 91 subtests passed.
- PG-QG-06: PASS locally for this change set: dashboard TypeScript typecheck, production build, and 105 Playwright tests passed, including the new responsive workspace spacing regression.
- PG-QG-00: pending this change set's commit/push and hosted source identity verification.
- PG-QG-08 and PG-QG-09 remain NOT VERIFIED. No candidate runtime startup, operational drill, or representative-data recovery was performed.
