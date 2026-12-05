# PersistGuard Project-Wide Quality Gates

Status: Gate specification with dated verification evidence below; each gate is evaluated independently against its own exit criteria.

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

- 2026-12-05 PG-AG-01 isolated Stage B mTLS preflight: **17/17 PASS** through pinned Nginx 1.30.8 to a separate FastAPI test process, using only synthetic CA/certificates and fixtures on `persistguard_stageb_20261201` (`127.0.0.1:55432`, non-superuser `persistguard_stageb_app`, Alembic `0029_alert_assignment_evidence`). TLS 1.3, required client certificate, missing/untrusted/expired client rejection, TLS 1.2 rejection, proxy-header overwrite, direct API spoof rejection, identity binding, heartbeat, endpoint-scoped polling, cross-tenant denial, result replay, and credential/endpoint/tenant revocation states passed. Test fixtures were cleaned and baseline row counts restored.
- PG-AG-01 is **PARTIAL, not COMPLETE**: the Nginx/FastAPI synthetic path passed, and the actual Windows Agent subsequently completed enrollment, DPAPI-protected key use, issued-certificate mTLS identity verification, heartbeat, and one empty job poll on 2026-12-05. Real job dispatch/execution/result ingestion, replay/idempotency, revocation from the Windows Agent, Windows Service lifecycle, standalone Go gateway PostgreSQL integration, and controlled operational/rollback acceptance remain pending. Go gateway unit suite passed; its DB integration test retained its dedicated regression-database guard and was not run against Stage B.

- 2026-12-05 dashboard verification: `npm run typecheck` PASS, `npm run build` PASS, full Playwright suite 146/146 PASS, and focused rule/card suite 11/11 PASS. The full browser run logged one non-failing `/api/notifications` proxy `ECONNRESET`; the isolated GUI19 rerun passed 1/1 without the warning. Treat it as a non-reproduced harness observation, not a product failure.
- 2026-12-05 backend verification: pytest suite 162 passed, 99 skipped, 92 subtests; CI-style unittest discovery ran 238 tests with 139 passed and 99 skipped. The five new rule preview/delete unit tests are discovered and pass under unittest. Two tenant-expiration fixture failures were traced to local-date/UTC-date mismatch and corrected to use UTC, matching production policy. The local PostgreSQL-backed run was skipped because `PERSISTGUARD_TEST_DATABASE_URL` is unset. GitHub Actions provisioned a disposable non-superuser regression database, applied migrations, and passed 233 backend tests including the new rule preview/delete tenant-isolation, audit, and cascade integration test; PG-QG-03 is CI-VERIFIED for this change.
- Ruff lint check PASS for the changed backend files; the new standalone matcher test file passes `ruff format --check`. Existing legacy backend files have unrelated formatter drift; whole-file formatting was not applied to avoid unrelated changes.

## Enforcement notes
- The CI workflow enforces backend tests, a disposable PostgreSQL regression identity check, Windows supervisor tests, Linux/Windows Go tests, Windows agent package/upgrade checks, and dashboard typecheck/E2E. Other listed checks remain planned until added and observed passing.
- Local Windows supervisor verification on 2026-12-01: 246 tests passed, including child ownership after password-transfer failure and structured diagnostic correlation/redaction. Hosted run `46635407863` for commit `549410019cf4c1ef9c4ec905d6dff6823ed489aa` also passed the supervisor job.
- PG-QG-04 is locally and hosted-CI regression-tested; latest local Windows supervisor suite passed 258 tests with 104 subtests. Hosted supervisor job passed in run `46635407863`. Stage B candidate API startup and health/readiness are now verified locally; PG-QG-08 remains PARTIAL pending authenticated dashboard-to-candidate evidence integration. PG-QG-09 remains NOT VERIFIED pending representative recovery evidence and authorized rollback/operational acceptance.
- Pre-provisioning read-only discovery was superseded by subsequent provisioning. On 2026-12-01, separate PostgreSQL clusters, candidate artifacts, synthetic restore, dedicated Windows virtual service identities, and per-environment ACLs were verified. Stage B runtime/API and representative non-synthetic recovery remain NOT VERIFIED.
- The backend migration job targets only the ephemeral PostgreSQL service created for that CI job.
- No production database or running service is a CI target.
- Do not invent numerical coverage/performance thresholds. Measure a baseline and obtain maintainer approval before introducing a blocking ratchet.
- Gate results must be marked PASS only with actual run evidence; otherwise use NOT RUN, BLOCKED, or FAIL.
- Passing CI does not equal production acceptance or operational authorization.


## 2026-12-01 Stage B / Stage C provisioning status

- Stage B and Stage C have separate filesystem roots, PostgreSQL 18.6 data directories, databases, bootstrap roles, non-superuser application roles, and distinct Windows virtual service accounts. Both listeners bind only to loopback ports 55432/55433 and use SCRAM-SHA-256.
- These are provisioned database targets; Stage B has a committed source archive, agent/gateway binaries, dashboard production build, and SHA-256 manifest. Stage B candidate database is at `0026_alert_resolution_audit`, and the guarded API is running on loopback port `18000`. Stage C has a restored synthetic-only backup with row-count evidence across all 21 public tables.
- Existing PostgreSQL 18 Windows service on TCP 5432 was not connected to or modified. New Stage B/C services use distinct virtual accounts with separate cluster/log ACLs. Both are demand-start/manual.
- Stage B runtime/API startup and health/readiness are VERIFIED; full PG-QG-08 integration acceptance remains PARTIAL because authenticated dashboard-to-candidate evidence-view validation is pending. Stage C synthetic restore is verified but representative/production recovery remains PRELIMINARY / NOT ACCEPTED. No operational drill or production-data restore was run.
- Provisioning acceptance criteria are in `docs/operations/STAGE_ENVIRONMENT_PROVISIONING.md`.


## 2026-12-01 cross-platform acceptance status

- The cross-platform support matrix is documented in `docs/operations/CROSS_PLATFORM_SUPPORT_MATRIX.md`.
- Go agent and gateway test binaries compile for Windows/amd64, Linux/amd64+arm64, Darwin/amd64+arm64, and Android/arm64 using Go 1.27.4 with CGO disabled. This is compile-only evidence, not runtime support.
- iOS/arm64 test-binary compilation is blocked by the required external cgo linker/toolchain on the current Windows host.
- Linux/macOS share `!windows` fallback implementations that explicitly reject core Windows-only capabilities; Android lacks a dedicated mobile agent implementation. No non-Windows platform is accepted as functionally supported.
- Stage B candidate API startup and readiness are verified, but PG-QG-08 remains PARTIAL pending authenticated evidence-view integration. PG-QG-09 remains NOT VERIFIED pending representative recovery evidence. No operational drill authorization exists.


## 2026-12-01 product security baseline

Canonical requirements and evidence classifications are in `docs/security/SECURITY_FEATURES.md`. SEC-01 through SEC-11 are required product security gates covering threat modeling, identity, transport, data/keys, agent integrity, ingestion, web/API, audit/response, supply chain, resilience and cross-platform parity. OS-specific acceptance criteria are in `docs/platforms/`. Existing controls are mixed IMPLEMENTED/VERIFIED and IMPLEMENTED/PARTIAL; the baseline must not be treated as evidence of complete implementation. No SEC gate is marked PASS by documentation alone.

## 2026-12-01 local integration results — endpoint groups and dashboard

- PG-QG-02: PASS for the disposable PostgreSQL regression target only. Migration `0025_tenant_groups_categories` applied successfully as a non-superuser; the existing PostgreSQL 18 service/data directory was not used.
- PG-QG-03: PASS for the local regression suite on the disposable PostgreSQL target: 203 tests and 91 subtests passed.
- PG-QG-06: PASS locally for this change set: dashboard TypeScript typecheck, production build, and 105 Playwright tests passed, including the new responsive workspace spacing regression.
- PG-QG-00: PASS for local commit/push `549410019cf4c1ef9c4ec905d6dff6823ed489aa`; hosted CI verification for this source remains pending.
- PG-QG-08 and PG-QG-09 remain NOT VERIFIED. No candidate runtime startup, operational drill, or representative-data recovery was performed.

## 2026-12-01 Stage B launcher source configuration regression

- PG-QG-04: PASS locally for the Windows supervisor suite: 246 tests passed after candidate database identity/port/API port configuration was reconciled.
- The source/mock regression evidence is supplemented by the separately authorized Stage B database migration evidence below: target identity verified, pre-migration backup validated, revision advanced to `0025_tenant_groups_categories`, and Alembic drift check passed.
- PG-QG-08 remains NOT VERIFIED. Candidate API/runtime has not been started; no operational drill was performed.

### 2026-12-01 Stage B database migration evidence
- Stage B isolated DB identity preflight passed on `127.0.0.1:55432` for `persistguard_stageb_20261201`; owner/application role `persistguard_stageb_app` is non-superuser. Pre-migration revision was `0024_alert_suppression`.
- Pre-migration custom-format backup created and archive-validated (57,521 bytes; SHA-256 `3B500E92D4571DF256C3E23335EC071F5176945A1EBA7B98C52FED53DBDD29A5`).
- Migration to `0025_tenant_groups_categories` completed. Alembic current is head; `alembic check` reports no drift. Tenant-group table, category/group columns, case-insensitive per-tenant unique index, and composite endpoint/group/tenant FK verified.
- At the time of the migration-only checkpoint, the candidate API was not started. Superseded by the runtime-validation entry below: API health/readiness now pass; authenticated evidence-view acceptance and PG-QG-09 remain pending.


## 2026-12-01 Stage B candidate runtime validation (partial)

- PG-QG-04: PASS locally; 251 Windows supervisor tests passed after the final launcher/ACL/HBA changes. Ruff import checks, Python compilation, and `git diff --check` passed.
- PG-QG-06: dashboard typecheck and production build passed. Repository manual GUI fixture started on `http://127.0.0.1:3426`; synthetic Super Admin sign-in and dashboard rendering were verified. Fixture API uses synthetic data only.
- PG-QG-08: PARTIAL. The dated isolated Stage B candidate API is listening on `127.0.0.1:18000`; `/healthz` returns `ok` and `/readyz` returns HTTP 200 `ready`. Database/schema, role, HBA, key fingerprint and runtime-sensitive ACL guards passed. Authenticated dashboard-to-candidate API evidence-view testing remains blocked because the seeded candidate user has no linked login identity. No endpoint heartbeat, upload, operational drill, or rollback drill was performed.
- PG-QG-09: NOT VERIFIED. No representative non-synthetic restore/recovery evidence.
- The candidate API runs from the local repository checkout. The dashboard fixture remains synthetic-only and is not evidence of authenticated candidate API integration. This checkpoint is superseded by the 2026-12-02 evidence below.


## 2026-12-02 latest local evidence — Stage B runtime and dashboard GUI

- PG-QG-04: PASS locally; Windows process supervisor suite 258 passed and 104 subtests passed after the candidate credential-source, recovery-marker, and readiness-revision corrections.
- PG-QG-03: Backend full suite 206 passed against a disposable PostgreSQL 16 non-superuser regression database; alert-suppression integration module 24/24 passed, including persisted resolution comments.
- PG-QG-06: Dashboard TypeScript typecheck passed; Playwright GUI E2E passed 115/115 using one worker. Manual fixture GUI smoke test passed synthetic Admin sign-in and Dashboard/Alerts/Cases/Endpoints/Scan history/API Integration navigation with no post-login API errors or page errors.
- PG-QG-08: PARTIAL. Isolated Stage B database is at `0026_alert_resolution_audit`; guarded API is running on `127.0.0.1:18000`, and `/healthz` plus `/readyz` returned HTTP 200. The tested dashboard fixture is synthetic-only and is not connected to Stage B. Authenticated candidate evidence-view integration remains pending until the candidate user has a linked login identity.
- PG-QG-09: NOT VERIFIED. No representative non-synthetic restore, operational drill, or rollback drill was performed. No production resources were touched.
- GitHub Actions run `46811806706` for the initial push identified two stale alert-suppression integration fixtures that omitted the required resolution comment. Both tests now submit and assert the persisted comment; the complete local backend suite passed 206/206 against a disposable PostgreSQL 16 non-superuser database. A follow-up mainline push will trigger the hosted rerun.


## 2026-12-04 Alert ID and dashboard release verification

- PG-QG-03: PARTIAL. Backend unittest suite ran 229 tests (133 passed, 96 skipped). Database-backed alert ID sequencing and tenant-isolation integration test is present but skipped because PERSISTGUARD_TEST_DATABASE_URL is not configured. Do not treat this as PostgreSQL integration acceptance.
- PG-QG-05: Go agent and gateway test suites passed. This does not establish live Nginx mTLS, certificate-chain, network-isolation, or real-agent acceptance; PG-AG-01 remains PARTIAL.
- PG-QG-06: PASS for the local dashboard source: TypeScript typecheck, Next.js production build, and Playwright 137/137 passed with two workers. Alert ID display/search and compact filter alignment are covered by regression tests.
- PG-QG-07: High-confidence scan of changed and new files found no private keys, token-shaped credentials, or credential-bearing PostgreSQL URLs; the only URL match is a README example with USER/PASSWORD/DBHOST placeholders. Ruff was unavailable and dependency/static-analysis review was not performed in this checkpoint.
- PG-QG-08 and PG-QG-09 remain NOT VERIFIED/PARTIAL as already recorded; no live candidate integration or operational drill was performed.


## 2026-12-04 Alert assignment, ATT&CK, and evidence verification

- PG-QG-03: PARTIAL locally. Backend unittest suite ran 230 tests (133 passed, 97 skipped), including database-backed alert assignment/tenant-scope integration tests skipped without PERSISTGUARD_TEST_DATABASE_URL. Stage B Candidate schema migration 0029 was applied and verified using its dedicated non-superuser role. GitHub disposable PostgreSQL regression CI remains the authoritative integration acceptance.
- PG-QG-05: PASS for local process-supervisor regression suite (258 tests) and Go agent/gateway tests. Candidate API runtime remains blocked by the preserved stale recovery marker; do not mark candidate runtime acceptance complete.
- PG-QG-06: PASS for local dashboard typecheck, production build, and Playwright 138/138. Covers MITRE ATT&CK display, Assign to Me persistence in the fixture API, evidence tabs, and existing role/tenant navigation.
- PG-QG-07: PARTIAL. Changed/new-file credential scan and staged diff review remain required before release; Ruff is unavailable in the local backend environment.
- PG-QG-08/09: PARTIAL/NOT VERIFIED. The Stage B API could not be launched because recovery marker PID 5640 requires operator reconciliation; no candidate API listener was started. No production or Stage C deployment was performed.

- 2026-12-05 dashboard shell/navigation refinement: **PG-QG-06 PASS** locally. TypeScript typecheck passed, Playwright passed **158/158** in the final full-suite run, and the Next.js production build passed. Focused app-shell tests passed 8/8, including 320px and Analyst/Viewer authorization checks. Regression coverage includes desktop fixed-shell/workspace scrolling, mobile natural scrolling and horizontal overflow, Endpoint Management dropdown, admin-only DLP/Audit Logs pending states, and removal of Recent platform activity. DLP and searchable Audit Logs backend functionality remain NOT IMPLEMENTED and are not counted as accepted features.
- 2026-12-05 GitHub Actions Run `101` for `a0343f5ad383a274fc30537ee55657ff05c74cec`: **6/6 jobs PASS** across backend, gateway, supervisor, dashboard, Linux Agent, and Windows Agent. Real Windows Test VM enrollment/mTLS remains a separate PG-AG-01 acceptance gate.

- 2026-12-05 Run `102` follow-up: the only failing Dashboard assertion required Investigations ClassCards to equal Dashboard card height. That assertion contradicted the compact 118px Investigations card requirement. Replaced it with explicit 118px height/min-height/padding assertions. Local dashboard verification after the correction: typecheck PASS, Playwright **158/158 PASS** (4 workers), production build PASS. Live Stage B deployed UI smoke passed **4/4** against a separate synthetic fixture API; no real candidate or production records were changed by those UI checks. Run `103` will validate the committed test correction.

- 2026-12-05 responsive parity/navigation correction: RED tests reproduced the narrower Platform Overview, missing dropdown auto-close, and non-final Audit Logs position. GREEN verification: TypeScript typecheck PASS; Playwright **160/160 PASS**; Next.js production build PASS; live-runtime smoke **2/2 on 3426** and **2/2 on 3432** at seven viewport widths (including 960px 200%-zoom reflow). Both loopback runtimes serve build `1v9Yloq-gGmnbJ85ZRxB0` and return HTTP 200. Immediate rollback build `ozpz69Vv9_2L5T8J7iPzf` preserved; no production or database fixtures changed.

- 2026-12-05 dashboard build isolation: added allowlisted independent Next.js distDirs for 3426 fixture and 3432 Stage B Candidate. Four focused Node regression tests PASS; dashboard typecheck PASS; both isolated production builds PASS; all rewrite destinations verified to 3425 and 18000 respectively; final 3426/3432 restarts and live smoke checks PASS (2/2 HTTP 200, 11 asset references each); full Playwright suite PASS (163/163).
