# PersistGuard Project Status

Last updated: 2026-12-05
Source of truth: GitHub `main`.

## 2026-12-05 Stage B Nginx mTLS synthetic acceptance

- Reconciled the actual Stage B database identity: `persistguard_stageb_20261201` on `127.0.0.1:55432`, non-superuser role `persistguard_stageb_app`, schema `0029_alert_assignment_evidence`. The candidate cluster manifest and target `ENVIRONMENT.md` now reflect the verified revision; the pre-0026 backup is not represented as a pre-0029 backup.
- Kept the existing candidate API (`127.0.0.1:18000`) and dashboard (`127.0.0.1:3432`) running. Started a separate short-lived FastAPI test process on loopback `18001` with lifespan disabled and an isolated Nginx 1.30.8 container pinned by digest, published only to `127.0.0.1:18443`.
- Nginx-to-FastAPI synthetic acceptance passed **17/17**: TLS 1.3, mandatory client certificates, rejection of missing/untrusted/expired certificates and TLS 1.2, overwrite of forged client headers, direct API proxy-header forgery rejection, certificate-to-endpoint/tenant identity, heartbeat/network inventory, endpoint-scoped job polling, cross-tenant result denial, result ingestion/idempotent replay, and revoked/expired/superseded credential plus unapproved endpoint/suspended tenant rejection.
- Temporary API/Nginx processes, container, certificates, proxy secret configuration, and synthetic fixture rows were removed. Post-test database row counts returned to baseline: organizations=1, users=2, endpoints=1, agent_credentials=0, scan_jobs=1. The existing Stage B API remained healthy. Production database/service on port 5432 was not used. Sanitized evidence is stored in the Stage B environment at `evidence/agent-gateway-mtls-acceptance-20261205.json`.
- Backend agent-gateway unit tests passed 11/11; `go test -count=1 ./...` passed. The Go gateway PostgreSQL integration test was not redirected to Stage B because its explicit safety guard requires the dedicated `persistguard_regression` database.
- **PG-AG-01 remains PARTIAL.** Subsequent real Windows Agent checks on 2026-12-05 verified enrollment, DPAPI-protected device-key use, client certificate issuance/installation, TLS 1.3 mTLS identity (`--check-identity`), heartbeat, and one successful poll returning no queued job. This advances real-agent connectivity but does not verify job dispatch/execution/result ingestion, replay/idempotency through the real Agent, certificate revocation from the Windows client, Windows Service lifecycle, standalone Go gateway PostgreSQL integration, or controlled deployment/rollback.

## 2026-12-05 Real Windows Agent mTLS connectivity checkpoint

- Test endpoint: `DESKTOP-ITDE5J2`; endpoint ID `b37bde32-72f2-439f-b1ff-0462fb669851`; Stage B tenant ID `ae555b0e-9084-425c-b977-5b41252a91a9`.
- Verified the enrolled endpoint's issued client certificate on the Windows test VM; subject CN matches the endpoint UUID and issuer is the Stage B synthetic Agent CA. The private device key remains DPAPI-protected on the VM; no plaintext private key was exported.
- The actual Windows Agent (not Schannel curl) completed `--check-identity` over TLS 1.3 mTLS and returned the expected endpoint and organization identity. `--heartbeat` succeeded and updated `last_seen`; `--poll-job` completed successfully with no queued job.
- No Windows Service was installed and no continuous polling/watch was enabled. This is connectivity acceptance only; no inventory job has yet been dispatched or executed. Certificate revocation and post-revocation rejection remain unverified.
- Certificate material and test credentials remain in the isolated Stage B/VM test locations. Do not copy synthetic CA material, test client certificates, device keys, enrollment tokens, or test gateway configuration into Production.



## 2026-12-05 Custom detection-rule modal and lifecycle controls

- Replaced the inline New/Edit rule editor with a modal. Save draft remains disabled until Test Rule has completed for the current definition and sample set.
- Added an administrator-only, tenant-scoped unsaved preview endpoint. Create/update repeats sample matching server-side; only a matching sample sets the persisted tested flag required by Enable.
- Added confirmed Enable/Disable and permanent Delete actions. Delete requires the rule to be disabled, the current revision, tenant scope, and administrator authorization; published-version rows cascade and a deletion audit event remains.
- Reused the global toast notification system and shared dialog styling for editor, activation, deletion, and rollback confirmations. No new alert dependency or database migration was introduced.
- Investigations panel now has a 700px minimum height with pagination pushed down; four ClassCards remain 48px high with 16px horizontal inset and 10px inter-card gap.
- Added API, architecture, security, feature, and regression documentation plus browser and backend tests. Source-only change: no live database was accessed and no Candidate or other running service was restarted or deployed.
- Verification: dashboard `npm run typecheck` PASS; `npm run build` PASS; full Playwright 146/146 PASS; focused rule/card suite 11/11 PASS. Backend pytest suite 162 passed, 99 skipped, 92 subtests; CI-style unittest discovery ran 238 tests with 139 passed and 99 skipped. The five new rule preview/delete unit tests passed under unittest discovery. The tenant lifecycle tests now use UTC-based expiry fixtures and pass 12/12. The local PostgreSQL-backed run was skipped because `PERSISTGUARD_TEST_DATABASE_URL` is unset. GitHub Actions backend CI provisioned a disposable non-superuser regression database, applied migrations, and passed 233 backend tests, including `test_rule_preview_requires_admin_and_delete_is_tenant_scoped_and_audited`; tenant scope, admin authorization, enabled-delete rejection, audit, and published-version cascade are CI-verified.
- The full browser run logged one non-failing `/api/notifications` proxy `ECONNRESET`; isolated GUI19 rerun passed 1/1 without the warning. No browser test failed.
- Ruff lint check PASS for the changed backend files; the new standalone matcher test file passes `ruff format --check`. Existing legacy backend files have unrelated formatter drift, so no whole-file reformat was applied.
- No database migration, live database access, active Candidate service restart, or Candidate UI deployment was performed. The source changes are on local `main`; Candidate deployment requires its separate operational approval.


## 2026-12-04 Investigation summary card density and dropdown alignment

- Initial pass reduced the four Investigations summary ClassCards to a 56px minimum height and tightened icon containers; the user subsequently confirmed the visible card height and outer horizontal inset were still insufficient.
- Aligned the custom dropdown chevrons to the right inset of the tenant selector, severity filter, and case status selector.

## 2026-12-05 Investigation ClassCard height and panel inset correction

- Set the four `.cases-metric` summary ClassCards to an explicit 48px height on desktop and mobile, with 6px vertical and 10px horizontal internal padding.
- Added 16px horizontal inner padding to `.cases-metrics`, creating visible left/right inset between the ClassCards and the `.cases-list-panel` outer border while preserving the existing grid columns and 10px inter-card gap.
- Added Playwright assertions for both 16px container insets and the exact 48px card height. No table, search, page, or backend behavior changed.
- Applied the same scoped CSS correction to the active Stage B Candidate dashboard copy at `%LOCALAPPDATA%\\PersistGuard\\StageB-Candidate-20261201-0922\\application\\dashboard-ui`, built it, and restarted only its Next.js UI listener on `127.0.0.1:3432`. The UI returned HTTP 200 and its served stylesheet contains the 16px inset and 48px card height; the Candidate API on port 18000 and PostgreSQL were not restarted or changed.
- Candidate UI regression verifies all four cards at 48px and the 16px inset at desktop and 390px mobile width. Candidate dashboard TypeScript check, focused Playwright test, and production build passed.
## 2026-12-04 Candidate Platform Super Admin bootstrap

- With operator approval, created a separate Stage B Candidate account `platform.superadmin` (`platform.superadmin@persistguard.local`) in the active `PersistGuard Stage B Synthetic Tenant`. Account UUID: `c929ce02-f0f2-4d3b-b6d1-b066a2f248f9`; role `admin`; `platform_admin=true`; active; candidate identity issuer `urn:persistguard:stageb:candidate`; identity subject `platform.superadmin`.
- Inserted an explicit `platform.bootstrap.user.create` audit event in the same database transaction. The audit actor uses the zero UUID sentinel for the local operator because no pre-existing platform operator identity exists in this isolated candidate database. Existing Analyst account and the 3426 fixture environment were not changed.
- Password credential has not yet been provisioned. The operator must run the documented hidden PowerShell terminal command; no password is stored in chat or command arguments.
- Found and fixed a follow-on cookie isolation defect: `browser_auth.py` selected the configured cookie, but `auth.py` still read the hard-coded default. Updated identity resolution to use `session_cookie_name()` and extended the DB-backed integration test to verify `/api/session` resolves the Candidate Platform Admin while the primary session remains intact. Local compile, browser-session store tests (10/10), and candidate environment tests (25/25) pass; the DB-backed test awaits CI.
- The running Candidate API still loads the older source snapshot `persistguard-source-worktree-20261202-r3.zip` (source commit `9128250001721ba641a7665f0696661772eb24d5`), which hard-codes `pg_browser_session`. The current working-tree fix is not active in that process. No restart or source snapshot replacement was attempted.
- Current recovery marker references active supervisor PID 33944, with the managed API child PID 24988 on port 18000. Preserve the marker and process tree. The account-provisioning approval does not authorize clearing recovery state or restarting the Candidate Supervisor; that requires the documented operator reconciliation sequence and separate approval.


## 2026-12-04 Browser session lifecycle correction

- Reproduced the shared `Browser session ended` failure in the Next.js development server. React Strict Mode replays effect cleanup/setup on mount; the original `SignedInPage` cleanup revoked the in-memory API request context during that replay, so protected API requests in every workspace module failed despite a valid browser cookie.
- Deferred API-context revocation by one event-loop task. The Strict Mode replayed setup cancels that pending cleanup; a real unmount still revokes the context, and tenant switches continue to revoke the previous context immediately.
- Added regression `AUTHGUI11`. It failed before the fix in development mode with `Browser session ended`, then passed after the fix. Dashboard TypeScript typecheck and production build passed; the complete Playwright suite passed **139/139**. Two fixture-proxy `ECONNRESET` teardown messages were logged, but no test failed.
- Copied the corrected dashboard source into the isolated Stage B Candidate dashboard at `127.0.0.1:3432`. Candidate API health remains `ok` at `127.0.0.1:18000`. The authenticated user must refresh the existing browser tab to verify session restoration and actual tenant alert data; no password/session reset was performed.
- GitHub Actions run 47313072979 passed backend, supervisor, gateway, and agent jobs but had one unrelated dashboard timer-test failure (cases-workspace.spec.ts:97, 137 passed/1 failed); recorded as PG-AUDIT-014 pending hosted retest. The new session regression test was added after this run and passed locally.

## 2026-12-04 Cross-instance browser session isolation

- Historical 2026-12-04 verification confirmed 3426 was served alongside fixture API 3425 and 3432 used Candidate API 18000. A fresh read-only check on 2026-12-05 found no listener on 3425; both dashboards currently return identical HTML/static asset paths, but their API rewrite targets could not be proven from unauthenticated 401 responses. Treat 3426 fixture isolation as unverified until the fixture API and rewrite target are inspected. The instances remain separate data sources by design; do not infer shared database state.
- Reproduced the shared-host cookie collision: both application instances previously used `pg_browser_session`, and browser cookies are not scoped by TCP port. Added `PERSISTGUARD_SESSION_COOKIE_NAME`; the primary default remains `pg_browser_session` and Candidate now configures `pg_browser_session_candidate`.
- Login, session restoration, and logout use the instance-specific cookie name. Added a regression integration test that verifies primary and Candidate cookies coexist in one browser, plus unit and candidate-environment assertions. The integration test requires `PERSISTGUARD_TEST_DATABASE_URL` and is skipped locally until the dedicated test DB is configured.
- Local verification: backend unittest suite 232 tests, 98 PostgreSQL-dependent skips; process supervisor suite 258/258; browser session store tests 10/10; candidate environment tests 25/25; compileall and `git diff --check` passed.
- The running Candidate process has not yet been restarted, so its in-memory environment still uses the previous cookie name. Apply the new Candidate setting only through the documented graceful supervisor shutdown/restart. Do not kill the listener directly or alter its active recovery marker.
- The 3426 Super Admin view is currently backed by fixture data; the Candidate database currently contains the Analyst identity only. No Super Admin grant or account was created in Candidate. Cross-tenant Super Admin acceptance and promotion to 3426 remain pending.

## 2026-12-04 Alert ATT&CK, assignment, and evidence expansion

- Applied the isolated Stage B Candidate database migration `0028_tenant_lifecycle` → `0029_alert_assignment_evidence` on `persistguard_stageb_20261201` at `127.0.0.1:55432`. Verified the app role is the dedicated non-superuser `persistguard_stageb_app` and the target database/port after migration.
- Added tenant-scoped MITRE ATT&CK technique IDs to alert records, with known technique names displayed in the Investigations table. The old Alert Detections count column is replaced by MITRE ATT&CK.
- Added persisted alert assignment: same-tenant active user options, Assign to Me, analyst/admin authorization, optimistic revision checks, composite tenant foreign keys, audit events, and timeline records. Cross-tenant assignment is rejected.
- Expanded alert evidence into case-style Overview, Issues & Insights, Executions, Artifacts, and Timeline tabs. The viewer reads the immutable alert evidence snapshot, its source scan execution, captured finding artifacts, and recorded alert activity.
- Updated candidate launcher/readiness schema expectations to `0029_alert_assignment_evidence`.
- Dashboard verification: TypeScript typecheck and production build passed; full local Playwright suite passed **139/139**. Backend unittest suite ran 230 tests (133 passed, 97 PostgreSQL-dependent skips); compileall passed. Process supervisor suite ran 258 tests; Go agent/gateway tests passed. GitHub Actions run `47307702783` completed **success** across dashboard, backend (including PostgreSQL-backed regression), supervisor, gateway, and Windows/Linux agent jobs.
- After explicit operator approval, reconciled the stale recovery marker while holding the canonical `candidate-api` component lock. Verified recorded supervisor PID `5640` and prior child PID `2440` were absent, port `18000` had no listener, and the Stage B database had no open or prepared transactions; preserved the original marker under candidate logs before removing it. Restarted Candidate Supervisor with `--candidate-only`; its owned API process now passes `/readyz` and `/healthz` on `127.0.0.1:18000`. The isolated dashboard is serving on `127.0.0.1:3432`; after the browser-session lifecycle correction, the authenticated user must refresh and verify the restored session and tenant-scoped Alerts/evidence GUI. No password/session reset was performed.
- No production deployment, live tenant onboarding, or Stage C action was performed. PG-SA-05/06 remain PARTIAL pending database-backed API/browser acceptance; PG-AG-01 remains PARTIAL pending live mTLS/agent acceptance; PG-TN-01 remains pending.

## 2026-12-04 post-push CI repair

- GitHub Actions run 47289488444 validated the new migrations against disposable PostgreSQL databases and passed agent, Windows agent packaging/upgrade, supervisor, and gateway jobs. Its backend job exposed three failures: readiness still expected migration 0027 after head advanced to 0028; a case-workspace test accessed a detached Endpoint ORM object; and a readiness regression assertion still pinned 0027.
- Corrected the readiness schema marker and regression expectation to 0028_tenant_lifecycle. The case test now captures the hostname while its SQLAlchemy session is active.
- Local backend unittest suite passes 229 tests with 96 database-dependent skips; compileall passes. The PostgreSQL-backed full-suite verification is pending the follow-up push/CI run.
## 2026-12-04 Alert ID and filter refinement

- Added tenant-scoped sequential display identifiers to the alert list: AID-01, AID-02, and onward, ordered by immutable alert created_at with UUID tie-break. The original UUID remains the internal alert/evidence resource key.
- Added server-side Alert ID filtering through the alert_id query parameter. The existing search field recognizes AID-NN input and retains hostname/IP/MAC search and endpoint autocomplete for other input.
- Shortened the search control to 320px and right-aligned it beside All severities; narrow screens retain the stacked responsive layout.
- No database schema or migration was added; identifiers are calculated with a tenant-scoped row_number query. Existing database-backed integration test is added but remains unexecuted while PERSISTGUARD_TEST_DATABASE_URL is unavailable.
- Verification completed: backend unittest suite ran 229 tests (133 passed, 96 skipped); the PostgreSQL-backed alert sequence/tenant-scope test is among the skipped tests because PERSISTGUARD_TEST_DATABASE_URL is not configured. Alert ID parser/formatter unit tests passed 2/2. Backend compileall passed.
- Dashboard typecheck and production build passed; Playwright passed 137/137 with two workers. Go agent and gateway tests passed. Git diff --check passed. Ruff is unavailable in the backend virtual environment.
- Fast-forward-only pull from origin/main completed with "Already up to date"; branch remains main and was 0 commits ahead/behind origin/main before local commit. High-confidence credential scan found only the documented placeholder URL postgresql://USER:PASSWORD@DBHOST, not a credential.
- No live database migration, database write, production service lifecycle action, or Stage C deployment was performed. PG-SA-05/06 remain PARTIAL, PG-AG-01 remains PARTIAL, and PG-TN-01 remains pending.


## 2026-12-04 Tenant creation refinement and architecture-gate checkpoint

- Tenant creation now uses the actual tenant object returned by the API and automatically opens Tenant Details after a successful create. The details view displays the server-generated immutable Tenant ID and actual Date Creation; no client-side ID or timestamp is fabricated.
- Added a test-first Playwright regression: it failed before the change because Tenant Details did not open, then passed after the fix. The existing Platform Admin tenant CRUD test now also verifies the returned Tenant ID and closes the details dialog before continuing.
- Corrected the synthetic dashboard API fixture routing so VirusTotal configuration and reputation requests are handled by the same fixture state. This fixed the full-suite VirusTotal workflow failures without changing production API behavior.
- Dashboard verification: TypeScript typecheck passed; Next.js production build passed; full Playwright suite passed **135/135** with two workers.
- Backend verification: full pytest suite **154 passed, 95 skipped, 87 subtests passed**. Focused tenant/user, integration-capability, agent-gateway, and tenant-lifecycle tests passed **39 tests plus 4 subtests**. Python compileall passed.
- Agent verification: `go test ./...` passed in both `agent` and `gateway`.
- `PG-SA-05` remains **PARTIAL**: tenant/user flows and permission logic pass browser/unit coverage, but PostgreSQL-backed management/audit/revision tests remain skipped until `PERSISTGUARD_TEST_DATABASE_URL` is configured.
- `PG-SA-06` remains **PARTIAL**: all 135 browser tests pass, including role-scoped Users/API Integrations navigation and direct hash denial. PostgreSQL-backed direct API authorization tests remain unverified because the database-dependent management test class was skipped.
- `PG-AG-01` remains **PARTIAL**: gateway unit coverage includes certificate identity, heartbeat, job dispatch, result ingestion, and revocation; Go agent/gateway tests pass. PostgreSQL-backed enrollment/rotation tests and a live Nginx mTLS/certificate-chain/network-isolation/real-agent flow remain unverified.
- `PG-TN-01` remains pending until the database and owner-identity gates pass. No real tenant or Tenant Admin was provisioned.
- The local PostgreSQL 18 service is running, but the read-only inventory attempt could not authenticate because no password was supplied. `PERSISTGUARD_TEST_DATABASE_URL` is not configured. No database migration or database write was attempted. Ruff is not installed in the backend virtual environment and was not run.
- Synthetic manual GUI is running at `http://127.0.0.1:3426` for operator acceptance. It uses isolated fixture data and does not contact a production database or make real VirusTotal requests.
- Existing worktree changes were preserved. No commit, pull, push, reset, clean, or deployment was performed; release remains gated on manual GUI acceptance and completion/explicit disposition of the remaining database/live-environment gates.


- Manual GUI sign-in outage corrected: the synthetic dashboard on 3426 had been left running without its required fixture API on 3425, and its built-time rewrite target was stale. Restarted the documented manual GUI launcher, which rebuilt Next.js with the fixture API URL and started both services. Verified 3425 /healthz and 3426 return HTTP 200; the analyst Alert Detection Playwright sign-in/triage test passed against these running services.
## 2026-12-04 Investigations table refinement

- Removed the visible investigations count/search toolbar and embedded Suppression settings / Refresh alerts controls shown in the user's screenshot. Automatic alert refresh remains at 15 minutes; endpoint search and severity filters remain available.
- Replaced the 17-column table with the requested 13-column order: Alert ID, HostName, Alert Description, Alert Detections, Alert Status, Detected (PST), Assignee, Alert Severity, Case Domain, Severity, Resolution SLA, Creation Date / Time, Evidence.
- Alert rows retain alert status/severity, timestamps, finding count, and clickable View Evidence. Case rows remain in the same table; View Evidence opens case Issues. Fields absent from the case API remain explicitly unavailable rather than inferred. The supplied “Remote Code Execution - Example Only” is an example, not a real alert name; the current alerts list API exposes finding_count but no per-alert detection title, so the table does not fabricate that value.
- Alert IDs are displayed in full. The Alert Detections column displays the actual finding count returned by the current API; “Remote Code Execution - Example Only” remains an illustrative sample and is not inserted as fabricated alert data.
- Added regression assertions for exact header order, 13 cells per alert/case row, removed controls, and evidence actions. TypeScript typecheck passed; production build passed; full Playwright suite **136/136 passed**; focused case/alert/management suite **58/58 passed**; authentication/resilience suite **13/13 passed**; manual GUI suite **4/4 passed** against ports 3426/3425; `git diff --check` passed.

## 2026-12-04 Alert Detection consolidation follow-up

- Removed the standalone "Automatic alerts" heading/description and its separate navigation identity. The complete alert queue and all seven requested fields now live inside the single Investigations panel.
- The Investigations panel retains case metrics, search, case creation, case details, and evidence workflows. Alert and case fields are now combined into one 17-column HTML table; no separate case table remains.
- Alert filtering, triage, suppression settings/history, evidence viewer, source-scan navigation, and server-side alert pagination remain available inside the unified panel.
- Regression tests verify the single-panel layout, all seven alert columns, the absence of the removed alert summary cards and aggregate suppression banner, retained investigation workflows, and 15-minute automatic refresh.
- Verification: focused cases/alerts/suppression suites passed **31/31**; TypeScript typecheck passed; `git diff --check` passed.
- Runtime correction: the existing fixture UI process on port 3426 was still serving the pre-change production bundle even after source edits/build. Stopped that stale process and restarted Next.js against the rebuilt bundle; port 3426 now returns HTTP 200. Opened the canonical Alert Detection route. Regression assertions now explicitly reject the old "Automatic alerts" heading and "Back to Alert Detection" action on the unified page.
- No backend schema, authorization, tenant isolation, database, migration, or credential behavior changed. No commit, pull, push, or deployment performed.
- Alert Detection layout refinement: moved the complete alert queue into the Investigations panel, then consolidated all alert and case fields into one 17-column table. Removed the standalone alert section, New/In Progress/Resolved alert summary cards, tenant-wide historical suppression banner, and separate case table; retained case metrics, search, and case workflows.
- Changed automatic alert polling from 5 seconds to 15 minutes (900,000 ms); manual Refresh alerts remains available. Updated regression coverage to verify placement, removed summaries, all alert fields, and the 15-minute interval; updated suppression regression tests to assert per-alert history instead of the removed aggregate banner.
- Verification: TypeScript typecheck passed; focused cases/alerts/suppression Playwright suites passed 31/31. No database, backend API, schema, tenant isolation, or credential behavior changed. No commit or deployment performed.
- Full dashboard verification after the layout and polling changes: TypeScript typecheck passed and Playwright passed **136/136** tests with two workers. Manual GUI was rebuilt/restarted on 3426 with fixture API 3425; runtime-focused unified-table, case-detail, and 15-minute refresh checks passed **4/4** against the running manual GUI. `git diff --check` passed.
- Unified table correction: removed the separate case table. Alert and case fields now share exactly one 17-column HTML table inside Investigations. Alert rows populate alert fields; case rows populate case fields; non-applicable cells display an em dash. Alert Status and Case Status are distinct column names. Case names still open the existing case-detail dialog. No alert-to-case relationship is inferred from hostname because the current case API does not return a stable alert ID link.
- Regression tests first failed against the previous two-table implementation, then passed after the unified table was implemented. Tests assert exactly one table, all 17 column headers, alert rows, and case rows after case creation.
- Verification: TypeScript typecheck passed; production build passed; full Playwright suite 136/136 passed with two workers; focused case/management suite 31/31 passed; manual GUI runtime case-workspace suite 4/4 passed against ports 3426/3425; git diff check passed.



## 2026-12-04 Unified Alert Detection and Users pagination refinement

- Integrated the alert queue into the single Investigations panel, above the retained investigation-case table. Removed the separate Automatic alerts navigation action, alert status-summary cards, and aggregate tenant-wide historical suppression banner. Alert endpoint hostname/IP/MAC search, severity filter, alert triage, suppression settings/history, evidence viewer, and source-scan navigation remain available.
- Added a persistent alert queue pagination footer showing the server-provided range and page count with Previous/Next controls. Controls remain visible on the final/only page and are disabled when no further page exists.
- Refined Users: improved User accounts heading/description spacing, compact right-aligned Search + Tenant + Refresh controls, All Tenants default for Platform Super Admin, tenant-scoped results for Tenant Admin, inline Role/Account Status selectors with a fixed gap, and five-row pagination with a clear no-results state.
- Search, tenant changes, account creation, and refresh reset Users pagination to the first page. User pagination is client-side over the already-authorized managed-user result set; alert pagination remains server-side.
- Regression-first browser tests verified the previous separate Alerts button and oversized Users search as failures before the implementation. Focused tests passed; final dashboard Playwright suite: **135/135 passed** using two workers. TypeScript typecheck and Next.js production build passed.
- The implementation follows the existing `Standard_UIUX.md` light analyst workspace, shared CSS tokens, spacing scale, accessible controls, and responsive table/filter rules. No backend schema, API authorization, tenant isolation, database, migration, or credential behavior was changed.
- No commit, pull, push, deployment, or database write was performed. Manual fixture GUI remains available at `http://127.0.0.1:3426` for operator acceptance.


## 2026-12-04 User, Tenant, and Alert Detection GUI refinement

- Moved the single Create user account form to the top of the User accounts panel, before the search/filter row and account table. Kept tenant selection, role permissions, password validation, and existing create-user API behavior unchanged.
- Reduced Tenant search to a compact 340px maximum field, right-aligned directly beside Refresh tenants; it expands responsively on narrow screens.
- Renamed the Cases sidebar destination and primary investigation view to Alert Detection. The investigation table retains Case ID, Case Name / Description, Alert Detections, HostName, Status, Assignee, Case Domain, Severity, Resolution SLA, and Creation Date / Time.
- Integrated the alert queue into the primary Alert Detection workspace; removed the separate Automatic alerts heading/action. The seven alert fields render in the main alert table, with investigation cases retained below. Retained status counters/triage, tenant-wide historical suppression total, endpoint search, severity filtering, suppression settings/history, evidence viewer, and source-scan navigation. Added server-side alert pagination with visible range/page information and boundary-aware Previous/Next controls.
- Unified the updated forms, tables, surfaces, borders, and responsive breakpoints with the existing light/dark theme tokens. Updated the manual GUI test procedure and role-navigation tests.
- Test-first regressions reproduced all three layout/navigation issues before implementation. Final dashboard verification: TypeScript typecheck PASS, Next.js production build PASS, Playwright **135/135 PASS** (2 workers), and `git diff --check` PASS (line-ending warnings only).
- No backend schema, authorization, tenant isolation, database, migration, or credential behavior was changed in this UI refinement. No commit, pull, or push performed.


## 2026-12-03 MSSP dashboard realignment and sequence-flow baseline

- Reviewed 55 repository Markdown files outside generated/dependency/cache trees, including canonical baselines, architecture, status, UI/UX, security, feature, operations, platform, testing, engineering, and project skill documents.
- Added `docs/architecture/PLATFORM_SUPER_ADMIN_SEQUENCE_AND_DATA_FLOW.md` with current human authentication, platform authorization, tenant provisioning, agent enrollment, mTLS heartbeat/job/result flows, API inventory, proposed platform overview contract, dashboard information architecture, database safety facts, and staged acceptance gates.
- Selected next product priority: MSSP Platform Super Admin Dashboard, followed by Agent Deployment testing, then tenant onboarding.
- Read-only verification: `persistguard` on PostgreSQL 18 / `127.0.0.1:5432` is at `0018_scan_schedule_runs` and has zero `public.users` rows. `127.0.0.1:25489` was unreachable during this review. No DB write, migration, seed, account or role change, or runtime startup was performed.
- Existing worktree modifications were preserved; no commit, reset, clean, or push performed.

## Current engineering integration
- Repository-wide agent instructions, constraints, development workflow, quality gates, and failure register are in place.
- CI provisions a separate non-superuser PostgreSQL regression database for backend lifecycle identity coverage and includes a Windows supervisor job.
- Latest GitHub Actions run for commit `549410019cf4c1ef9c4ec905d6dff6823ed489aa` completed successfully: all 6 jobs passed, including backend, gateway, Windows supervisor, dashboard, Ubuntu agent, and Windows agent package/upgrade checks (run `46635407863`).

## Verified in this local integration session
- Local `main` was fast-forwarded from `910d0b11e8c1514f306cb55b904b6b7ac1a04516` to `ab3ee70647eb7c3c363db05a8e5f5c9b3b1eea3d`.
- Corrected the Windows adapter failure-injection test's child-poll sequence; targeted adapter suite: 18 tests passed.
- Added structured JSON supervisor lifecycle diagnostics with a per-controller correlation ID and an explicit allowlist of safe fields.
- Added regression tests for correlation continuity and exception-secret redaction; focused controller suite: 15 tests passed.
- Full Windows-host supervisor suite at initial local baseline: 245 tests passed; subsequent Stage B-specific regression suite passed 251 tests (2026-12-01).
- `git diff --check` passed.
- No production/live database or production service was contacted, migrated, seeded, started, stopped, restarted, installed, upgraded, or reconfigured. The isolated Stage B PostgreSQL service and candidate API are separate local candidate resources.

## Not yet verified
- Full component and integrated candidate acceptance.
- Stage B candidate acceptance and Stage C representative restore/recovery drill.

## Current blockers and risks
- The legacy `%LOCALAPPDATA%\PersistGuard\StageB-Candidate` remains sensitive and untouched. The dated environment `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922` is the only Stage B candidate target used in this session. Its isolated DB is at schema `0026_alert_resolution_audit`; the guarded API is running on loopback port `18000`, with `/healthz` and `/readyz` returning HTTP 200. Dashboard fixture GUI login/navigation and 115 Playwright tests pass, but the fixture is not connected to Stage B. Authenticated dashboard-to-candidate evidence validation remains pending because the seeded candidate user has no linked login identity. No operational drill was performed.
- Stage C remains PRELIMINARY / NOT ACCEPTED. No current database dump/archive or `StageC-Restore` destination was found under `%LOCALAPPDATA%\PersistGuard`; the existing named backup folders are source-code snapshots, not verified database backups. Historical synthetic restore clusters were removed.
- Do not start, modify, attach, restore, or clean up any of these resources without explicit target-specific authorization. See the dated evidence in `docs/operations/PRODUCTION_RESILIENCE_STAGE_B.md` and `docs/operations/PRODUCTION_RESILIENCE_STAGE_C.md`.

## Gate status
See `engineering/QUALITY_GATES.md`. Stage B API startup/readiness is verified for the dated isolated candidate; authenticated evidence-view integration and operational drills remain pending. Stage C representative recovery remains NOT VERIFIED.


## 2026-12-01 initial Stage B / Stage C filesystem scaffolding (historical; superseded by cluster/build/restore provisioning below)

Created new empty Stage B candidate and Stage C restore filesystem scaffolds with separate roots and purpose-specific subdirectories. The existing PostgreSQL 18 Windows service is running on TCP 5432 and uses its existing data directory; it was not connected to or modified. Two independent PostgreSQL clusters/databases, candidate build, approved backup source, integrity checks, and rollback verification remain outstanding. No operational drill was performed. See `docs/operations/STAGE_ENVIRONMENT_PROVISIONING.md`.


## 2026-12-01 PostgreSQL clusters and Stage B/C preparation

Two independent PostgreSQL 18.6 clusters are running on loopback-only ports 55432 (Stage B) and 55433 (Stage C), with distinct data directories, databases, bootstrap roles, and least-privileged application roles. Both use SCRAM-SHA-256; cross-cluster app-role authentication is rejected. Each cluster now runs under its own Windows virtual service account (`NT SERVICE\PersistGuardStageB` / `NT SERVICE\PersistGuardStageC`) with unrestricted service SID and verified process owner. Per-environment ACLs grant each account access to its own cluster/logs only; neither service identity is granted access to the other environment or either private credential directory. Services are demand-start/manual. Stage B is migrated to `0024_alert_suppression (head)` and contains synthetic fixtures; candidate source archive, agent/gateway binaries, and dashboard production build are staged with SHA-256 manifest. Stage C restored a Stage B synthetic-only backup; row counts match across all 21 public tables and Alembic check reports no drift. Stage B runtime/API validation, representative non-synthetic backup, and operational drills remain pending. See `docs/operations/STAGE_ENVIRONMENT_PROVISIONING.md`.


## 2026-12-01 cross-platform scope and remaining-work reassessment

PersistGuard's product scope is cross-platform: Windows, macOS, Linux (including Ubuntu), Android, iOS, and additional commonly used OS targets selected through a formal support matrix. See [Cross-Platform Support and Validation Matrix](docs/operations/CROSS_PLATFORM_SUPPORT_MATRIX.md). Current Go cross-compilation evidence is compile-only. The agent's `!windows` fallback files explicitly reject multiple Windows-specific capabilities; macOS/Linux are not functionally supported yet. Android has no evidenced mobile application/agent implementation. iOS build validation requires an Apple toolchain and external cgo linker.

Stage B candidate API startup is BLOCKED after configuration review found that the Windows-only launcher is pinned to a legacy DB/role and port 5432, while the provisioned Stage B database/role/port are `persistguard_stageb_20261201` / `persistguard_stageb_app` / 55432. Its API port 18081 also conflicts with the documented 18000. No candidate API process was started. Stage C still has synthetic-only restore evidence; representative backup provenance and separate approval are required. Operational drills remain unauthorized. No commit or push performed.


## 2026-12-01 Advanced XDR security baseline and OS specifications

Reviewed the repository Markdown inventory (46 files at the time of review, including engineering/operational documents and installed project skills). Existing security requirements and partial implementations were found: tenant/role enforcement, browser authentication controls, selected TLS/mTLS paths, least-privileged database identities, local Windows service ACL isolation, supervisor secret-redaction tests, response-evidence minimization, artifact SHA-256 manifests and CI quality gates. These do not establish complete product hardening. MFA for privileged users, complete route-by-route authorization, fleet-wide device identity/certificate lifecycle, signed update/provenance chain, cross-platform agent anti-tamper, end-to-end telemetry integrity, comprehensive security audit, SBOM/SAST/SCA enforcement and representative recovery remain NOT VERIFIED or incomplete.

Created the canonical [Product Security Features and Hardening Baseline](docs/security/SECURITY_FEATURES.md) with explicit IMPLEMENTED/PARTIAL/NOT VERIFIED semantics and SEC-01–SEC-11 release gates. Created dedicated Windows, macOS, Linux/Ubuntu, Android and iOS implementation specifications under `docs/platforms/`. All platform agents must deliver authenticated, normalized telemetry and capability status to the same Advanced XDR control plane and Super Administrator Dashboard. Platform-specific APIs/permissions differ; equivalent product outcomes are required where OS capabilities permit. No new runtime security behavior was implemented or security gate marked PASS in this documentation-only change.

## 2026-12-01 endpoint inventory, tenant groups, and dashboard layout update

- Added tenant category (`public` / `private`) with server-generated tenant ID and creation timestamp provenance.
- Added tenant-scoped endpoint groups, assignment, deletion, audit events, and database-enforced tenant ownership through a composite foreign key. Alert triage now includes the endpoint's current group.
- Added endpoint OS inventory counts for Windows, macOS, Linux, Server, Android, and iOS. These are inventory classifications only and do not imply functional agent support for every OS.
- Added migration `0025_tenant_groups_categories` and corrected readiness schema revision to match Alembic head.
- Verification: isolated non-superuser PostgreSQL regression database; backend suite 203 passed and 91 subtests passed. Dashboard typecheck and production build passed; Playwright 105 tests passed, including desktop/mobile spacing regression.
- GUI spacing was improved across workspace cards, sections, forms, tables, and evidence panels with responsive tablet/mobile layouts.
- All changes are local until committed and pushed. No production DB/service or Stage B/C operational target was used.

## Current phase and next implementation

- Current phase: **Stage B candidate integration hardening / pre-acceptance**. The isolated Stage B database `persistguard_stageb_20261201` at `127.0.0.1:55432` is at Alembic revision `0029_alert_assignment_evidence`; the Candidate API is running on `127.0.0.1:18000` with `/healthz` and `/readyz` verified.
- Stage B Nginx-to-FastAPI synthetic mTLS acceptance is **17/17 PASS** using a pinned Nginx 1.30.8 image, synthetic CA/certificates, and temporary isolated fixtures. Cleanup restored database row counts to baseline. This verifies the Nginx/FastAPI path only; it does not verify a real Windows Agent or the standalone Go gateway's PostgreSQL integration.
- **PG-AG-01 remains PARTIAL, not COMPLETE.** Next implementation gate: real Windows Agent integration on the dedicated Windows Test VM—enrollment, DPAPI-protected device key, certificate issuance and mTLS, heartbeat, endpoint-scoped scan polling/results, renewal, and revocation. The VM must be positively identified and connected before agent installation or execution.
- Stage B full candidate acceptance remains PARTIAL pending real-agent integration, authenticated dashboard-to-candidate evidence-view validation, representative evidence capture, and separately authorized controlled rollback/operational acceptance.
- Stage C remains PRELIMINARY / NOT ACCEPTED until an approved representative non-synthetic backup is available and a controlled restore/recovery plan is authorized.
- Cross-platform agent support and product security gates remain partial/unverified; compile-only evidence is not runtime support.

## 2026-12-01 Stage B candidate launcher configuration reconciliation

- Reconciled the candidate launcher source configuration to the isolated Stage B target: database `persistguard_stageb_20261201`, application role `persistguard_stageb_app`, PostgreSQL loopback port `55432`, and API/dashboard origin `http://127.0.0.1:18000`.
- Updated candidate schema preflight to require repository head `0025_tenant_groups_categories`; after the separately authorized Stage B migration, the isolated database now matches this revision.
- Candidate environment and launcher tests pass; full Windows supervisor suite: 246 tests passed. Stage B database identity preflight, pre-migration backup, migration to 0025, post-migration schema verification, and Alembic drift check are complete. Candidate API startup and operational drills were not performed.
- Database migration/preflight is complete. Next Stage B step is separately authorized candidate API/runtime acceptance with health/evidence and rollback validation; runtime remains BLOCKED until that separate authorization and acceptance evidence exist.

## 2026-12-01 hosted CI verification for pushed main

- GitHub Actions run `46635407863` for commit `549410019cf4c1ef9c4ec905d6dff6823ed489aa` completed successfully with 6/6 jobs: backend, gateway, supervisor, dashboard, Ubuntu agent, and Windows agent.
- Backend and gateway jobs provisioned disposable non-superuser PostgreSQL regression databases and applied migrations successfully.
- Dashboard typecheck and Playwright E2E passed; Windows supervisor tests passed; Windows agent package and service upgrade/rollback checks passed.
- This hosted CI result validates the pushed commit only. It does not validate the later uncommitted Stage B launcher configuration work or grant Stage B/C operational acceptance.

## 2026-12-01 Stage B database migration — COMPLETE
- Explicit operator authorization received for only the isolated Stage B database `persistguard_stageb_20261201` on `127.0.0.1:55432`, environment ID `stage-b-20261201-0922`.
- Read-only preflight verified PostgreSQL 18.6, loopback listener, exact database identity, `persistguard_stageb_admin` bootstrap connectivity, `persistguard_stageb_app` application session, database ownership by the application role, and non-superuser application privileges. Pre-migration Alembic revision was `0024_alert_suppression`.
- Created and validated a custom-format pre-migration backup at `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922\database\backups\persistguard_stageb_20261201-pre-0025-20261201.dump` (57,521 bytes; SHA-256 `3B500E92D4571DF256C3E23335EC071F5176945A1EBA7B98C52FED53DBDD29A5`).
- Applied Alembic revision `0025_tenant_groups_categories` using the non-superuser application role. Post-migration Alembic current is `0025_tenant_groups_categories (head)` and `alembic check` reports no new upgrade operations.
- Verified `organizations.category`, `tenant_groups`, `endpoints.group_id`, tenant-scoped unique index `uq_tenant_groups_org_name`, and composite FK `fk_endpoints_group_tenant`. Synthetic row counts preserved: organizations 1, endpoints 1, cases 1, scan_jobs 1; tenant_groups 0.
- At the time of the migration evidence, the candidate API was not yet started. Superseded by the later runtime validation entry below: API is now listening on port 18000 with health/readiness checks passing. No Stage C operation or production PostgreSQL service change was performed.
- Remaining Stage B gate: authenticated dashboard/evidence-view validation against the actual candidate API and a separately approved operational drill. The fixture GUI is synthetic-only and does not satisfy this gate.


## 2026-12-01 Stage B runtime provisioning and candidate API validation

- Target: `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922`, environment ID `stage-b-20261201-0922`. The legacy `StageB-Candidate` directory was not accessed for credentials or modified.
- Fresh candidate-only Fernet session key and RSA-3072 JWT signing key pair were generated. Public-key SHA-256 fingerprint is recorded in the dated cluster manifest; private key material remains under the protected candidate `keys` directory.
- `auth`, `keys`, `locks`, and `evidence` received protected ACLs limited to the current operator SID, SYSTEM, and local Administrators. The launcher now validates these runtime-sensitive trees without traversing PostgreSQL's separately ACL-managed cluster/log directories.
- Launcher HBA validation now checks the dated candidate cluster's own `database/cluster/pg_hba.conf`. Database guard verified database `persistguard_stageb_20261201`, application/owner role `persistguard_stageb_app`, loopback host/port 55432, non-privileged role, no role memberships, and schema `0025_tenant_groups_categories`.
- Candidate API started on `127.0.0.1:18000`; `/healthz` returned `status=ok` and `/readyz` returned HTTP 200 `status=ready`. This is startup/readiness evidence only, not a production drill, agent heartbeat, or upload acceptance.
- Dashboard production build and typecheck passed. Authenticated GUI demonstration is separately available on fixture-only port 3426 and uses synthetic records; it is not connected to Stage B DB/API. The dated Stage B dashboard login currently has no provisioned linked identity, so authenticated evidence views against the real candidate API remain pending.
- Full Windows supervisor regression suite: 251 tests passed; Ruff import checks, Python compilation, and `git diff --check` passed.
- Current source changes and these evidence updates remain local and uncommitted. No Stage C or production resources were touched.
## Alert triage and dashboard interaction update (2026-12-01)
- Added migration `0026_alert_resolution_audit` for persisted alert resolution comment, authenticated resolver ID/name, and resolution timestamp. Legacy resolved rows remain readable with null resolution metadata; new resolve requests require a non-empty comment.
- Alert triage API records resolver metadata from the authenticated user context; non-resolved status transitions clear current resolution metadata. Audit events continue to record the authenticated actor and action.
- Alert search now matches partial hostname, IP address, and MAC address values. Tenant-scoped endpoint suggestions are returned from `/api/alerts/endpoints` with `Cache-Control: no-store`.
- Dashboard uses a shared toast viewport with a five-second auto-dismiss timer for success notices across major workspaces; toast popover is in the browser top layer so it remains visible while dialogs are open.
- Resolve Alert modal requires a 3–2,000 character comment and displays the signed-in analyst identity. Tenant creation modal auto-closes on successful creation and reports success through toast.
- Severity labels use title case; alert title and endpoint metadata have separated spacing.
- Verification: dashboard TypeScript typecheck passed; full Playwright suite passed 111/111; backend alert catalog integration tests passed 6/6 against a temporary isolated PostgreSQL 17 test container; Alembic reports no model drift at revision `0026_alert_resolution_audit`.
- Broader backend pytest run: 150 passed, 24 skipped, 2 environment-dependent failures in operator password provisioning tests because no isolated `PERSISTGUARD_AUTH_DIRECTORY` / `PERSISTGUARD_SESSION_KEY_FILE` was configured. The two resilience-stage suites and the `persistguard_regression`-identity-only database lifecycle test were not run against the temporary test DB; no production or Stage B database was modified.
- Manual GUI fixture preview is available at `http://127.0.0.1:3426` using fixture-only accounts; it is not connected to the Stage B candidate API.



## 2026-12-02 Stage B runtime alignment and dashboard GUI verification

- Aligned the guarded candidate supervisor to the protected Stage B `app.pgpass` credential source; no interactive password prompt, command-line password, or credential logging is required. Protected path/ACL validation and fixed database identity matching remain fail-closed.
- Corrected backend readiness schema revision to `0026_alert_resolution_audit`, matching the Stage B database and Alembic head. Added regression coverage for the schema revision and private pgpass identity parsing.
- Reconciled the stale candidate recovery marker only after acquiring the exclusive supervisor lock, proving the recorded PID absent, and confirming candidate port `18000` was closed.
- Candidate API is running on `127.0.0.1:18000`. `/healthz` and `/readyz` returned HTTP 200; five consecutive readiness probes returned `ready`. PostgreSQL remains isolated on `127.0.0.1:55432`.
- Verification: Windows process supervisor suite 258 passed / 104 subtests passed; backend full suite 206 passed against a disposable PostgreSQL 16 non-superuser regression database (alert-suppression integration module 24/24 passed); dashboard TypeScript typecheck passed; Playwright GUI E2E 115/115 passed using one worker. Manual fixture GUI smoke test passed synthetic Admin sign-in and navigation across Dashboard, Alerts, Cases, Endpoints, Scan history, and API Integration with no post-login API errors or page errors.
- The manual GUI and Playwright fixture APIs use synthetic data only and are not connected to the Stage B candidate API. Authenticated dashboard-to-candidate evidence-view integration remains pending because the seeded candidate user has no linked login identity. No endpoint heartbeat/upload, operational drill, or rollback drill was performed.
- No Stage C or production resources were touched.


## 2026-12-02 dashboard regression follow-up

- Diagnosed GUI18 endpoint autocomplete failure: the Next.js proxy lacked a specific `/pg-api/alerts/endpoints` rewrite, so the dynamic alert-ID rewrite could capture the request. Added the endpoint route before `/pg-api/alerts/:id` in `dashboard/next.config.ts`.
- Re-ran GUI17 resolution audit evidence and GUI18 endpoint autocomplete on fresh isolated Playwright server ports: **2/2 passed**. Fresh fixture state also resolved the prior GUI17 mismatch; no UI rendering workaround was needed.
- Full dashboard Playwright suite on fresh isolated fixture/dashboard servers: **117/117 passed**. `npm run typecheck` passed. `git diff --check` passed after removing trailing blank lines from modified files.
- Backend `tests.test_case_findings.CaseFindingTests`: **skipped (1)** because `PERSISTGUARD_TEST_DATABASE_URL` is not configured. No local test database URL is configured in the current shell; PostgreSQL service is running, but no disposable regression database was provisioned during this verification. Do not use the Stage B candidate database for this test.
- Stage B remains **NOT ACCEPTED**. Authenticated candidate evidence-view validation, backend tenant-isolation integration, and controlled resilience/rollback drills remain outstanding. No Stage C or production resources were touched.

## 2026-12-02 isolated PostgreSQL regression verification

- Provisioning was not required: the existing `persistguard_regression` database and dedicated `persistguard_regression` non-superuser role were inspected before use. Authentication confirmed `current_database() = persistguard_regression` and `current_user = persistguard_regression` on `127.0.0.1:5432`.
- Database revision before upgrade: `0024_alert_suppression`. Applied migrations to `0026_alert_resolution_audit` (head). `alembic check` returned `No new upgrade operations detected`.
- `tests.test_case_findings`: **1/1 passed**, including tenant and role boundaries.
- Full backend discovery with both `PERSISTGUARD_DATABASE_URL` and `PERSISTGUARD_TEST_DATABASE_URL` pointed to the isolated regression database: **206 tests passed, 0 failures, 0 errors, 34.506 seconds**. This supersedes the earlier note in this status file that case-findings integration was skipped.
- The first full-suite attempt exposed missing environment configuration only; after setting both documented database URLs, AUTH20/AUTH21, Stage A database-failure tests, and Stage B database-interruption tests all passed. No application code changes were needed for this correction.
- Database was migrated in place; it was not dropped or reset. Stage B candidate databases, Stage C, and production were not modified by this regression verification. Stage B acceptance remains **NOT ACCEPTED** pending its separate authenticated evidence-view and controlled operational/rollback drills.


## 2026-12-02 administrator hierarchy correction — implementation in progress

The canonical access model is Platform Super Admin (global) -> Tenant Admin (one
tenant only) -> Analyst/Viewer (same tenant). `role=admin` without the separate
database-backed `platform_admin=true` grant is Tenant Admin only. The grant remains
operator-only; no customer endpoint may assign it.

- Corrected the multi-tenant feature specification and architecture wording to make
  the role matrix, owner bootstrap/recovery, tenant boundary, and account API contract
  explicit. Added mandatory Markdown reread requirements to `AGENTS.md` and
  `DEVELOPMENT_WORKFLOW.md`.
- Added backend authorization helpers and regression tests for tenant isolation,
  Tenant Admin role restrictions, and protected platform grants. Combined focused
  browser-session and account-management suite: 18 passed, 21 skipped, 2 subtests passed.
  New SQLite-backed API tests exercise tenant account creation, Tenant Admin role
  restrictions, Platform Super Admin tenant-admin provisioning, and cross-tenant
  listing denial without touching the Stage B or regression databases.
- Added `GET/POST /api/users` and `PATCH /api/users/{user_id}` with tenant/platform
  authorization, credential-store provisioning, role restrictions, and audit events;
  added dashboard account listing/create/role-update controls. Python compile and
  dashboard TypeScript typecheck passed.
- Verification: backend account/browser-session suite 18 passed, 21 skipped, 2
  subtests passed; SQLite-backed account API tests passed. Dashboard TypeScript
  typecheck passed and `dashboard/tests/management.spec.ts` passed 14/14 using an
  isolated synthetic fixture server. Ruff checks and `git diff --check` passed.
- Not yet accepted: PostgreSQL integration tests could not run because
  `PERSISTGUARD_TEST_DATABASE_URL` is not configured in this shell. Account create
  and update have not been exercised against PostgreSQL. Account deactivation/deletion is
  intentionally not implemented until evidence-retention lifecycle semantics are
  specified. No database migration, live account grant, production/Stage C change,
  commit, or push was performed.
- Original owner identity recovery and Stage B authenticated dashboard startup remain
  separate unresolved operational tasks; synthetic fixture accounts are not owner
  credentials.


## 2026-12-02 account lifecycle and PostgreSQL integration gate

- Added migration `0027_user_account_lifecycle` with `users.is_active`
  (`NOT NULL DEFAULT true`) and `users.auth_changed_at`
  (`NOT NULL DEFAULT now()`). Existing accounts remain active on upgrade.
- Authentication now requires JWT `iat`; local browser-session issue time is
  checked against the same account timestamp. Inactive accounts are denied at
  login and on every authenticated request. Role/status changes advance
  `auth_changed_at`; old identities remain invalid after reactivation. A fresh
  identity is required. Self-deactivation and platform-account lifecycle changes
  are blocked; deactivation retains user rows and evidence.
- Account-management endpoints are `GET/POST /api/managed-users` and
  `PATCH /api/managed-users/{user_id}`. The pre-existing `GET /api/users` identity
  listing contract remains unchanged. Dashboard supports account status display,
  activation and deactivation, with tenant-scoped role controls.
- PostgreSQL 18.6 isolated temporary regression cluster verified on loopback,
  database `persistguard_regression`, role flags `(rolsuper=false,
  rolcreatedb=false, rolcreaterole=false)`. Alembic migrated to
  `0027_user_account_lifecycle`; `alembic check` reported no new operations.
- Full backend pytest suite with the dedicated PostgreSQL lifecycle test: 223
  passed, 93 subtests passed. `unittest discover -s tests -q`: 223 tests, `OK`,
  exit code 0. Focused auth/management/resilience/account suite: 58 passed, 36
  subtests passed. Dashboard TypeScript typecheck passed and management Playwright
  suite passed 14/14 including explicit deactivation confirmation and reactivation.
- `alembic check`: no new upgrade operations detected. Ruff checks passed.
  Stage B candidate DB remains untouched and must be migrated separately under its
  own authorization. The temporary PostgreSQL cluster will be stopped and removed
  after final DB-state verification.
- Original Platform Super Admin identity recovery remains blocked by missing
  authoritative identity data. A read-only inspection of the Stage B candidate
  database on `127.0.0.1:55432` confirmed revision `0026_alert_resolution_audit`,
  exactly one account (`stageb-analyst`, UUID
  `e520a576-9e44-4d81-a000-9f41f35f04aa`, role `analyst`,
  `platform_admin=false`), and zero Platform Super Admin accounts. The Stage C
  restore is documented as a synthetic-only Stage B backup, not a source for the
  original owner identity. The local PersistGuard backup directory contains code
  snapshots but no PostgreSQL dump/backup artifact. No original account UUID,
  issuer/subject, or authoritative database source has been recovered. The
  `%LOCALAPPDATA%\PersistGuard\backups` tree contains source-code snapshots only;
  no PostgreSQL dump/backup was found. Stage C restore evidence explicitly describes
  a synthetic-only Stage B backup.
- Rechecked the Stage B candidate ACL after the owner metadata changed: the guarded
  `verify_storage_permissions()` preflight now passes. This was a read-only check;
  no ACL changes were made during this checkpoint. API port `18000` and dashboard
  port `3432` are still not listening.
- Stage B was inspected read-only only; it was not migrated from `0026` to `0027`,
  no account was promoted, and no password/credential was reset. Existing local
  PostgreSQL service on `5432` was not modified. No production/Stage C change,
  commit, or push was performed.


## 2026-12-02 Stage B account-lifecycle migration

- With explicit authorization, migrated only the isolated candidate database `persistguard_stageb_20261201` at `127.0.0.1:55432` from `0026_alert_resolution_audit` to `0027_user_account_lifecycle`.
- Captured and validated a pre-migration custom-format PostgreSQL dump. SHA-256: `4647DD1056C14279B0086423D1D8A53B00AB4BAFCB469634F8B30E7FAEA43A7C`.
- Verified `users.is_active BOOLEAN NOT NULL DEFAULT true` and `users.auth_changed_at TIMESTAMPTZ NOT NULL DEFAULT now()`; the existing analyst account remains active and no Platform Super Admin exists.
- Updated the guarded candidate launcher schema expectation and tests to revision 0027; focused candidate supervisor suite: 66 passed, 10 subtests passed.
- Candidate API/dashboard remain stopped pending authoritative original Platform Super Admin identity recovery. No promotion, password reset, Stage C change, or production change.
- Follow-up target inventory confirmed 16 public base tables in persistguard; exact counts for users, organizations, endpoints, and scan_jobs are all zero. The current schema has no public.alerts relation; detection_alerts is introduced at migration 0022. This confirms the selected database is an empty revision-0018 core schema, not a populated live MSSP fleet. See the new sequence/data-flow document for the full table inventory and migration safety requirements.
## 2026-12-03 MSSP Platform Overview implementation progress

- User-authorized pre-migration backup created and validated: `%LOCALAPPDATA%\PersistGuard\Backups\persistguard-pg18-5432-20261203-142952.dump`; custom-format archive, 39,912 bytes, 93 TOC entries, SHA-256 recorded in the adjacent manifest.
- User ran the authorized Alembic migration against PostgreSQL 18 `127.0.0.1:5432/persistguard`: starting revision `0018_scan_schedule_runs`, final revision `0027_user_account_lifecycle (head)`, and `alembic check` reported no new upgrade operations.
- Added `GET /api/platform/overview`, protected by `authorize_platform`, with database-side aggregate counts for tenants, endpoint lifecycle/heartbeat/new installs, detection alerts by severity, IOCs/blocklist, and a bounded latest-10 audit feed. Empty datasets are explicitly not presented as healthy agent telemetry.
- Enhanced the existing dashboard shell rather than replacing it: added a session-derived Platform Admin navigation entry and dedicated responsive Platform Overview page, retaining the existing Dashboard landing page and existing tenant/user flows.
- Added a synthetic-only Playwright fixture and platform overview UI/authorization test; focused test passed. Dashboard typecheck and production build passed after the final navigation adjustment; the full Playwright suite passed 119/119 tests, including the new Platform Overview UI and role-denial test.
- Backend focused tests: 15 passed, 9 skipped. The DB-backed `ManagementTests`, including the new aggregate authorization/count test, were skipped because `PERSISTGUARD_TEST_DATABASE_URL` was not configured in the MCP environment. RUFF checks passed for the changed backend files.
- Full dashboard Playwright suite initially reported 115 passed / 3 failed because the first implementation redirected the existing Platform Admin Dashboard landing route. The implementation was adjusted to preserve the existing landing page and expose Platform Overview as a separate guarded navigation destination; the subsequent full suite passed 119/119.
- No account was created, promoted, or reset. No Super Admin recovery was performed. No agent deployment, tenant onboarding, Git commit, reset, clean, or push was performed.


## 2026-12-03 MSSP trend and drill-down pass

- Extended `GET /api/platform/overview` with bounded seven-day UTC daily series for tenant creation, endpoint enrollment, alert creation, and IOC additions. Each series returns exactly seven date/count points, including explicit zero-count days.
- Added four compact responsive trend visualizations to Platform Overview.
- Added KPI drill-down actions to the existing Tenant, Endpoints, Alerts, and IOCs workspace sections; no parallel or duplicated tenant data views were introduced.
- Added synthetic Playwright coverage for all four trend series and the endpoint fleet drill-down. The focused platform overview tests passed 2/2; the full dashboard suite passed 119/119; TypeScript, production build, Ruff, Python compile, and diff checks were run. The backend trend integration assertion was added but could not be executed through the MCP console because the secure password prompt triggered Win32 console error 0x57; rerun `tests/test_management.py` from the user's normal PowerShell terminal to validate the new SQL aggregation against PostgreSQL.
- The initial Platform Overview database aggregate test passed 9/9 before the trend extension. The new trend-specific database assertion remains pending.
- Account bootstrap remains pending: current user model requires an immutable issuer/subject pair; `provision_login.py` only provisions credentials for an existing identity-linked user; `provision_platform_admin.py` only grants the platform flag to an existing Admin. No replacement owner account or privilege grant has been created.
## 2026-12-03 PG-SA-03 and security verification update

- PostgreSQL-backed `tests/test_management.py` was rerun by the user after the UTC date grouping fix; the pasted output showed nine progress dots and `[100%]`. The full pytest summary line was not included. The architecture gate table now records PG-SA-03 as VERIFIED based on this successful run.
- `backend/tests/test_tenant_user_permissions.py`: 15 passed, 2 subtests passed.
- Targeted Playwright suite (`management.spec.ts`, `authentication.spec.ts`, `platform-overview.spec.ts`): 27 passed.
- Enrollment and rotation tests were subsequently executed by the user against the migrated `persistguard` database at Alembic head `0027_user_account_lifecycle`; result: `7 passed in 1.50s`. This validates the current PostgreSQL-backed enrollment-token, CSR validation/atomic registration, and credential-rotation retry/confirmation coverage. Earlier seven skips occurred only when the database URL was absent.
- PG-SA-05 remains in verification; PG-SA-06 remains in progress pending the complete API-role matrix. PG-AG-01 has partial validation: seven PostgreSQL-backed enrollment/rotation tests passed, while explicit mTLS gateway, heartbeat, job dispatch, result ingestion, and revocation lifecycle coverage remains to be verified. No agent deployment or release was performed.


## 2026-12-03 Agent enrollment and rotation test result

- User executed `backend/tests/test_enrollment.py` and `backend/tests/test_rotation.py` against the migrated local `persistguard` database using a secure temporary PostgreSQL password environment; result: `7 passed in 1.50s` with no skips or failures.
- This is test coverage evidence for token hashing/scoping/single-use, expiry, rollback, inactive-organization handling, concurrent claim exclusivity, CSR validation and atomic registration, and credential-rotation retry/confirmation behavior.
- PG-AG-01 remains partial: mTLS gateway identity, heartbeat, job polling/dispatch, result ingestion, and revocation still require explicit verification. No agent deployment, production change, Stage C change, or release was performed.



## 2026-12-03 Agent gateway and tenant lifecycle implementation pass

- Added a dedicated agent gateway router for identity, heartbeat, queued scan-job polling, bounded result ingestion, and certificate renewal/confirmation. Agent identity is derived from a proxy-verified client certificate and bound to the stored credential serial/fingerprint, endpoint CN/URI SAN, enrolled public key, endpoint approval state, and active tenant state.
- Added a TLS 1.3 Nginx dedicated-host example. It deliberately separates the agent mTLS hostname from the browser/dashboard hostname and requires the FastAPI upstream to remain private with a shared proxy secret configured outside source control.
- Added endpoint capacity/expiry enforcement at enrollment and certificate approval. Tenant capacity changes cannot reduce the configured limit below the current non-revoked endpoint count. Expired/inactive tenants cannot enroll, approve, or authenticate an agent.
- Added tenant schema/API support for immutable sequence-generated PG-###### IDs, agent capacity, and expiration date. Migration 0028_tenant_lifecycle is the new Alembic head; it has not been applied to the local persistguard database or any Stage B/Stage C database.
- Removed the Recent Activity dashboard panel and its now-unused workspace response payload. Consolidated Alerts into the Cases workspace, retaining the alert queue as an in-workspace view and showing linked alert count, highest severity, and hostname in each case row through the existing tenant-scoped CaseFinding-to-DetectionAlert relationship.
- Focused backend unit tests: 19 passed across agent gateway and tenant lifecycle modules. Final backend regression: 149 passed, 95 skipped, and 85 subtests passed. Ruff, Python compileall, and offline Alembic SQL generation passed; Alembic head is 0028_tenant_lifecycle.
- Final dashboard verification: npm typecheck passed, Next.js production build passed, and Playwright passed 121/121. Go agent tests passed. Git diff --check passed with only existing LF-to-CRLF warnings.
- DB-backed ManagementTests and the new PostgreSQL case-to-alert aggregate assertion were not executed because PERSISTGUARD_TEST_DATABASE_URL is not configured. The live Nginx mTLS handshake, certificate-chain deployment, network isolation, real Windows agent heartbeat/job/result flow, and end-to-end revocation acceptance have not been exercised. PG-AG-01 remains PARTIAL; no production/Stage C deployment, live DB migration, real agent execution, commit, or push was performed.


## 2026-12-04 Assignee directory resilience and alert description interaction

- Dashboard assignee loading now validates the `/api/alerts/assignees` response, displays loading and failure states instead of silently rendering an empty user list, and provides an explicit Retry action. Assignment controls remain disabled until the tenant-scoped active-user directory has loaded successfully.
- Added a Playwright regression test for a transient assignee-directory API failure followed by a successful retry. Existing assignment flow remains covered, and alert/case description cells are asserted to contain no anchor or button; separate `Open Case` and `View Evidence` actions remain available.
- Candidate dashboard source was synchronized and rebuilt with `PERSISTGUARD_API_URL=http://127.0.0.1:18000`; dashboard is serving on `127.0.0.1:3432` and the Candidate API health endpoint on `127.0.0.1:18000` returns HTTP 200. Authenticated end-to-end assignment against the live tenant still requires operator sign-in and must be verified in the browser.
- Dashboard typecheck passed; full Playwright suite passed 140/140. Production build completed successfully.


## 2026-12-04 Case status placement and unified case action

- Restored the case-row `Alert Status` dropdown with `New`, `In Progress`, and `Resolved`, backed by the tenant-scoped `PATCH /api/workspace/cases/{case_id}` endpoint. Successful changes update the visible case status and status summary counts; write controls are shown only when the workspace reports case-management permission.
- Removed the `New` status subtitle from the case title/description cell. The status now appears only in the dedicated Alert Status column.
- Removed the duplicate `View Evidence` action from case rows. `Open Case` is the single case-row action and continues to open the case detail view with its Overview, Issues & Insights, and Executions tabs. The separate alert-row evidence viewer remains available for alert records.
- Updated Playwright coverage for status options, persisted status changes, description cleanliness, and the single Open Case action. TypeScript and production build passed. Full Playwright suite passed 140/140 with one worker; the earlier parallel run had one timing-only AUTHGUI06 request-abort failure, which passed in isolation.


## 2026-12-04 Investigation table metadata order and card spacing

- Reordered the unified Investigations table so `Creation Date / Time` appears immediately after `Detected (PST)` for both alert and case rows. The alert creation timestamp is rendered once in the new column; case rows use their own `created_at` timestamp.
- Removed `Case Domain` from the unified table and the case Overview details because the current case schema does not provide this field. Remaining severity and SLA placeholders retain their existing explicit unavailable states.
- Added 12px horizontal inset to the Investigations case panel so its border no longer sits flush against the parent workspace edges.
- Added Playwright assertions for the 12-column table, timestamp placement, absence of Case Domain, and left/right panel spacing. Focused case workspace tests passed 4/4; management + case tests passed 31/31; full dashboard Playwright suite passed 140/140 with one worker. `npm run typecheck`, `npm run build`, and `git diff --check` all passed.


## 2026-12-04 Investigations workspace visual refinement

- Removed the redundant Alert Detection page heading, breadcrumb, and introductory copy from the Cases workspace; the Investigations panel is now the primary page content.
- Expanded the Cases workspace to full available content width and removed the panel's side margins.
- Reduced the four investigation summary cards to a compact 72px minimum height and added distinct Lucide icons for total, new, in-progress, and resolved counts.
- Styled the case status selector with semantic New / In Progress / Resolved color states, a custom chevron, focus ring, and disabled state.
- Increased the All severities select typography to 15px semibold for improved readability.
- Regression coverage asserts heading removal, full-width layout, compact icon cards, severity typography, and styled case status selector.

## 2026-12-05 dashboard shell, navigation, and hosted CI verification

- GitHub Actions Run `101` for commit `a0343f5ad383a274fc30537ee55657ff05c74cec` completed successfully: **6/6 jobs PASS** (backend, gateway, supervisor, dashboard, Linux Agent, Windows Agent). This is hosted CI evidence and does not replace live Windows Test VM enrollment/mTLS validation.
- Applied the Alert Detection fixed-viewport behavior across desktop dashboard routes: the application shell remains fixed, the active workspace owns vertical scrolling, the sidebar navigation has its own bounded scroll, and the global footer remains anchored. At mobile widths, natural page scrolling is retained and horizontal viewport overflow is regression-tested.
- Replaced the standalone Endpoints navigation link with an accessible **Endpoint Management** disclosure containing **Endpoints** and role-authorized **Endpoint onboarding**. Added **DLP** and **Audit Logs** navigation destinations, visible only to Platform Super Admin and Tenant Admin through server-derived `can_manage_users` / `platform_admin` permissions. Their current screens explicitly state that backend/API feature implementation is pending; Analyst/Viewer and direct unauthorized routes are denied.
- Removed **Recent platform activity** from Platform Overview. Audit-event persistence remains in the backend, but a dedicated searchable Audit Logs API/view is not yet implemented.
- Dashboard verification for this change: TypeScript typecheck PASS, Playwright **158/158 PASS**, and Next.js production build PASS. The new regression tests cover desktop shell locking, mobile scrolling/no horizontal overflow, Endpoint Management navigation, DLP/Audit readiness states, and removal of Recent platform activity.

## 2026-12-05 Stage B dashboard deployment and Run #102 reconciliation

- Confirmed the reason the UI changes were not visible after commit `b101ee0`: the browser was using a separately staged Stage B dashboard runtime at `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922\application\dashboard-ui` on `127.0.0.1:3432`, not the repository's `dashboard/` tree. A Git push alone does not deploy this candidate copy.
- Built the repository dashboard from commit `b101ee0` with the Stage B-only API rewrite `PERSISTGUARD_API_URL=http://127.0.0.1:18000`; build ID `vPGzGFrv_AnWQqS3BjEv1`. Deployed only the `.next` build to the identified Stage B dashboard runtime. Preserved the prior build at `rollback/dashboard-ui-next-pre-b101ee0-20261205` before restart.
- The new dashboard is running on `127.0.0.1:3432`; its API rewrite targets `127.0.0.1:18000`. Candidate API `/healthz` and `/readyz` remain HTTP 200. PostgreSQL remains bound to `127.0.0.1:55432`. No production database/service or live endpoint was used.
- Live browser verification against the deployed Next.js process passed **4/4** using a separate synthetic fixture API: desktop shell scroll ownership, Endpoint Management with both children, DLP and Audit Logs destinations, mobile 390px layout, removal of Recent platform activity, and Analyst/Viewer denial of DLP/Audit navigation. Fixture process was stopped after verification.
- GitHub Actions Run `102` for `b101ee0` completed **5/6 jobs PASS**; Dashboard failed because `cases-workspace.spec.ts` still asserted that Investigations cards must match Dashboard card height. That contradicts the requested compact 118px Investigations cards (`.cases-metric { min-height: 118px }`). Updated the test to assert the intended 118px height and padding instead of equality with Dashboard cards.
- Local verification after the correction: TypeScript typecheck PASS; Playwright **158/158 PASS** with four workers; Next.js production build PASS with the Stage B API rewrite. The transient one-test failure in the eight-worker run was not reproducible in the focused test or four-worker full run.
- PG-AG-01 remains PARTIAL. Real Windows Agent enrollment/mTLS on the dedicated Test VM is still pending a fresh remote-control pairing session; Microsoft Defender is absent on that VM and is recorded as an environment limitation, not equivalent antivirus validation.

## 2026-12-05 Global responsive parity and navigation refinement

- Used Alert Detection as the canonical 100% browser-zoom reference. Removed the shared desktop workspace page-root width cap so Dashboard / Platform Overview and all authenticated modules use the full available workspace column, matching Alert Detection. Table overflow remains contained within table-scroll regions; the desktop shell remains fixed with workspace-owned scrolling and mobile keeps natural scrolling.
- Added responsive parity regression coverage comparing Platform Overview and Alert Detection at 1915, 1365, 1024, 960, 768, 390, and 320 CSS px, including full-width root geometry and no document-level horizontal overflow.
- Endpoint Management now closes automatically when the active workspace changes. Audit Logs moved to the final Operations navigation position while remaining restricted to authorized administrator roles.
- Local verification: TypeScript typecheck PASS; full Playwright dashboard suite **160/160 PASS**; Next.js production build PASS. Focused responsive/navigation tests PASS **10/10**. Live-runtime browser smoke passed **2/2 on port 3426** and **2/2 on port 3432**, comparing Platform Overview with Alert Detection at 1915, 1365, 1024, 768, 390, and 320 CSS px and validating dropdown auto-close plus Audit Logs final position.
- Deployment verified: both `127.0.0.1:3426` and `127.0.0.1:3432` return HTTP 200 and serve identical build ID `1v9Yloq-gGmnbJ85ZRxB0`. Both API rewrites target only Stage B Candidate API `127.0.0.1:18000`; `/healthz` and `/readyz` return HTTP 200. PostgreSQL remains bound only to `127.0.0.1:55432`. Immediate rollback build `ozpz69Vv9_2L5T8J7iPzf` is preserved for both runtimes; the older `vPGzGFrv_AnWQqS3BjEv1` rollback copy is also retained.
- Temporary synthetic browser fixture services were stopped and the temporary smoke spec removed. No candidate database fixtures or production services were modified by UI verification.


## 2026-12-05 Endpoint-row scan action

- Added a role-gated `Run scan` action to eligible endpoint rows. The action is shown only when the server-provided scan-management capability is present, the active tenant view is selected, and the endpoint is approved Windows.
- The action opens the existing Queue Windows scan dialog with the selected endpoint prefilled; queue submission remains a separate explicit user action. Viewer role does not receive the action.
- Verification: dashboard TypeScript typecheck PASS; Next.js production build PASS; full Playwright dashboard suite PASS (163/163), including Admin/Analyst preselected dialog and Viewer action denial. `git diff --check` PASS.


## 2026-12-05 — Dashboard build isolation and parity deployment

- Added allowlisted dashboard build instances: manual fixture `.next-3426` with API upstream `127.0.0.1:3425`, and Stage B Candidate `.next-3432` with API upstream `127.0.0.1:18000`. Ordinary Playwright builds continue using default `.next`.
- Restored the synthetic fixture API on loopback 3425; `/healthz` returned HTTP 200. No production database or real endpoint was used.
- Both isolated Next.js production builds passed. The `3426` manifest targets only `127.0.0.1:3425`; the `3432` manifest targets only `127.0.0.1:18000`. The original processes were restarted with matching instance settings; both live roots return HTTP 200 and serve 11 static asset references. Fixture API `/healthz` returns HTTP 200.
- Regression tests cover both instance-to-build mappings, default behavior, and rejection of unknown instance names (4/4 PASS). Dashboard typecheck PASS; Playwright E2E PASS (163/163). Playwright discovery is restricted to `*.spec.ts`, and its server explicitly selects the default `.next` build to prevent environment leakage into the manual fixture instance. No production database or real endpoint was used.
