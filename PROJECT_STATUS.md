# PersistGuard Project Status

Last updated: 2026-12-02
Source of truth: GitHub `main`.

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

- Current phase: **Stage B candidate integration hardening / pre-acceptance**. Candidate database migration, guarded API startup, health/readiness checks, backend regression, and dashboard fixture GUI validation are complete. Full authenticated dashboard-to-candidate evidence integration and operational acceptance remain pending.
- Stage B database migration to `0026_alert_resolution_audit` is COMPLETE and independently verified on the isolated target. The separately authorized candidate API is running on `127.0.0.1:18000`; `/healthz` and `/readyz` are verified. Next gate is authenticated dashboard-to-candidate evidence-view integration using a properly linked candidate login identity.
- Stage B candidate runtime/API startup and health/readiness are VERIFIED. Full candidate acceptance remains PARTIAL until authenticated evidence-view integration, representative evidence capture, and controlled rollback/operational acceptance are completed. Do not run an operational drill without separate authorization.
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
