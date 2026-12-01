# PersistGuard Project Status

Last updated: 2026-12-01
Source of truth: GitHub `main`.

## Current engineering integration
- Repository-wide agent instructions, constraints, development workflow, quality gates, and failure register are in place.
- CI provisions a separate non-superuser PostgreSQL regression database for backend lifecycle identity coverage and includes a Windows supervisor job.
- Latest observed GitHub Actions run on source `ab3ee70647eb7c3c363db05a8e5f5c9b3b1eea3d` had 5/6 jobs pass; the Windows supervisor job failed on a test mock poll sequence. The local correction is not yet pushed, so hosted CI remains pending.

## Verified in this local integration session
- Local `main` was fast-forwarded from `910d0b11e8c1514f306cb55b904b6b7ac1a04516` to `ab3ee70647eb7c3c363db05a8e5f5c9b3b1eea3d`.
- Corrected the Windows adapter failure-injection test's child-poll sequence; targeted adapter suite: 18 tests passed.
- Added structured JSON supervisor lifecycle diagnostics with a per-controller correlation ID and an explicit allowlist of safe fields.
- Added regression tests for correlation continuity and exception-secret redaction; focused controller suite: 15 tests passed.
- Full Windows-host supervisor suite: `& .\backend\.venv\Scripts\python.exe -m unittest discover -s operations/process_supervisor -t . -v` — 245 tests passed (2026-12-01, local Windows host).
- `git diff --check` passed.
- No production/live database was contacted, migrated, seeded, or modified. No running service was started, stopped, restarted, installed, upgraded, or reconfigured.

## Not yet verified
- GitHub Actions rerun containing the local test and diagnostics changes; requires commit/push authorization.
- Backend lifecycle test against the CI regression database on a fresh hosted run.
- Full component and integrated candidate acceptance.
- Stage B candidate acceptance and Stage C representative restore/recovery drill.
- Hosted CI has not yet rerun with the local diagnostics and child-poll regression changes.

## Current blockers and risks
- Stage B remains BLOCKED. Read-only inspection found `%LOCALAPPDATA%\PersistGuard\StageB-Candidate`, but it contains authentication/key material, empty evidence/log folders, a zero-byte lock, no identified running candidate process, and no verified build hash, API origin, dedicated database identity, test endpoint, or rollback operator/window. It is not approved as a drill target.
- Stage C remains PRELIMINARY / NOT ACCEPTED. No current database dump/archive or `StageC-Restore` destination was found under `%LOCALAPPDATA%\PersistGuard`; the existing named backup folders are source-code snapshots, not verified database backups. Historical synthetic restore clusters were removed.
- Do not start, modify, attach, restore, or clean up any of these resources without explicit target-specific authorization. See the dated evidence in `docs/operations/PRODUCTION_RESILIENCE_STAGE_B.md` and `docs/operations/PRODUCTION_RESILIENCE_STAGE_C.md`.

## Gate status
See `engineering/QUALITY_GATES.md`. Local supervisor regression evidence is recorded; integrated candidate and operational acceptance gates remain NOT VERIFIED. Do not mark a gate PASS without the required target-specific evidence.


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

- Current phase: **local integration hardening / pre-candidate readiness**. The tenant/group/endpoint inventory feature slice is implemented and locally regression-tested.
- Immediate next engineering item: reconcile the Stage B candidate launcher configuration with the provisioned isolated Stage B database identity and documented API port. Add regression coverage and verify readiness without starting the candidate API.
- Stage B candidate runtime/API acceptance remains BLOCKED until configuration, dedicated process identity, endpoint health, evidence capture, and rollback controls are independently verified and authorized.
- Stage C remains PRELIMINARY / NOT ACCEPTED until an approved representative non-synthetic backup is available and a controlled restore/recovery plan is authorized.
- Cross-platform agent support and product security gates remain partial/unverified; compile-only evidence is not runtime support.
