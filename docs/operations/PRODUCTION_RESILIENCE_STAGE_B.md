# Production resilience Stage B — work in progress

The owner authorized Stage B and subsequent work. Stage B is not yet accepted or
deployed; [Stage C preliminary evidence](PRODUCTION_RESILIENCE_STAGE_C.md) is
recorded separately. Production rollout remains a separate decision.

The gateway now handles termination or listener failure by draining HTTP
requests before closing its database pool. A 30-second drain budget triggers a warning; the process
continues waiting if a request is still active rather than closing a pool in
use. An external supervisor may still forcibly terminate the process, so this
is not a guarantee of bounded shutdown. Gateway startup errors remain failures.
The API already awaits its alert and scheduler workers before engine disposal.

The subsequent local worker-supervision increment restarts unexpectedly exited
alert and scheduler loops with at most five exponential-backoff retries; after
exhaustion readiness reports an unready worker until process restart. The retry
budget resets only after sustained successful cycles. Shutdown signals both
workers and waits for them and any retained dependency probe before engine
disposal; a warning reports an exceeded drain budget. Dependency checks may use
a cache for two seconds by default (configurable from zero to five seconds), so
dependency loss and recovery may be observed after that delay. This is separate
from a deployment supervisor and does not prove production rollout.

On 2026-11-30, the first full regression exposed a duplicate evaluation receipt
under concurrent workers. The worker now rechecks the receipt after locking the
scan, using a fresh statement snapshot. A subsequent guarded disposable-database
run passed **197/197** backend tests in 125.347 seconds, including the concurrent
alert test, plus **4/4** SUP21–SUP24 in 3.577 seconds. Compileall, pip check,
Alembic head and no-drift checks passed; no test was skipped and no targeted
resource/connection warning was detected. Dedicated supervisor and readiness
tests passed **11/11** and **9/9**, respectively. No live deployment was tested.

Local gateway tests passed for an active request exceeding the drain budget,
startup and listener failure with an active request, and a stopped/restarted loopback listener. The PostgreSQL-backed
gateway test passed on a fresh isolated loopback cluster, including identity,
heartbeat and identical upload replay after restarting the test gateway. The
first run exposed an outdated heartbeat timestamp assertion in the test; after
updating the expected timestamp, the integration rerun passed with no skips.

The guarded backend runner verified both non-superuser regression identities,
then passed 177/177 tests in 56.101s, including the three Stage B tests. Those
tests show worker threads and an in-flight readiness probe complete before pool
disposal, and terminate only a test-owned PostgreSQL connection to verify
rollback and recovery. SUP21–SUP24 passed 4/4 in 3.589s; compilation, pip check,
Alembic head and no-drift checks passed. The disposable clusters were stopped and
removed. These tests do not establish a live agent or production recovery
result; no VM watcher was interrupted.

The next proposed exercise is documented in the [controlled drill plan](STAGE_B_CONTROLLED_DRILL_PLAN.md).
It requires a separately identified test candidate and target-specific approval;
no deployment has been performed by preparing that plan.

Gateway `go test -v ./...` passed with the database integration enabled; the
expected negative TLS cases logged rejected handshakes. Agent `go test ./...`
passed in 4.822s outside the sandbox after the sandboxed run could not access
user DPAPI and test Registry fixtures. Dashboard TypeScript checking passed.
The full dashboard regression passed 103/103 in 1.4 minutes outside the sandbox,
including its production build and the existing browser outage, retry, session,
and tenant-isolation checks. Two earlier sandbox runs did not return a final
summary and were interrupted; they are not counted as passes. Node printed
color-environment notices during setup.

An additional supervised API-process experiment used the previously verified
source candidate, a fresh loopback-only PostgreSQL cluster on port 62368, and
an API process on port 62369. The test verified database/user
`persistguard_regression` as non-superuser, applied the schema and generated a
synthetic authentication key. A test harness started the API, waited for
readiness, and requested graceful stop via its private stdin control; the process
exited successfully and no connections with the test application name remained.
The harness restarted it and observed readiness. Stopping only the disposable
database caused readiness HTTP 503; starting it again recovered readiness. The
observed stop was 0.359 seconds and recovery after database start was 0.094
seconds. These are fixture timings, not production guarantees. The process,
database and synthetic files were removed after the test.

This exercised a real API process and a test-only harness, not a configured
production supervisor, Windows service control, gateway process, browser session
or enrolled agent. No backoff policy, real heartbeat, production database or
live VM was exercised. Stage B remains incomplete until the relevant remaining
checks in the controlled drill plan are verified on an identified test candidate.

The gateway candidate binary was subsequently exercised as a separate real
Windows process with a synthetic CA, client certificate and registered test
endpoint in a new disposable PostgreSQL cluster. The test controller delivered
Ctrl-Break to the process's own console group. Shutdown exited successfully in
0.062 seconds and left zero gateway-named database connections. After restart,
the same synthetic mTLS identity authenticated and heartbeat advanced. Stopping
only the test database made heartbeat return 503; after database restart, identity
and heartbeat recovered. The successful run used gateway port 51332 and database
port 51331; its temporary cluster, certificates and files were removed. The
initial attempt failed because the test controller was still attached to its own
console; detaching before attaching to the test process corrected the controller.
No gateway code change was required. This does not establish a Windows Service
Control Manager stop, a configured production supervisor/backoff, a real agent,
or production recovery timing.

The candidate supervisor CLI now checks that its own child owns the IPv4
loopback listener before and after readiness probing. A foreign or unverifiable
listener is unready; IPv6 health addresses are rejected until ownership can be
verified for them. On 2026-11-30, 104 candidate security tests and the final
129-test supervisor suite passed, including a live foreign-listener check. The
targeted CLI suite passed 18/18. These tests do not establish deployment-supervisor
acceptance.

Candidate launcher/supervisor wiring now uses the bounded private stdin protocol
for the operator-entered database password on every child start. The supervisor
checks candidate layout and ACLs before creating its lock, sanitizes the child
environment, verifies listener ownership and restarts the child under its
existing budget. On Windows the base interpreter is launched directly with the
configured virtual-environment site packages, so its owned PID can own the
listener. The password remains in supervisor memory for restarts; Python strings
cannot be reliably erased. Failed transfer retains unresolved child ownership
and the recovery marker if exit cannot be confirmed.

On 2026-11-30, the final 109 candidate/security tests passed, including the
standalone bootstrap test; the targeted supervisor integration set passed 5/5.
The 133-test supervisor suite passed, including a synthetic Windows child that
restarted, received the private pipe again, became ready on its owned listener,
and shut down gracefully. One initial integration test exposed Windows venv
launcher PID indirection; the direct-interpreter fix passed on rerun. The guarded
launcher has not yet been started under the integrated supervisor against a
fully provisioned candidate database; these results do not establish live
candidate or production acceptance.

## Supervisor and recovery runbook

Use this guidance only for an independently configured isolated candidate or a
deployment separately approved for a maintenance window. Record the candidate
build and prior working build, configuration, and rollback procedure first.
The gateway is a console process; this change does not add Windows Service
Control Manager integration. A supervisor must use a stop mechanism actually
delivered to the process (for a console session, Ctrl+C), and must not assume a
Windows service stop sends a Unix signal.

1. Start the intended PostgreSQL instance and verify its identity and schema.
   Keep existing protected session keys, agent CA, TLS keys, database settings,
   and endpoint identity unchanged. Start the API and wait for `/readyz` to
   report ready before directing dashboard traffic to it. Start the gateway
   using its established TLS and database configuration, then the dashboard
   and existing agent watcher. Do not issue new enrollment credentials merely
   to restart a component.
2. For automatic recovery, configure the chosen supervisor with bounded retry
   delay and a maximum retry count, alerting an operator when exhausted. A
   suggested starting policy is 1, 2, 4, 8, then 16 seconds, at most five
   attempts; these numbers are operational guidance, not measured guarantees.
   Reset the count only after sustained healthy operation. Avoid concurrent
   restart attempts or repeated writes on a failed request.
3. On shutdown, remove the instance from traffic, request graceful stop and
   allow API workers/probes and gateway requests to drain. The gateway logs a
   warning after 30 seconds and still waits. The API can also wait beyond its
   response budgets for synchronous work. A supervisor kill deadline can
   interrupt work; record it and investigate a stalled drain before any forced
   termination. Never manually dispose an in-use pool. A rolled-back or
   uncertain write must be checked for its result before operator resubmission.
4. If a candidate remains unready, inspect sanitized service logs and the
   authorized operator diagnostics. Verify database and authentication-store
   access and worker status; do not copy connection strings, tokens, or keys to
   tickets. Restore the recorded previous build and its compatible configuration
   under the deployment's rollback procedure if the candidate does not recover.
   Do not replace stable keys or roll back schema without a separately reviewed
   compatible recovery plan. Recheck readiness, agent heartbeat and a synthetic
   scan receipt on the intended candidate before restoring traffic.

After the candidate is already running, these read-only PowerShell checks use
the operator's verified URL. Substitute the actual trusted HTTPS origin for a
remote deployment; do not disable certificate validation.

```powershell
$pgCandidateBase = 'http://127.0.0.1:8000'
Invoke-RestMethod "$pgCandidateBase/healthz" -TimeoutSec 7
Invoke-RestMethod "$pgCandidateBase/readyz" -TimeoutSec 7
```

Expected: `status : ok` and `status : ready`. A 503 from readiness means the
candidate is not ready; a 404 can mean an older build. These commands do not
restart a service or prove heartbeat or upload recovery. For a separate test
endpoint, follow [Windows integration testing](../testing/WINDOWS_AGENT_INTEGRATION_TESTING.md)
to confirm identity, a fresh heartbeat and a scan receipt.

## Running the remaining regression checks

The operator must supply both database URLs privately to the guarded acceptance
runner. It verifies both database/user identities and superuser status before
any regression test. Do not use a live database or paste URLs in chat.

```powershell
Set-Location 'C:\Users\APM\Desktop\PersistGuard\backend'
$pgCompatPython = Join-Path $env:LOCALAPPDATA 'PersistGuard\venv-compat\Scripts\python.exe'
& $pgCompatPython .\run_phase2_acceptance.py
```

Expected: both identities verified as non-superuser `persistguard_regression`,
the actual suite count and schema checks pass without skips, and `Acceptance
completed`. The runner prompts privately for missing URLs. Gateway integration
additionally needs a PostgreSQL driver-compatible URL in
`PERSISTGUARD_GATEWAY_TEST_DATABASE_URL`; its test verifies the target identity
before creating rows. Provision this only for the same isolated database and
run from `gateway` with `go test -v ./...`. Expected: the gateway integration
test passes rather than skips, including restart, heartbeat and replay checks.
Do not print the URL. These tests create uniquely scoped fixture data and clean
it up; they do not change the running live host.


## 2026-12-01 local target discovery (read-only; pre-provisioning baseline superseded by later execution results)

The repository owner could not identify the Stage B/C operational targets, so a read-only inspection was performed on the local Windows host. No target was assumed or modified.

- A directory exists at `%LOCALAPPDATA%\PersistGuard\StageB-Candidate`. It contains candidate-local authentication material and signing/session key files, plus `evidence`, `logs`, and `locks` directories. The evidence and log directories contained no files at inspection time.
- `locks\candidate-api.lock` was zero bytes. This is not evidence of a running or healthy candidate.
- No running process was identified by a PersistGuard/candidate command-line match during inspection. No candidate-owned listener was identified.
- No candidate executable/build identity, artifact hash, verified API origin, dedicated database host/name/role, test endpoint, test tenant, or rollback operator/window was established from the inspected candidate directory.
- The local `%LOCALAPPDATA%\PersistGuard\backups` tree contains named source-code snapshots. It is not proof of a database backup or a restorable candidate release.

**Historical disposition at discovery time:** the legacy Stage B target was NOT IDENTIFIED and the controlled drill was BLOCKED. The legacy `StageB-Candidate` directory remains sensitive and must not be used. The separately created Stage B environment and its current limitations are documented in the later provisioning section below. Do not read, copy, expose, rotate, or delete credentials in the legacy directory.


## 2026-12-01 isolated candidate provisioning

A new empty filesystem scaffold is created at `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922`, separate from the legacy sensitive candidate. Its database, candidate build, logs, artifacts, evidence, and rollback plan are not yet provisioned. See [Stage environment provisioning](STAGE_ENVIRONMENT_PROVISIONING.md) and the target's `ENVIRONMENT.md`. Stage B remains BLOCKED; no drill was run.


## 2026-12-01 isolated cluster and candidate preparation

PostgreSQL 18.6 clusters are running on loopback-only ports 55432 (Stage B) and 55433 (Stage C). Each has its own data directory, database, bootstrap role, and non-superuser application role. SCRAM-SHA-256 is configured for host/local authentication and password encryption. Application identities, data directories (via bootstrap role), ports, listen addresses, and role privilege flags were verified; cross-cluster app-role authentication was rejected. Credential passfiles are protected under each target's `database/private/` directory and are not in the repository.

Stage B was migrated to `0024_alert_suppression (head)` with no Alembic drift. It contains only synthetic fixtures: one organization, user, endpoint, case, and completed scan job. Candidate artifacts include a committed source archive, Windows agent/gateway binaries, and dashboard production build; SHA-256 values are in `artifacts/build-manifest.json`. Build source commit: `ab3ee70647eb7c3c363db05a8e5f5c9b3b1eea3d`. Dashboard API rewrite target is the isolated placeholder `http://127.0.0.1:18000`; no application runtime was started.

Stage C's input backup was generated from the Stage B synthetic database, not from production. The custom-format archive's SHA-256 is in `backup-input/backup-manifest.json` and the archive is marked read-only. Restore completed into the Stage C database. Row counts match across all 21 public tables, including the five seeded fixture rows; Stage C Alembic current is `0024_alert_suppression (head)` and Alembic check reports no drift. See `evidence/restore-validation.json`.

**Historical isolation note (superseded 2026-12-01):** at initial provisioning both PostgreSQL processes used the interactive Windows account. Separate virtual service identities and per-environment ACLs were subsequently provisioned and verified below. Stage B runtime/API validation, representative approved non-synthetic backup, and operational drills remain pending.


## 2026-12-01 elevated Windows service identity and ACL verification

Stage B PostgreSQL is registered as demand-start service `PersistGuardStageB`, running as virtual account `NT SERVICE\PersistGuardStageB` with service SID type UNRESTRICTED. Stage C is registered as demand-start service `PersistGuardStageC`, running as `NT SERVICE\PersistGuardStageC` with service SID type UNRESTRICTED. Both services were started successfully. The actual PostgreSQL postmaster process owner was queried from Windows and matched the respective service account; listeners remained bound only to `127.0.0.1:55432` and `127.0.0.1:55433`.

Filesystem ACLs now grant each service account read/execute on its own environment root/database parent and Modify (inheritable) on its own PostgreSQL cluster data and logs. Neither service account has an ACE on the other environment root or either `database/private` credential directory. The interactive operator, local Administrators, and SYSTEM retain administrative access. Both application roles authenticated to their own database and were rejected by the other cluster. Alembic current/check passed for Stage B and Stage C at `0024_alert_suppression (head)`; synthetic row counts still match across all 21 public tables.

The services are intentionally demand-start/manual; automatic startup and reboot persistence have not been configured or tested. The existing `postgresql-x64-18` service on port 5432 remains running as `NT AUTHORITY\\NetworkService` and was not changed. Stage B candidate API/runtime and operational drills remain pending.


## 2026-12-01 candidate launcher source reconciliation

The candidate launcher targets isolated Stage B database `persistguard_stageb_20261201`, application role `persistguard_stageb_app`, loopback PostgreSQL port `55432`, and API/dashboard origin `http://127.0.0.1:18000`. Its schema guard requires `0025_tenant_groups_categories`. The separately authorized database migration is complete and independently verified; see the migration evidence section below. Source-level and mocked supervisor tests passed (246 tests). Candidate API startup and operational drills remain unperformed and require separate authorization.

## 2026-12-01 authorized Stage B schema migration evidence

The isolated Stage B database was migrated after explicit operator authorization. Target identity was verified before mutation: environment `stage-b-20261201-0922`, PostgreSQL 18.6, `127.0.0.1:55432`, database `persistguard_stageb_20261201`, application role/database owner `persistguard_stageb_app` (non-superuser), and bootstrap role `persistguard_stageb_admin`. Pre-migration Alembic revision: `0024_alert_suppression`.

A custom-format pre-migration backup was created and archive-validated at `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922\database\backups\persistguard_stageb_20261201-pre-0025-20261201.dump`; size 57,521 bytes; SHA-256 `3B500E92D4571DF256C3E23335EC071F5176945A1EBA7B98C52FED53DBDD29A5`.

Applied `0025_tenant_groups_categories` through Alembic using the non-superuser application role. Post-migration revision is `0025_tenant_groups_categories (head)`. `alembic check` reports no new upgrade operations. Verified the organization category column, tenant_groups table, endpoint group_id column, `uq_tenant_groups_org_name` index, and `fk_endpoints_group_tenant` composite foreign key. Existing synthetic fixture counts remain organizations=1, endpoints=1, cases=1, scan_jobs=1; tenant_groups=0.

At the time of the migration-only checkpoint, the full Windows process-supervisor suite passed (246 tests) and the candidate API was not started. Superseded by the dated runtime-validation section below: API health/readiness now pass. No Stage C action, production PostgreSQL service change, or operational drill was performed. Runtime startup was separately approved and performed within the dated isolated Stage B candidate scope.


## 2026-12-01 dated Stage B candidate provisioning and runtime validation

Target environment: `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922` (environment ID `stage-b-20261201-0922`). The legacy `%LOCALAPPDATA%\PersistGuard\StageB-Candidate` directory is sensitive and was not used.

- Fresh candidate-only Fernet session key and RSA-3072 JWT key pair generated. The public-key SHA-256 fingerprint is recorded in `database/cluster-manifest.json`; private material remains in the candidate `keys` directory.
- Protected ACLs applied to `auth`, `keys`, `locks`, and `evidence`; only the current operator SID, SYSTEM and local Administrators have FullControl. Child ACL inheritance was verified.
- Launcher now checks the candidate cluster's own `database/cluster/pg_hba.conf`; ACL verification is scoped to the application-sensitive directories and does not traverse PostgreSQL's service-owned cluster/log trees.
- Read-only DB guard passed: database `persistguard_stageb_20261201`, role/owner `persistguard_stageb_app`, `127.0.0.1:55432`, non-superuser, no role memberships, schema `0025_tenant_groups_categories`.
- Candidate API started on `127.0.0.1:18000`. `/healthz` returned `{"status":"ok"}`; `/readyz` returned HTTP 200 `{"status":"ready"}`. This confirms startup/readiness only.
- Dashboard build/typecheck passed. Authenticated GUI demo is fixture-only at `http://127.0.0.1:3426`; it uses synthetic fixture API/data and must not be represented as a connection to the Stage B database/API.
- Candidate Stage B has one seeded synthetic analyst account with no linked identity. Therefore authenticated dashboard-to-candidate evidence-view testing is still pending. No operational drill or rollback drill was run.

## 2026-12-05 isolated Nginx mTLS acceptance checkpoint

- Reverified the Stage B target read-only before test writes: PostgreSQL `127.0.0.1:55432`, database `persistguard_stageb_20261201`, non-superuser role `persistguard_stageb_app`, schema `0029_alert_assignment_evidence`. The candidate cluster manifest and environment record now reflect the actual schema; the earlier pre-0026 backup is not described as a pre-0029 backup.
- Kept the existing Candidate Supervisor API on `127.0.0.1:18000` and dashboard on `127.0.0.1:3432` running. Started a separate temporary FastAPI process on `127.0.0.1:18001` with lifespan disabled to avoid starting duplicate background workers.
- Ran official Nginx 1.30.8 image pinned to `nginx@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3`; Nginx was published only on `127.0.0.1:18443` and proxied to the loopback-only test API.
- **17/17 synthetic checks passed:** TLS 1.3, mandatory client certificate, missing/untrusted/expired client rejection, TLS 1.2 rejection, proxy-header overwrite, direct API spoof rejection, certificate/endpoint/tenant identity, heartbeat/network inventory, endpoint-scoped scan-job poll, cross-tenant result denial, result ingestion/idempotent replay, and revoked/expired/superseded credentials plus unapproved endpoint/suspended tenant rejection.
- Synthetic tenant/user/endpoint/credential/job rows were removed. Post-test counts match the pre-test baseline (organizations=1, users=2, endpoints=1, agent_credentials=0, scan_jobs=1). The temporary API, Nginx container, certificates, proxy-secret configuration, and test harness were removed. Existing candidate API health/readiness remained HTTP 200.
- Sanitized evidence: `%LOCALAPPDATA%\\PersistGuard\\StageB-Candidate-20261201-0922\\evidence\\agent-gateway-mtls-acceptance-20261205.json`. No production database on port 5432, live endpoint, production credential, or production service was used.
- **Acceptance boundary:** this validates the FastAPI agent-gateway trust boundary behind Nginx with synthetic certificates. It does not prove a real Windows agent enrollment/DPAPI session, a live agent heartbeat/scan, standalone Go gateway PostgreSQL integration, Windows service lifecycle, representative recovery, or a controlled deployment/rollback drill. Stage B remains in progress.


## 2026-12-05 enrolled Windows Agent connectivity follow-up

The subsequent Stage B test used the separately enrolled Windows endpoint `DESKTOP-ITDE5J2`. The actual Agent completed mTLS identity verification with its DPAPI-protected device key and issued client certificate, sent a successful heartbeat, and polled once with no queued job. This supersedes the earlier statement that no enrolled Windows Agent had been exercised, but does not establish scan-job execution, result ingestion, certificate revocation, Windows Service lifecycle, or production readiness. No production service/database or live-lab watcher was used. See `PROJECT_STATUS.md` for the endpoint-scoped evidence summary.
