# Stage B controlled deployment drill — review plan

Status: **isolated candidate verification in progress**. The current login build
and VM watcher have not been stopped or changed. No production deployment or
live-lab interruption is authorized by the isolated test.

On 2026-11-29 the owner authorized continuing the recommended work and testing.
A new disposable local source candidate was copied and verified (231 files).
Its gateway built and passed its full integration test against a fresh loopback
PostgreSQL cluster, including registered device identity, heartbeat and replay
after test gateway restart; the test cluster was stopped and removed. The gateway
binary SHA-256 was `257C0370DF821D07585ABDE28188F49AB025876A01A07337FA6C7C53A3AEF9F7`.
Python compilation and pip check passed, as did a webpack dashboard build using
the existing local dependencies and a synthetic fixture API URL. This build is
not configured as a live candidate. A deployed supervisor restart, a
separate enrolled Windows test endpoint and controlled network interruption
remain unverified. The temporary snapshot precedes this evidence note and is not
a final release manifest.

A subsequent real API subprocess test used a test-only harness and disposable
database: graceful stop released its database connections, the restarted API
became ready, and database outage/restart produced 503 then recovered. See the
[observed results and limits](PRODUCTION_RESILIENCE_STAGE_B.md). A deployed
supervisor's backoff, browser session and separate enrolled
Windows agent remain unverified.

A later real gateway-process test passed graceful Ctrl-Break shutdown, database
connection release, synthetic mTLS identity and heartbeat after restart, and
heartbeat recovery after a disposable database outage. See the
[Stage B evidence](PRODUCTION_RESILIENCE_STAGE_B.md). This used a test console
controller, not the deployment's supervisor or an enrolled Windows agent.

Preparation on 2026-11-29: copied 231 existing tracked and non-ignored untracked
working-tree files to a temporary local directory, verifying each copied SHA-256
against its source. A manifest was written inside the copy. This is a review
candidate, not yet an approved or durable release; ignored dependencies, local
secrets and runtime state were not copied. The gateway binary built from that
copy has SHA-256 `CE396EB22B219F316BD4A995E3A6E3D3806FEAF5F0041959D413700288079945`.
The API/dashboard artifacts and isolated candidate are still to be prepared and
verified. The temporary copy predates this status note; regenerate and reverify
the snapshot before treating it as a final source manifest.

## Scope and evidence

The proposed drill is for a **separate, explicitly identified non-production
candidate** with its own disposable database, authentication state, keys, test
accounts, and enrolled test endpoint. Do not point it at the existing lab or
reuse its VM enrollment. A deployment affecting the existing lab or its watcher
requires a separately identified target, impact assessment and authorization.

Stage B's isolated tests established 177/177 backend and 103/103 browser passes,
test-owned PostgreSQL connection interruption and rollback, and test gateway
restart/heartbeat/replay. They do not establish operating-system process shutdown,
supervisor recovery or a live Windows agent interruption. See the detailed
[Stage B evidence and runbook](PRODUCTION_RESILIENCE_STAGE_B.md).

The current repository is based on commit `adaf1d731422cd0f2566bacaf0a9cd426c0ac309`
with staged, unstaged and untracked Stage A/B work. That commit alone is **not**
the candidate. Before execution, freeze a reviewed source snapshot containing
all intended tracked and untracked files, build the API, dashboard and gateway
from that snapshot, and record SHA-256 hashes of the resulting deployment
artifacts and configuration manifest. Do not record secret values. If the source
or artifacts change after acceptance, repeat the relevant checks. The gateway
shutdown code changed after the database-backed gateway integration run; its
final local gateway suite passed, but run the integration suite against the
frozen candidate before a drill.

## Required decision record

Complete these fields before requesting execution approval:

- Candidate environment and owner: **not selected**; purpose, host names, test
  endpoint and network boundary must be explicit.
- Window and operator: **not selected**; identify a reachable rollback operator.
- Candidate source identity, artifact hashes, installed runtime configuration,
  supervisor and graceful stop mechanism: **not yet recorded**.
- Independent database host/port/name and verified non-superuser runtime role,
  schema `0024_alert_suppression`, test tenant/account and endpoint: **not yet
  verified**. Do not include a URL, token, password or key in this record.
- Prior candidate build, artifact hashes, configuration and its compatible
  rollback procedure: **not yet recorded**. Record whether the prior build has
  `/readyz`; do not require it of an older rollback build.
- Verified test-only backup and its recovery owner: **not yet recorded**. A
  readable archive is not evidence of a successful restore; this plan does not
  authorize a restore drill or changes to a production backup.
- Explicit interruption scope and stop conditions, including supervisor retry
  limit and maximum allowed downtime: **not yet approved**.

## Execution sequence after target-specific approval

1. **Preflight.** Independently identify the candidate's processes, listeners,
   database and endpoint; verify they are separate from the current lab. Verify
   baseline sign-in and roles, tenant isolation, a fresh heartbeat and existing
   evidence. Capture build identifiers, public health responses and a test scan
   receipt without recording sensitive payloads. Confirm no unexpected active
   jobs. Stop if any identity, artifact hash or rollback input differs from the
   approved record.
2. **Deploy candidate.** Use the candidate supervisor's documented start/stop
   mechanism; on Windows do not assume a service stop delivers a console signal.
   Stop routing test traffic, drain the candidate API and gateway, and verify
   their runtime database connections are released. Preserve its stable keys,
   test identities, schema and enrollment. Start the approved candidate; wait
   for readiness before routing test traffic. Do not alter existing lab services,
   firewall rules, trust stores, runtime grants or enrollments.
3. **Graceful restart.** Keep the enrolled test watcher running. Stop and restart
   only the identified candidate processes. Record elapsed times, process exit
   status, database connection release, restored session, verified identity and
   fresh heartbeat. Confirm the same test device and tenant are observed without
   re-enrollment. Verify the supervisor's actual retry count and delay against
   its configuration; do not claim bounded shutdown if a synchronous operation
   remains active beyond the warning budget.
4. **Controlled interruption.** Interrupt only an approved disposable network
   path or test-owned database connection; never stop or fault the shared or live
   database. Record the affected request, elapsed time, sanitized error and
   recovery after the path returns. Verify browser retry, session and tenant
   boundaries, and logout failure handling. Do not automatically replay an
   uncertain mutation. Reconcile its resulting state before any resubmission.
5. **Duplicate-safe recovery.** Use a test scan and its actual receipt. Repeat an
   identical upload through the supported test agent flow; check that it returns
   the original receipt, and that the worker creates one evaluation decision
   and no duplicate evidence or alerts. If the test agent cannot safely replay
   the identical result, record this criterion as unverified rather than editing
   persisted results or manufacturing a successful receipt.
6. **Closeout or rollback.** Record observed times, sanitized logs, expected and
   actual outcomes, and any incomplete checks. On an unexpected result, stop the
   drill, isolate the candidate from test traffic, and restore the recorded prior
   build and compatible configuration. Confirm its health, test identity and
   heartbeat before handing it back. Preserve evidence; do not silently reset
   data, change keys or roll back schema. Escalate a failed rollback to the
   named operator.

## Operator checks

Once a candidate is running, set the actual **verified** origin in the operator's
own PowerShell terminal. Use trusted HTTPS for remote hosts; do not bypass TLS.

```powershell
$pgCandidateBase = 'http://127.0.0.1:8000' # replace with the verified candidate origin
Invoke-RestMethod "$pgCandidateBase/healthz" -TimeoutSec 7
Invoke-RestMethod "$pgCandidateBase/readyz" -TimeoutSec 7
```

Expected: `status : ok` and `status : ready`. Readiness HTTP 503 is a stop
condition until diagnosed; HTTP 404 can indicate an older build. These commands
do not prove identity, heartbeat or replay. Use the candidate's pre-existing
device key and certificate on the test endpoint with the documented commands in
[Windows integration testing](../testing/WINDOWS_AGENT_INTEGRATION_TESTING.md) and
[README agent identity and heartbeat](../README.md#check-the-windows-agents-gateway-identity).
Expected: the recorded test endpoint/tenant identity and a fresh heartbeat; no
new enrollment. Do not paste device credentials, URLs containing credentials,
or full inventory into chat.

## Acceptance and limitations

Accept only after every approved step has evidence, the candidate is healthy,
the test endpoint's heartbeat has recovered, and duplicate-safe behavior and
tenant/session checks are verified. Otherwise mark the relevant step **not
verified** and retain the reason. This establishes behavior only for the tested
candidate and supervisor; it is not a production rollout, an RTO/RPO promise,
or a Stage C restore exercise.

## 2026-12-02 evidence-view improvement — local verification

The Cases workspace evidence detail was changed from a raw JSON-only display to a structured, read-only snapshot panel. It displays evidence source, artifact index, scan job ID, attachment time in Philippine Time, and each attribute present in the stored snapshot. Nested objects and arrays are rendered recursively. A JSON null value is labeled **Missing in original snapshot**; fields absent from the snapshot are explicitly described as unavailable and are not inferred. The UI does not re-collect, mutate, or reattach evidence.

Verification performed against the isolated Stage B candidate and local dashboard:

- Candidate API /readyz: **ready**.
- Unauthenticated request to the candidate case-findings endpoint: **401**, as required before protected evidence can be disclosed.
- New structured evidence-view Playwright regression and existing Cases workspace navigation test: **2/2 passed**.
- Dashboard TypeScript typecheck: **passed**.
- Full dashboard Playwright suite at the initial checkpoint: **115 passed, 2 failed** (GUI17 and GUI18). These were subsequently diagnosed and resolved; see the 2026-12-02 follow-up verification below.
- Backend test_case_findings.py: **skipped** because PERSISTGUARD_TEST_DATABASE_URL is not configured. Its existing integration assertions cover cross-tenant case access (404), foreign scan-job access (404), and viewer write denial (403), but those database-backed assertions were not executed in this run.

Decision: **evidence-view implementation locally verified; Stage B acceptance NOT GRANTED**. Tenant-isolation integration evidence is incomplete until the backend test is run against a separately provisioned disposable PostgreSQL test database. No Stage C or production environment was changed.

## 2026-12-02 dashboard regression follow-up — fresh isolated verification

The earlier GUI17/GUI18 failures were retested using fresh Playwright web-server ports to avoid reusing the previously running fixture server and its in-memory state. GUI17 resolution audit details and GUI18 partial IP/MAC endpoint autocomplete both passed (**2/2**). GUI18 required an explicit `/pg-api/alerts/endpoints` rewrite placed before the dynamic `/pg-api/alerts/:id` route in `dashboard/next.config.ts`.

The complete dashboard Playwright suite then passed **117/117** using a fresh isolated fixture API and dashboard server. The dashboard TypeScript typecheck passed. `git diff --check` still needs a final clean run after normalizing the pre-existing end-of-file whitespace. These results validate dashboard regressions only; they do not complete backend tenant-isolation integration or Stage B acceptance.


## 2026-12-02 account-lifecycle readiness checkpoint

- Candidate DB `persistguard_stageb_20261201` at `127.0.0.1:55432` was verified
  before migration as `persistguard_stageb_app`, PostgreSQL 18.6, revision
  `0026_alert_resolution_audit`. It contained exactly one account:
  `stageb-analyst` (`e520a576-9e44-4d81-a000-9f41f35f04aa`, role `analyst`,
  `platform_admin=false`); there were no Platform Super Admin accounts.
- Explicit operator authorization was received on 2026-12-02 to migrate only this
  isolated Stage B database to `0027_user_account_lifecycle`. A custom-format
  pre-migration dump was created at
  `%LOCALAPPDATA%\\PersistGuard\\StageB-Candidate-20261201-0922\\database\\backups\\persistguard_stageb_20261201_pre_0027_20261202.dump`.
  `pg_restore --list` validated its archive table of contents. SHA-256:
  `4647DD1056C14279B0086423D1D8A53B00AB4BAFCB469634F8B30E7FAEA43A7C`.
- Migration completed successfully. The database now reports revision
  `0027_user_account_lifecycle`; `users.is_active` is `BOOLEAN NOT NULL DEFAULT
  true` and `users.auth_changed_at` is `TIMESTAMPTZ NOT NULL DEFAULT now()`.
  Post-migration verification confirms one existing active analyst account and
  zero Platform Super Admin accounts. No account was promoted or reset.
- Candidate launcher and its schema-head tests were updated from expected revision
  `0026_alert_resolution_audit` to `0027_user_account_lifecycle`; focused candidate
  supervisor tests passed (66 tests, 10 subtests).
- Guarded candidate storage ACL preflight passes. Candidate API port 18000 and
  dashboard port 3432 remain stopped. Do not start the API until original owner
  identity/recovery is resolved. The legacy GUI fixture on port 3426 is not the
  Stage B application.
- Stage C restore evidence remains synthetic-only and is not a valid source for
  the original Platform Super Admin identity. No user promotion or password reset
  was performed.


## 2026-12-04 Stage B candidate schema and recovery checkpoint

- After operator authorization, the isolated candidate database `persistguard_stageb_20261201` on `127.0.0.1:55432` was migrated from `0028_tenant_lifecycle` to `0029_alert_assignment_evidence`. Post-migration verification confirmed the database, port, and dedicated non-superuser app role `persistguard_stageb_app`.
- Migration 0029 adds tenant-scoped alert assignees, materialized MITRE ATT&CK technique mappings, and `alert_activity_events` with generated/assigned/triaged timeline history. The candidate launcher and readiness schema expectations now match `0029_alert_assignment_evidence`.
- After explicit operator approval, reconciled `candidate-api.recovery` while holding the canonical `candidate-api` component lock. Reverified the recorded supervisor PID `5640` and prior child PID `2440` were absent, port `18000` had no listener, and the candidate database had no open or prepared transactions. Preserved the original marker as `candidate-api.recovery.reconciled-20261204T100330Z.json` before removing the active marker.
- Restarted the isolated Candidate Supervisor using the documented `--candidate-only` entry point. Its owned API process passes `/readyz` and `/healthz` on `127.0.0.1:18000`. The isolated dashboard copy serves on `127.0.0.1:3432`; browser verification confirms the login page renders without client-side errors and protected API rewrites return `401` when unauthenticated. Full authenticated Alerts/evidence GUI review remains pending operator sign-in. Agent mTLS, live endpoint heartbeat, and tenant onboarding remain pending.


## 2026-12-04 Assignee UI recovery checkpoint

- Updated the Candidate dashboard assignee control to expose directory API failures and allow retry rather than silently clearing the options. Loading and error states prevent users from submitting an assignment while the active tenant user list is unavailable.
- Kept Alert Description values non-interactive in the alert row. Case details remain available through a separate `Open Case` action in the Actions cell, alongside `View Evidence`; the description value itself is plain text.
- Dashboard TypeScript check passed, Playwright suite passed 140/140, and production build completed. Candidate dashboard rebuilt with API rewrite to `127.0.0.1:18000` and is serving on `127.0.0.1:3432`; API health returns HTTP 200.
- Live authenticated assignment/clear/reassign behavior remains pending operator sign-in; no password was requested or inspected.


## 2026-12-04 Unified case status/action refinement

- Restored the case-row Alert Status dropdown (`New`, `In Progress`, `Resolved`) and connected it to the tenant-scoped case status PATCH API. Successful updates refresh the displayed case state and status counters; non-managing roles receive read-only status text.
- Removed the status subtitle from the case description cell and removed the duplicate case-row `View Evidence` button. The sole case-row action is `Open Case`, which opens the existing case detail view and its evidence tabs. Alert rows retain their own alert evidence viewer.
- Focused case workspace tests and TypeScript passed. Production build passed. Full Playwright suite passed 140/140 with one worker. An earlier parallel run had one timing-only AUTHGUI06 request-abort failure; the same test passed in isolation.

## 2026-12-05 synthetic Nginx mTLS acceptance checkpoint

- Verified Stage B database identity and schema before test setup: `persistguard_stageb_20261201`, `persistguard_stageb_app` (non-superuser), `127.0.0.1:55432`, `0029_alert_assignment_evidence`.
- The current Candidate Supervisor/API on `127.0.0.1:18000` and dashboard on `127.0.0.1:3432` remained running. A separate loopback-only FastAPI test process and Nginx 1.30.8 container were created temporarily; the Nginx image was pinned by digest and exposed only on `127.0.0.1:18443`.
- Nginx-to-FastAPI acceptance passed 17/17 using synthetic CA/client/server certificates and synthetic database fixtures. Coverage included TLS 1.3, required client authentication, negative certificate/TLS cases, proxy-header overwrite, direct API spoof rejection, endpoint/tenant binding, heartbeat, endpoint-scoped job poll, cross-tenant denial, result ingestion/replay, and revoked/expired/superseded/unapproved/suspended states.
- Cleanup removed all temporary processes, the container, certificates, proxy-secret config, and fixture rows. Database counts returned to baseline. Sanitized evidence is recorded in the Stage B target `evidence/agent-gateway-mtls-acceptance-20261205.json`.
- This is a synthetic reverse-proxy/API preflight only. Real Windows agent enrollment and DPAPI-backed identity, live endpoint heartbeat/scan, standalone Go gateway PostgreSQL integration, controlled deployment, and rollback acceptance remain open. The isolated synthetic test did not authorize or perform a production or operational drill.
