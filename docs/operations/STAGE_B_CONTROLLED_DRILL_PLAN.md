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
