# Production Resilience Hardening — proposal for owner approval

Prepared 2026-11-29 against `8de4a033f792767d72bb3554018b2380b95973ce`.
Status: **Stages A–C authorized on 2026-11-29; production rollout remains separate**.
The owner accepted normal login and deferred other additional improvements.
Detection Coverage Expansion follows this milestone.

## Verified starting point

- Backend regression: 149/149 in 90.922s; browser regression: 101/101 in
  1.4 minutes. These are prior executed results, not new hardening results.
- Compileall, pip check, TypeScript and production build passed. Alembic is
  `0024_alert_suppression (head)`, with no new upgrade operations detected.
- Existing `DatabaseLifecycle` owns process-local engines with pre-ping and
  disposes them after application consumers stop. Preserve this completed work.
- `/healthz` currently returns process liveness only. It does not establish
  database, authentication-store or background-worker readiness.
- Alert/schedule workers retry after failures and await in-flight work during
  shutdown. Review blocking database deadlines before promising bounded shutdown;
  cancelling an asyncio waiter alone does not stop its synchronous thread.
- Gateway startup already bounds database ping to five seconds and configures
  HTTP timeouts. It currently calls `ListenAndServeTLS` through `log.Fatal`;
  graceful server draining needs explicit handling.
- Live lab restart preserved sessions, trust, heartbeat, policy and evidence.
  A backup archive was checked, but a restore drill and sustained failure/load
  testing have not been performed. Existing Windows signing/rollout limits remain.

Sources: [authentication evidence](../features/BROWSER_AUTHENTICATION.md),
[live validation](../testing/ALERT_SUPPRESSION_LIVE_VALIDATION.md),
[database lifecycle](DATABASE_LIFECYCLE.md), and
[Windows rollout](windows-production-rollout.md).

## Proposed implementation sequence

| Stage | Deliverable | Reviewable acceptance |
| --- | --- | --- |
| A1: Readiness and build identity | Preserve `/healthz`; add a bounded `/readyz` probe and operator build identification. Distinguish required database/auth-store/worker health from optional provider availability. | Healthy deployment returns 200; required dependency unavailable or shutdown draining returns 503 within the configured deadline. Responses contain no tenant data, database URLs, filesystem paths or secrets. Expose detailed diagnostics/build identity only to the authorized operator surface. A missing external API key does not block tenant access. |
| A2: Bounded database failure | Add validated connection, pool checkout, lock and statement deadlines through existing engine ownership. Use sanitized, consistent retryable errors. | Exhausted pool, unavailable DB and held row lock terminate within their limits, roll back incomplete writes, and recover after the dependency returns. No API transaction is automatically replayed without an existing idempotency guarantee. |
| B1: Shutdown and recovery | Drain API workers before pool disposal; handle gateway shutdown without treating normal termination as fatal. Document supervisor start order, readiness gates, bounded restart backoff and rollback. | Graceful stop releases runtime DB connections. Restart reuses stable keys, device identity and enrollment; heartbeat recovers. Repeated processing/upload produces one existing receipt/decision, with no duplicated evidence or alerts. |
| B2: Controlled interruption | Exercise DB/network interruption and restart in an explicitly isolated lab. Verify browser retry/recovery without exposing stale tenant data or misreporting logout success. | Failures are visible, retries are bounded, no credential is logged, and subsequent requests recover. Existing tenant/RBAC, CSRF, session revocation and suppression bypass tests remain intact. |
| C: Restore drill and handoff | Back up and restore a synthetic dataset into a fresh isolated PostgreSQL cluster, plus synthetic encrypted authentication state/key. Document backup completeness, restrictive permissions and operator recovery steps. | Source database remains unchanged. Restored tenants, roles, scans, immutable evidence, suppression policy/history/counts and credential/session behavior match the snapshot. Wrong/missing keys fail closed. Record actual recovery time and snapshot age, followed by source/target identity and integrity checks. |

Proposed initial deadline budgets, subject to evidence during implementation:
database connect/pool checkout 5s, lock wait 5s, statement 15s, readiness response
5s, and graceful shutdown 30s. Avoid claiming these bounds from configuration
alone: test them under held locks, dropped connections and active worker work.
Record observed recovery times; do not claim an unmeasured RPO/RTO or SLA.

Each stage ends with a complete diff, actual results and updated runbooks.
If shutdown cannot safely finish within its budget, report the condition and
supervisor behavior; do not dispose a pool while its consumers still run.

## Boundaries of this approval request

The proposed work preserves the existing username/password session, server-verified
Super Admin grant, strict tenant boundaries, immutable request contexts, critical
alert bypass, suppression eligibility, and original/suppressed evidence separation.
No platform override, new dependency, migration, sidebar page, detection/scoring
change, email workflow or external-provider adapter is included.

Use the compatibility Python environment and retain HTTPX 0.28.1 plus HTTPX2
2.16.2. Before any database regression run, independently verify both URL
connections as database/user `persistguard_regression`, superuser off; stop if
either check fails. Never print either URL.

Automated fault injection must use disposable fixtures, not the owner's live
login, active VM watcher or existing lab database. The restore target must be a
fresh separate cluster with the same verified regression database/user names;
record its distinct host/port and prohibit any overwrite of an existing target.
Use synthetic authentication keys/credentials for the drill. Actual production
key handling and backup restoration require a separately identified deployment
and maintenance window. Do not alter Windows service registration, firewall/TLS
trust, signing certificates, runtime grants or enrollment under this proposal.

## Validation and reporting

New regression cases must cover readiness success/degradation/draining and safe
diagnostics; bounded pool/connection/lock failures and recovery; shutdown ordering;
gateway drain; duplicate-safe restart/replay; and restore integrity/key failure.
Browser cases cover service outage/retry and stale tenant/session isolation.
The precise added test count will follow the implemented cases, not a promise of
an arbitrary total. No skipped cases or weakened assertions are acceptable.

Run full backend/browser regressions, meaningful affected Go tests, compileall,
pip check, TypeScript, production build, Alembic current/check, and targeted
warning/connection-closure checks. Report each executed command, counts, durations,
failures and limitations. Update the acceptance runner's expected count only when
the actual new tests exist. Keep synthetic fault fixtures and recovery evidence
separate from claims about production effectiveness.

For the owner, after approval and implementation, supply exact PowerShell
start/health/recovery commands with expected output for the verified deployment.
No manual commands or service changes are required to review this proposal.

## Approval choices and following milestone

The owner chose Stage A first. Review its implementation and acceptance before
authorizing Stage B recovery work or Stage C restoration. This document does not
authorize production rollout.

After hardening acceptance, prepare Detection Coverage Expansion for separate
approval using [the capability catalog](../../XDRCapabilities.md). First candidate:
controlled, benign Windows Scheduled Tasks telemetry to address the existing
T1053.005 Partial evidence gap. Define expected observations and negative controls
before choosing source changes; inventory changes alone do not establish task
execution or maliciousness. Additional integrations, email communications and
other improvements remain deferred.

## Results for this proposal

The initial proposal was documentation-only. The owner subsequently approved
Stage A. See [Stage A implementation, evidence and limits](PRODUCTION_RESILIENCE_STAGE_A.md).
Stage B is in progress; see [the recovery runbook and results](PRODUCTION_RESILIENCE_STAGE_B.md).
Stage C synthetic restore work has begun; see [preliminary evidence](PRODUCTION_RESILIENCE_STAGE_C.md).
Production rollout remains a separate decision.
