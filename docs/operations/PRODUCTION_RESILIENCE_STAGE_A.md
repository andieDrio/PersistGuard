# Production resilience — Stage A

Owner approved Stage A on 2026-11-29. This increment adds readiness/build
diagnostics and bounded database operations. Stage B recovery/rollout work and
Stage C backup restoration remain outside this approval.

## Implemented behavior

- `GET /healthz` remains the process-liveness check, returning `{"status":"ok"}`.
- `GET /readyz` returns only `{"status":"ready"}` with HTTP 200, or
  `{"status":"not_ready"}` with HTTP 503. It is non-cacheable. A failure includes
  `Retry-After: 5`; liveness can remain healthy while readiness is unavailable.
- Readiness requires the PostgreSQL schema to be at `0024_alert_suppression`,
  successful encrypted read/write probes in the authentication store, and running
  alert/scheduler tasks with a recent successful cycle. Missing external provider
  keys do not make the service unready. An initial/failed/stale/stopped worker or
  a draining application makes readiness unavailable.
- `GET /api/operations/readiness` exposes fixed component statuses and allowlisted
  build metadata only after existing database-backed authentication verifies an
  active Admin account with the existing platform grant. Tenant Admin, Analyst,
  Viewer and unauthenticated clients cannot read these diagnostics. This does not
  grant access to another tenant or add a browser page/sidebar item.
- Dependency checks use one retained in-flight task per API process. Polls share
  that task and have bounded response waits; cancelling/timing out one waiter
  does not cancel its thread or spawn more checks. Probe files contain synthetic
  markers, are distinct from credentials/sessions, and are removed after checks.
  Probe failures never return exception messages, paths, URLs or key contents.
- Database defaults apply through existing process-local engine ownership to
  PostgreSQL connections: connect 5s, pool checkout 5s, lock wait 5s, statement
  15s. They are connection-local; no role/database/server setting is altered.
  Explicit URL timeout options cannot turn these configured limits off. Other
  connection options, such as application name or search path, are retained. Existing
  SQLite lifecycle fixtures retain their original generic behavior.
- Session cleanup rolls back failed incomplete transactions and returns pooled
  connections. Database dependency failures return sanitized HTTP 503 errors.
  Existing endpoint-specific HTTP errors retain their messages and headers;
  every HTTP-exception 503 response is non-cacheable with a default retry delay,
  preserving a provider's explicit delay. No application transaction is replayed
  automatically. After an ambiguous commit/network failure, refresh the resource
  and verify its revision/outcome before manually resubmitting a mutation.

## Configuration and deployment boundaries

| Environment variable | Default | Accepted value |
| --- | --- | --- |
| `PERSISTGUARD_DB_CONNECT_SECONDS` | 5 | Integer 2–30 |
| `PERSISTGUARD_DB_POOL_SECONDS` | 5 | Integer 1–30 |
| `PERSISTGUARD_DB_LOCK_MS` | 5000 | Integer 50–30000; below statement deadline |
| `PERSISTGUARD_DB_STATEMENT_MS` | 15000 | Integer 100–120000 |
| `PERSISTGUARD_READY_MS` | 5000 | Integer 100–5000 |
| `PERSISTGUARD_WORKER_STALE_SECONDS` | 600 | Integer 30–3600 |
| `PERSISTGUARD_BUILD_REVISION` | `unknown` | Full 40-character hexadecimal source revision |
| `PERSISTGUARD_BUILD_VERSION` | `unversioned` | 1–64 letters/digits or `._+-` |

Invalid deadline values fail configuration validation. Configuration/key changes
require a controlled process restart; existing engine pools are not hot-reloaded.
Build identity is operator-supplied release metadata, not a signed attestation.
Keep existing database/auth directory/key/origin/TLS configuration. Do not enable
the HTTP cookie exception outside explicit loopback testing.

These are per-operation bounds, not an overall transaction/request SLA. Libpq's
connect timeout applies separately to multiple hosts; DNS resolution and a lost
network during an established query are separate operating-system/network
concerns. PostgreSQL statement/lock limits do not promise a response through a
blackholed network. Readiness's bounded HTTP wait does not kill underlying
synchronous work. A stuck filesystem/dependency probe can therefore prolong
shutdown; Stage B must address supervisor/recovery behavior without disposing
connections still owned by consumers. Worker staleness is measured from the
last completed cycle, not proof of progress inside a long batch.

This change does not restart or fault-inject the owner's live API, dashboard,
database or VM watcher. The current lab deployment remains the previously
accepted login build until a separately reviewed controlled update. No migration,
new package, permission grant, provider call or detection/scoring change is added.

## Verification and manual checks

Database tests run only after verifying **both** configured connections as
database/user `persistguard_regression`, superuser off. Real failure cases use
uniquely named disposable tables and a synthetic stalled loopback socket;
the existing live VM database is not a fault target. Test-created tables are
removed after each case. The full regression retains all 149 earlier cases.

Current acceptance results are recorded below after execution; do not infer
production readiness from synthetic fixtures or the prior accepted baseline.

To rerun in an operator-configured isolated regression environment, from host
PowerShell (the runner privately prompts for missing URLs and verifies identity
before testing):

```powershell
Set-Location 'C:\Users\APM\Desktop\PersistGuard\backend'
$pgCompatPython = Join-Path $env:LOCALAPPDATA 'PersistGuard\venv-compat\Scripts\python.exe'
& $pgCompatPython .\run_phase2_acceptance.py
```

Expected: verified non-superuser identities, Alembic head 0024/no drift, no
failures/skips/targeted warnings, and `Acceptance completed`. Never use a live
database URL or paste a password into chat. The local encrypted regression
wrapper used during development is ignored host state, not a clone prerequisite.

After Stage A has been deployed to a separately verified candidate, use its
actual base URL, for example the standard local backend origin:

```powershell
$pgCandidateBase = 'http://127.0.0.1:8000'
Invoke-RestMethod "$pgCandidateBase/healthz" -TimeoutSec 7
Invoke-RestMethod "$pgCandidateBase/readyz" -TimeoutSec 7
```

Expected: `ok` for liveness and `ready` once all required dependencies and both
workers have succeeded. HTTP 503 is an explicit not-ready condition; HTTP 404
means the old build/path is still in use. Production candidates must use their
verified HTTPS URL and trusted certificate; never bypass TLS verification.
Do not restart the current host just to run these commands.

For optional regression GUI checks, after stopping any manual fixture launcher:

```powershell
Set-Location 'C:\Users\APM\Desktop\PersistGuard\dashboard'
npm.cmd run test:manual
```

Expected: `MANUAL GUI TEST READY`, synthetic fixture sign-in, and the unchanged
workspace. Automated `RESA_GUI01` verifies visible queue failure/recovery without
logout; `RESA_GUI02` verifies retained policy drafts and explicit resubmission
after a failed write. Their mocked service failures are browser behavior evidence,
not a live network interruption drill. No new layout needs owner verification.

## Actual acceptance results

- Dedicated Stage A backend: final 23/23 in 5.447s; the prior warning-traced
  dedicated run also passed 23/23 in 10.549s. Final full acceptance includes
  warning tracing and the extended connection-option preservation assertion.
- Existing database lifecycle suite: 12/12 in 0.132s.
- Full browser regression: 103/103 in 58.4s, including both new resilience cases
  and all prior authentication/suppression cases; production build passed in setup.
- Dashboard TypeScript: passed.
- Full backend regression: final **172/172 in 121.416s**, no failures or skips.
- Dedicated SUP21–SUP24: final **4/4 in 8.361s**.
- Zero targeted ResourceWarnings, StarletteDeprecationWarnings, or connection
  closure errors detected in final acceptance. Expected synthetic worker-failure
  messages were sanitized. Browser setup emitted Node color-environment notices;
  these did not fail the build or tests.
- Compileall and pip check: passed. HTTPX 0.28.1 and HTTPX2 2.16.2 preserved.
- Alembic current: `0024_alert_suppression (head)`; check: no new upgrade
  operations detected. Both database connection identities were verified before
  each guarded run. Local documentation link and diff checks passed.

Real PostgreSQL failure cases used fast test-only deadlines: pool 1s, lock 150ms,
statement 500ms and connection 2s. Assertions verified pool failure in under 3s,
statement cancellation/rollback in under 2s, row-lock failure in under 1.5s,
and stalled connection handshake in under 5s, followed by successful new work.
These are tested thresholds, not claims about measured production latency.
Concurrent readiness timeout tests used a 100ms response budget, confirmed all
12 polls failed within 2s, and verified one retained probe across further polls.

Next: review Stage A evidence, then seek approval for Stage B. Detection Coverage
Expansion follows resilience acceptance, using controlled telemetry and the
existing capability catalog. Stage C remains a separate approved-scope decision.

Technical references: [SQLAlchemy engine configuration](https://docs.sqlalchemy.org/en/20/core/engines.html),
[PostgreSQL connection timeouts](https://www.postgresql.org/docs/current/libpq-connect.html),
and [PostgreSQL per-statement/lock timeouts](https://www.postgresql.org/docs/current/runtime-config-client.html).
