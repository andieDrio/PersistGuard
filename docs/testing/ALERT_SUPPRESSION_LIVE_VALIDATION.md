# Alert suppression live database and Windows VM validation

Date: 2026-11-29, Philippine Standard Time (`Asia/Manila`, UTC+08:00).
Source baseline: `9a579208d29b103245667e6dd5d237efd4e8d709`.
Owner authorized this next priority after successful Phase 2 acceptance.

## Scope and deployment decision

Reuse the existing isolated November 28 Windows/VirusTotal lab, its enrolled VM,
trust, endpoint identity, stored inventory, and encrypted provider configuration.
Do not recreate enrollment, change endpoint persistence, or reset database data.
The existing lab is separate from `persistguard_regression`; destructive backend
regression suites must never run against this live lab.

Preflight found API health HTTP 200 and a fresh authenticated VM heartbeat. The
existing API/dashboard processes were older than Phase 2: suppression settings
returned 422, counters were absent, and the database was at
`0023_ph_time_endpoint_network`. Apply the existing additive migration 0024 to
this verified lab after backup and a graceful API/gateway stop. No new migration
is introduced. Restart with the compatibility Python environment and preserved
auth/CA/provider state. Keep the older dashboard available; build an isolated
current-source dashboard for live GUI checks.

The old lab runtime database role was a superuser. The deployment decision was to
use a new lab-only runtime login with NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
NOREPLICATION, and NOBYPASSRLS, granting only connection/schema usage and existing
table DML/sequence access in this lab database. Keep migration ownership separate
from runtime. This adds no application/platform grant or tenant override.
Store runtime credentials only in encrypted ignored lab state; never commit or
print credentials, keys, raw inventory, or provider reports.

A clearly named temporary tenant detection rule may match existing benign VM
inventory to exercise noncritical duplicate suppression. Such findings are
validation signals, not evidence of malware. Disable the rule and restore the
original policy at closeout; retain immutable alerts, observations, and audits.
Critical bypass and changed evidence must be observed through ordinary workers,
without editing timestamps, evidence, fingerprints, or scan results directly.

## Preflight observations

- Local and origin/main matched the source baseline; working tree was clean.
- Existing API 8054, gateway 8454, database 25489, and dashboard 3446 were running.
- TLS-verified API health, session, scan targets, and Alerts reads returned 200.
- Enrolled endpoint: `5aab68d8-6303-40af-b903-ec042d588a7d`; the existing watcher
  reported a fresh heartbeat and `connected=true`.
- Database identity: `persistguard_vt_vm_20261128`, role `persistguard`, superuser
  on. This is historical lab configuration, not approved runtime hardening.
- Existing data: two organizations, one endpoint, one scan job. No reset performed.
- Live suppression API readiness: not yet deployed; settings returned 422 and
  tenant suppression totals were absent.

## Deployment and actual acceptance results

Completed on this host at approximately 08:06 PST, 2026-11-29. This qualifies the
scoped test-lab workflow below, not a production deployment or malware emulation.

- Verified custom-format backup: 78,503 bytes; archive listing readable;
  SHA-256 `a7b8d3c3f18088d3d44de27114600f76ae8c890361a757a46f33a578e07a5c52`.
  Backup and encrypted credentials remain ignored and permission-restricted.
  A backup restore drill was not performed.
- Gracefully stopped only the identified old lab API/gateway supervisor. Applied
  existing migration **0024_alert_suppression (head)**; Alembic check reported
  **No new upgrade operations detected**. No existing records were reset.
- New runtime login `persistguard_phase2_live_20261129`: superuser, create DB,
  create role, replication, bypass RLS, and schema CREATE all false. Its existing
  table DML/sequence grants are scoped to the live lab database. API and gateway
  use it; the old migration owner is not a runtime connection.
- TLS-verified suppression settings/counters returned HTTP 200 after restart.
  Admin policy PATCH passed; stale revision returned **409**. Analyst/Viewer
  reads returned **200** with `can_manage=false`; writes returned **403**.
  The other tenant's default policy remained unchanged. Original policy restored.
- Current-source dashboard production build and TypeScript passed in an isolated
  copy. The initial copy build hit an incorrect working directory, then a
  Turbopack dependency-junction boundary; the existing `--webpack` option built
  successfully without changing source/dependencies. New loopback URL is
  **http://127.0.0.1:3447**. Older dashboard **3446** remains available.
- All **10 actual VM scans completed**: nine service-only scans plus a fresh full
  inventory. These are actual agent/gateway/worker transactions, not uploaded
  fabricated reports or direct database edits.

| Live scan | Job ID | Actual worker decision |
| --- | --- | --- |
| Anchor, validation rule v1 / 10 points | `f904bd2c-2c57-499b-a5da-08672dc18215` | New informational alert, one finding |
| Identical repeat 1 | `8e8843e4-8ebf-45b4-80ef-9eac1c8460c9` | Suppressed under anchor |
| Identical repeat 2 | `cffe7b12-3853-4af4-a0b8-590a258fd34f` | Suppressed under anchor |
| After resolving anchor | `65a4dd0a-2f77-43ae-8f4a-3b1b5d100925` | New informational alert |
| Suppression disabled | `420d0e4a-0599-4092-91ce-61de68403df5` | New informational alert |
| Changed noncritical rule v2 | `8ce1aad3-0d6f-4f43-8aa1-062477564c95` | New informational alert |
| Critical validation rule v3 / 100 points | `ff4f2dc4-81dc-416d-abb2-cb6b3d889378` | New critical validation alert |
| Identical critical repeat | `f63c77d0-ee47-4b02-8ea7-040405aceb37` | Another critical validation alert |
| Rule disabled / policy restored | `47c0cbce-f20e-4151-a65b-85928d5e5ec4` | Zero findings, no generated alert |
| Full follow-up after restoration | `3d20aab2-651b-4f88-ba38-fc770b0c56f8` | 64 new informational task findings; genuine baseline alert retained |

Persisted suppression fingerprints were identical for the anchor, post-resolution,
and disabled-policy service scans, confirming those bypasses were not explained
by changed evidence. Both critical scans also had the same fingerprint and both
generated alerts. Rule v2 had a different fingerprint and generated a new alert.
No scan times, receipts, fingerprints, or evidence were edited to force outcomes.

Anchor alert: `f54808a8-1ce8-45be-85b7-fdd27ed0280a`. Its history has exactly the
two repeat scans, with full saved evidence and rule version 1. Tenant-wide total
and per-anchor count are **2**, independent of severity/status/search filters.
Admin/Analyst/Viewer history reads passed; another tenant's alert and history
reads returned **404**, and its suppression total remained **0**. Original
snapshot and complete history digests remained unchanged after resolution,
policy changes, subsequent rule versions, rule disabling, and restart.

## Fresh full inventory observation

| Collector | Status | Artifacts | Scored findings |
| --- | --- | --- | --- |
| Registry | Collected | 7 | 0 |
| Scheduled Tasks | Collected | 229 | 64 |
| Windows Services | Collected | 269 | 0 |
| Startup Folders | Collected | 0 | 0 |

The initial closeout script assumed zero findings after disabling the temporary
rule and stopped when the full scan generated an alert. Investigation confirmed
that assumption did not hold for all live inventory: the prior comparable full
scan `f9908424-ad51-4c94-817f-90e0517ffaee` had **165** scheduled-task artifacts;
the new scan has **229**, with **64** added paths and zero removed paths. The
saved alert's 64 findings match those added paths exactly. Every finding is
`baseline_status=new`, 10 points, informational, with reason **New persistence
entry** and no custom rule enabled at evaluation. No detection assertion or
production code was changed to discard these findings.

Alert `ca425c9d-428d-47e4-8bb0-d02035cfe3e9` remains **New** for operator review.
This records a real inventory change; it does not establish why tasks were added,
that they executed, or whether they are malicious. No guest persistence setting
was modified by the validation. The six explicitly labeled validation-rule alerts
were resolved; this separate observed-change alert was not part of cleanup.

## Live GUI and restart verification

Four actual browser sessions passed: pilot Admin, Analyst, mobile Viewer, and
another tenant's Admin. Checks covered policy permission, real revision-conflict
reload/draft retention through queue polling, historical counters, read-only
saved observations/rule version 1, PST in a browser configured for Los Angeles,
each observation's source scan and cached VirusTotal reference, source navigation,
and Escape/focus restoration. Desktop settings and mobile history screenshots
were reviewed. Screenshots stay in ignored lab state, not Git.

No UI session issued a VirusTotal lookup POST. Read-only audit verification also
found **zero new `virustotal.lookup.requested` events** during validation. Existing
cached reports and encrypted connector configuration were reused; no provider
key, quota, or entitlement change was needed.

A second controlled API/gateway restart verified **zero remaining runtime DB
connections** after graceful shutdown. With the VM watcher left open, authenticated
heartbeat recovered automatically at **08:05:59 PST** without re-enrollment or
guest intervention. Policy, counters, provider metadata, CA/signing keys and
integration master key remained unchanged. Post-restart closeout confirmed:

- 10 completed VM scans, no unfinished jobs, current authenticated VM connection.
- Six resolved validation alerts, one separate New baseline-change alert.
- Two retained suppressed observations; original enabled/24-hour policy restored.
- Temporary validation rule disabled; API/gateway sessions use only the new
  non-superuser runtime login.
- Zero targeted ResourceWarnings, StarletteDeprecationWarnings, connection closure
  errors, or automatic-alert-worker-unavailable messages in inspected live logs.

The operator earlier closed their VM PowerShell. Restarting its existing Watch
step restored heartbeat; the subsequent controlled restart required no manual
Watch restart. This is an interactive test watcher, not a verified Windows
service deployment or supervised production rollout.

## Manual review and local resume commands

On the **host**, open [the current live dashboard](http://127.0.0.1:3447/#alerts).
Copy the existing test Admin token locally, then paste directly into Access token
in sidebar API Integration. Do not paste it into chat or copy another command
before pasting it into the browser.

```powershell
Get-Content 'C:\Users\APM\Desktop\PersistGuard\.venv\virustotal-vm-20261128\state\mat-pilot-admin.jwt' -Raw | Set-Clipboard
```

Expected: one New informational alert with 64 findings, six Resolved validation
alerts, tenant historical total 2. Filter Resolved, choose View evidence on the
alert whose source is `#f904bd2c`, and expand Suppressed evidence history. Expected: two observations, rule v1, PST,
observation-specific source navigation, and readable cached hash context.
Do not resolve the separate 64-task alert until its changes have been reviewed.

If the watcher terminal was closed, run in **VM PowerShell**:

```powershell
Set-Location (Join-Path $env:LOCALAPPDATA 'PersistGuard-VT-VM-20261128')
.\Test-VM.ps1 -Step Watch
```

Expected: matching enrolled identity, heartbeat success, and watching message.
Leave it open during tests. No enrollment invitation or new device key is needed.

The new host supervisors are `Start-Phase2-Host.ps1` and
`Start-Phase2-Dashboard.ps1` in the ignored `.venv/virustotal-vm-20261128` directory.
Their PID files are `host-process-id.txt` and `phase2-dashboard-process-id.txt`.
Inspect listeners and those exact processes before restarting. The old
`Start-Resumed-Host.ps1` uses the legacy superuser runtime; it is not the current
runtime entry point. Local encrypted state/build assets are host-specific and do
not transfer with a Git clone. Do not launch duplicate listeners or fresh-start
scripts over the existing enrollment/database.

## Verification limits and next work

Phase 2 regression evidence remains **4/4** dedicated and **120/120** full backend
(operator transcript), **16/16** dedicated and **91/91** full browser (agent run).
These suites were not rerun for this documentation-only tracked change. The
current isolated live build and its TypeScript check passed; local Python helpers
and PowerShell launchers are checked separately.

Live history has two observations; the 25-row page boundary remains verified by
the dedicated PostgreSQL/browser fixtures, not by 26 live VM scans. No malware,
new persistence entry, file execution, live expiry delay, certificate revocation,
network fault injection, sustained load, signed service rollout, or backup restore
drill was introduced for this run. Operator manual 200% zoom review is pending.
No production readiness or broad detection effectiveness claim is made.

Next priority is **Production Resilience Hardening**: explicit readiness/version
checks, supervised restart/recovery procedures, bounded database/network failure
behavior, and an isolated backup restore exercise. Follow with **Detection
Coverage Expansion**, selected from the capability catalog and supported by
controlled telemetry and observable evidence. The 64-task observation supports
inventory/baseline visibility for T1053.005; it is not a controlled attack test
or evidence of scheduled-task execution detection.

See [the Phase 2 guide](../features/ALERT_SUPPRESSION_GUI.md), [Windows integration entry points](WINDOWS_AGENT_INTEGRATION_TESTING.md),
and [production signing/rollout limits](../operations/windows-production-rollout.md).
