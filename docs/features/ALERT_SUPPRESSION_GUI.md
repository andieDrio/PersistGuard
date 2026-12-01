# Alert Suppression Phase 2 GUI

Implemented on 2026-11-29, continuing backend commit `d95c621`. Existing tenant-wide
aggregation and dashboard API rewrites are reused. No dependency, migration,
sidebar entry, worker eligibility change, or platform access override is added.

## Settings and authorization

Alerts has a **Suppression settings** button for connected readers. The native
dialog loads `GET /api/alerts/suppression-settings`. Its own `can_manage` controls
editing; alert triage permissions are never used for policy configuration.
Tenant Admin can enable/disable suppression and enter an integer cooldown of
1–72 hours (default 24). Analyst and Viewer see disabled, labeled read-only
controls and no Save button. Backend authorization remains authoritative.

PATCH includes the loaded policy revision. A synchronous submission guard and
disabled controls prevent duplicate requests. A 409 retains the draft, disables
saving, and offers **Reload settings**, explicitly discarding the draft for the
latest revision. Settings are loaded on opening or explicit reload, independent
of the queue's five-second refresh, so polling cannot overwrite unsaved edits.
Success appears only after the server confirms the save. Read failures offer retry.
Tab/Shift+Tab stay within the dialog; Escape and Close restore trigger focus.
Closing during a request aborts browser work; an already committed server
transaction may still have succeeded. Reopening reads the authoritative policy.

## Historical counters and evidence

The Alerts response supplies `suppressed_total`, labeled **Tenant-wide historical
suppressed observations**, and each row's `suppressed_count`. Queue filters do not
change the tenant-wide total. These count retained evaluation receipts, including
receipts for resolved alerts and periods after suppression is disabled.

Alert evidence labels the original immutable snapshot separately. Expanding
**Suppressed evidence history** fetches `GET /api/alerts/{alert_id}/suppressed`
with offsets 0, 25, 50, etc.; each page has at most 25 observations. Each expandable
observation shows its evaluation time, finding count, source scan, saved findings,
and saved detection rule versions. Source navigation and VirusTotal use that
observation's `scan_job_id`, source, and artifact index, through existing
tenant-authorized APIs. Reading history makes no provider lookup. Existing
VirusTotal permissions still govern an explicit lookup. There are no history
deletion or modification controls. Loading, empty, error, retry, and page-boundary
states are included. Reopening history reloads page 1; it does not poll automatically.

All timestamps use the shared Philippine Standard Time formatter (`Asia/Manila`,
PST, UTC+08:00), including when the browser uses a different timezone.

## Session and tenant boundaries

All requests use the existing immutable, memory-only API session handle. Tenant
switch/logout revokes that handle and aborts its lifetime signal. The Alerts
workspace is keyed by handle, clearing settings, counters, history, and drafts
when the session changes. Component cleanup aborts local reads and mutations;
late aborted responses cannot populate the replacement workspace. History pages
are keyed by session, alert, offset, and retry. Backend RBAC, tenant-scoped queries,
critical-alert bypass, fixed cooldown window, and eligibility logic are preserved.

## Regression checks

| Browser case | Scope |
| --- | --- |
| GUI01 | Settings loading, read error, retry, default policy |
| GUI02 | Admin enable/disable and PATCH revisions |
| GUI03 | Cooldown boundaries and persistence |
| GUI04 | Invalid cooldowns never submit |
| GUI05–GUI06 | Analyst/Viewer read-only policy and API denial |
| GUI07 | Queue polling preserves draft; 409 requires explicit reload |
| GUI08 | Duplicate submissions produce one PATCH |
| GUI09 | Historical tenant total independent of filters/disabled policy |
| GUI10 | Per-alert historical counts after resolution |
| GUI11 | Separate saved observations, rule provenance, retry and empty states |
| GUI12 | 25-row pagination and distinct pages |
| GUI13 | Philippine dates in a foreign browser timezone; mobile layout |
| GUI14 | Pending history/settings cancellation, tenant switch and logout |
| GUI15 | Tab/Shift+Tab containment, Escape/Close focus restoration |
| GUI16 | Existing triage, original scan identity, observation scan/VT identity |

PostgreSQL integration cases SUP21–SUP24 are added to
`backend/tests/test_alert_suppression_integration.py`: filter-independent totals,
per-alert counts including zero, cross-tenant counters/history, and retention
after resolution/disabling policy. They use real worker transactions and retain
the existing fixture cleanup and assertions.

Actual verification in this development session:

- Dedicated browser suite: **16/16 passed in 29.9 seconds**, no failures or skips.
  An initial 15/16 run exposed focus escape; focus containment was fixed before
  the passing run. Full-suite verification also includes reverse Tab coverage.
- Full browser suite: **91/91 passed in 1.7 minutes**, no failures or skips.
  Historical discovery confirmed **75** existing tests plus **16** new tests.
  All 16 Phase 2 cases also passed in this final full run.
- Dashboard TypeScript: passed. Production build succeeded in Playwright's
  `npm run build && npm run start` server setup.
- Desktop settings, desktop/mobile history, and read-only role screenshots were
  captured; desktop settings and desktop/mobile history were visually reviewed.
- Compatibility Python compileall: passed for backend source, tests, migrations,
  and the acceptance runner. `pip check`: **No broken requirements found**.
  Installed HTTPX **0.28.1**, HTTPX2 **2.16.2** preserved.
- Operator acceptance transcript reviewed on 2026-11-29: **SUP21–SUP24 4/4 in
  4.004s**, **full backend 120/120 in 32.629s**, no failures/skips or targeted
  ResourceWarning, StarletteDeprecationWarning, or connection closure errors.
  Both actual URL connections verified database/user `persistguard_regression`,
  superuser off. Compileall and pip check passed; Alembic current was
  `0024_alert_suppression (head)` and check found no new upgrade operations.
  The runner reported `Acceptance completed`. This closes the initial Codex
  credential blocker; credentials remain outside chat/Git. The transcript does
  not print its Git SHA; the current clean checkout and origin/main were
  independently verified at `9a579208d29b103245667e6dd5d237efd4e8d709`.
- The acceptance runner's wrong-database guard was exercised: it rejects an
  unintended database before opening a connection or executing tests.

## Run acceptance in your own PowerShell

Use the existing compatibility interpreter, with an idle, dedicated regression
database. Do not run workers against it during tests. No installation is required.

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\backend
& 'C:\Users\APM\AppData\Local\PersistGuard\venv-compat\Scripts\python.exe' .\run_phase2_acceptance.py
```

If URL variables are missing, the runner prompts for each URL without echoing it.
Use only the approved regression URLs; do not paste credentials into chat or Git.
It verifies both actual database connections as database/user
`persistguard_regression`, `superuser=off`, then runs compileall, pip check,
Alembic current/check, the four dedicated tests, and the full backend suite.
It never creates, resets, truncates, or migrates a database. It stops on failed
identity verification, failing tests, skips, targeted warning output, unexpected
test totals, or a revision other than `0024_alert_suppression (head)`.

Expected acceptance (targets, not reported results): **4/4**, **120/120**, no
targeted resource/deprecation/closure warnings, no schema drift. A nonsecret log
is saved to `$env:TEMP\PersistGuard-Phase2-acceptance.log` after identity verification.

For browser checks, stop the manual launcher first:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run typecheck
npm run test:e2e -- tests/alert-suppression.spec.ts --workers=1
npm run test:e2e -- --workers=1
```

Expected: successful TypeScript check; 16 dedicated and 91 full tests with no
failures/skips. Playwright builds the production dashboard before serving it.
See [manual GUI verification](../testing/MANUAL_GUI_TESTING.md#alert-suppression-phase-2).

## Limits and next priorities

Browser tests use synthetic tenant-scoped fixtures, not a live agent or production
database. The fixture has 26 observations for pagination; its newest observation
has a working source-scan/reputation fixture. Other synthetic scan IDs exercise
historical display/pagination and may show unavailable source data. This does not
establish live suppression effectiveness, provider entitlement, load resilience,
or Windows VM behavior by themselves. Scoped live verification is recorded
separately below; production rollout qualification remains pending.

Phase 2 regression acceptance is complete. On 2026-11-29 the owner authorized
proceeding to **Live Database and Windows VM Validation**, followed in priority
by **Production Resilience Hardening** and **Detection Coverage Expansion**.
See [the live validation record](../testing/ALERT_SUPPRESSION_LIVE_VALIDATION.md). Regression
acceptance does not substitute for live VM or production rollout qualification.


Scoped live verification subsequently completed on 2026-11-29: ten actual VM scans,
four role/tenant browser sessions, real suppression/bypass and immutable-history
checks, and graceful API/gateway restart recovery. The lab uses a non-superuser
runtime login and current-source dashboard on loopback 3447. A fresh full scan
observed 64 new informational scheduled-task paths; that separate alert remains
New. The temporary rule is disabled, original policy restored, and six validation
alerts resolved. See [the complete live record and limitations](../testing/ALERT_SUPPRESSION_LIVE_VALIDATION.md).
