# Manual browser testing

Run the dashboard from your own host PowerShell, then click through your normal
browser. This synthetic environment does not connect to real endpoints or make
provider requests. Real VM validation remains a separate live workspace.

## Start

Stop any previous manual launcher with Ctrl+C first. From your own terminal:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Expected: successful build and `MANUAL GUI TEST READY`. Keep the terminal open.
The launcher binds fixture API 3425 and dashboard 3426 on loopback, and refuses
occupied ports. It runs no automated browser actions. Use `npm ci` if needed.
Do not build or run Playwright in the same checkout while its manual server runs.

Open [the dashboard](http://127.0.0.1:3426/). Sign in with a fixture username
and the shared fixture-only password `Fixture-signin-only-2026!`.

| Role | Test-only username |
| --- | --- |
| Super Admin | `platform-deadbeef` |
| Tenant Admin | `admin-deadbeef` |
| Analyst | `analyst-deadbeef` |
| Viewer | `viewer-deadbeef` |

Matching username suffixes share fixture data in the selected company; different
suffixes are isolated. These are synthetic identities, not production accounts.
Refresh preserves sign-in; use the account menu to Log out before changing roles.
API Integration contains external providers only. Use only `fixture-virustotal-key`
and `fixture-custom-api-key` for synthetic provider checks. No external key is
needed to view PersistGuard data. [Real sign-in setup, reset and session checks](../features/BROWSER_AUTHENTICATION.md).

The historical token/Connect API instructions later in this document are
superseded by username/password sign-in; they remain as past verification records.

## Checks and expected results

Follow [the automatic Alerts and modal IOC/Blocklist checklist](../features/AUTOMATIC_ALERTS_IOCS.md#manual-browser-test).
Open Alert Detection to review alert and case records in one 12-column Investigations table. The page opens directly on Investigations without a redundant page title; compact status cards and the full-width panel sit above the table. Alert and case records occupy distinct rows; non-applicable cells display an em dash. Admin/Analyst triage and manage indicators; Viewer opens details only.

For company CRUD, tenant filters, notifications and profile/logout, follow the
[administrator checklist](../features/MULTITENANT_WORKSPACE.md#manual-browser-test), using the
current IOC modals instead of its earlier inline Blocklist entry instructions.

For Startup Folder collection limits, open the fixture alert -> View evidence ->
Open source scan -> Coverage. The direct scan URL also works after connection:
[Startup Folder source scan](http://127.0.0.1:3426/#scan-history?scan=9d0be757-f8b9-4cbe-856e-dff4ba0c4e95&source=startup_folders&artifact=0).

Optional variants, after stopping the previous launcher:

```powershell
npm run test:manual:environment
```

Expected: stored environment target remains unexpanded, unsupported, and is not
assessed as a command or hashed. Alternatively:

```powershell
npm run test:manual:network
```

Expected: stored network share, mapped device, and suffix remain text. No network
share connection, mapping lookup, or target execution occurs. Inspect the same
fields in the automatic alert's saved evidence.

For reputation lookup, configure the synthetic VirusTotal key, enable manual
lookups, then Alerts -> View evidence -> service finding -> VirusTotal report.
Only collected executable hashes have that action. Closing the report must
return to the parent alert evidence. Scan details -> Executable hashes also
supports unscored inventory; its 0-point artifacts do not become alerts.

## Stop and reset

Press Ctrl+C in the manual launcher terminal to stop its two servers. Restarting
resets fixture alerts, triage, indicators, and integration settings. It does not
change the separately running live VM database or its real provider key.

The historical records below describe earlier UI versions. Their old case
creation/attachment steps are superseded by the current Alerts checklist above.

## Historical verification before automatic Alerts

The Baseline display is checked for Admin, Analyst, and mobile Viewer:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:e2e -- tests/startup-folders.spec.ts --workers=1
```

Expected: **15 passed** (three local-target role checks, three environment-evidence
role checks, three network-evidence role checks, three malformed-coverage role
checks, plus unsupported, malformed, and legacy shortcut evidence).
Stop the manual server before running this command.

For the create → attach → review → resolve workflow:

```powershell
npm run test:e2e -- tests/case-workflow.spec.ts --workers=1
```

Expected: **5 passed**, covering Admin/Analyst desktop/mobile flows, Viewer and
workspace boundaries, retry/conflict handling, and server-owned evidence.

Verified on 2026-11-20: typecheck and all 32 dashboard browser tests passed.
The manual launcher successfully built and started both loopback servers;
proxied assessment and rule-permission checks passed for all three fixture
roles. A second launcher refused occupied ports. Ctrl+C stopped both servers
and freed ports 3425/3426. Desktop/mobile screenshots show **No baseline**.

On 2026-11-22, the case workflow increment passed typecheck, all 37 dashboard
browser tests, and nine production backend case/shortcut checks against a
disposable PostgreSQL database. Admin desktop and Analyst mobile evidence
screenshots were reviewed. Fixture checks cover shared-role reads, isolated
workspaces, Viewer denials, duplicate/conflicting references, ignored client
evidence values, and retry recovery. The disposable database was stopped after
verification. This extends manual test coverage; it does not validate live
endpoint collection or production deployment.

On 2026-11-24, network evidence passed all 43 browser tests in an isolated
dashboard copy, typecheck, the Windows agent suite, parser fuzzing, Linux build,
and all 56 backend tests with disposable PostgreSQL. Network-mode manual launcher
proxy, case snapshot, and Viewer reads were verified with synthetic strings on
alternate ports, preserving the existing user-run manual server. Desktop/mobile
screenshots were reviewed. This does not establish network target reachability
or execution detection.

On 2026-11-27, the user ran `npm run test:manual:network` in their own
PowerShell/browser session. Screenshots confirmed attachment to the `Test Only`
case and its saved share `\\files.example.invalid\share`, mapped device `Z:`,
suffix `Tools\agent.exe`, `unsupported` status, source provenance, and SGT
attachment timestamp. After reconnecting as Viewer, the user confirmed that
`Test Only` remained visible and the Create case form was absent. A read-only
Viewer API check also returned the matching saved network snapshot with
`can_manage=false`. The user's server remained running. This verifies the local
fixture case workflow; it does not establish actual VM collection or live share
access. Separate manual checks for Analyst, duplicate attachment, and Viewer
status-edit/attach controls were not confirmed in this session; their automated
coverage remains recorded above.

Pre-commit review on 2026-11-27 found that raw malformed coverage diagnostics
could crash the Coverage tab. A Viewer regression reproduced the failure before
the fix. The renderer now validates coverage/issue arrays and string fields,
retains valid diagnostics and findings, and explicitly warns about malformed
details. All 46 browser tests passed, including the three role regressions;
desktop/mobile screenshots were reviewed. The 56 backend tests with PostgreSQL,
agent/gateway tests, typecheck, migration/model consistency, and whitespace checks
also passed. No commit was made by the review, and the user's manual server was
left running.

### Sidebar connection and empty-case guidance (2026-11-27)

The user directed that connection controls move off the top bar into sidebar
**API Integration**. The initial Dashboard and top bar show no connection form
or Connect button; the top bar displays **Operations**. API Integration separates
the existing PersistGuard browser session from an honest External APIs empty
state. Provider-specific external setup is intentionally outside this increment.

All 54 browser tests passed with this navigation, including all three roles,
connect/disconnect/reload, failed and cancelled connections, navigation during a
pending connection, direct source links, footer/scroll boundaries, and existing
case/rule/scan workflows. The final focused checks additionally verified empty
picker guidance from the Findings-list attachment button, creation in Alert Detection,
clearing an unmatched search, and successful attachment. Typecheck passed.
Desktop/mobile navigation, connection, and picker screenshots were reviewed.
Tests used an isolated copy to preserve the user's active manual server.

To inspect the new UI, stop the old manual launcher with Ctrl+C and restart it
using the same `npm run test:manual:network` command. Restarting resets fixture
cases. Open API Integration in the sidebar, connect with a fixture role token,
then navigate to Findings/Cases. Test an empty attach picker before creating a
case. These UI changes add no backend integration endpoint or credential store.

On 2026-11-28, the user's manual screenshots confirmed the Operations-only top
bar, creation of `Test Only`, and successful attachment/review of the saved
network shortcut fields with an SGT timestamp. The screenshots did not directly
show the API Integration page or empty-picker messages; those remain covered by
the automated checks above. The pre-commit review reran typecheck and the full
54-test browser suite against the matching isolated dashboard copy, preserving
the user's manual server. No new blocker was found. External API provider setup
and fresh VM validation remain separate follow-up work.

### VirusTotal manual lookup increment (2026-11-28)

The first provider setup is now available in API Integration. Follow the
[VirusTotal setup, fixture commands, and expected results](../features/VIRUSTOTAL_INTEGRATION.md#manual-gui-test-with-synthetic-data).
Restart an old manual launcher in its own terminal to load this version; this
resets synthetic cases. Use `fixture-virustotal-key` only in the fixture server.
The service fixture has an executable hash and a VirusTotal report button;
the network shortcut fixture has no collected target hash and no report button.
Admin configures/tests/removes the connector; Analyst requests manual lookups;
Viewer reads the shared cached report without write controls.

All 65 backend tests with disposable PostgreSQL, migration round-trip/model
checks, typecheck, and all 59 browser tests passed. Desktop/mobile screenshots
were reviewed. Provider calls were mocked; the UI labels synthetic reports.
User-operated testing of this new provider flow and live VirusTotal entitlement
verification have not yet been confirmed.

Subsequently the operator confirmed the synthetic flow and completed live setup.
Fresh VM inventory, a real collected-hash reputation report, cache reuse, and
actual report role/tenant checks passed. The unscored inventory GUI entry point
remains a gap; see the [live validation record](WINDOWS_VIRUSTOTAL_LIVE_VALIDATION_2026-11-28.md)
for exact evidence and the guest-comparison confirmation limit.

### Inventory hash browser (2026-11-28)

Scan details now has **Executable hashes** alongside Findings and Coverage. It
includes zero-score artifacts with reported hashes, search by artifact/source/hash,
source filters, and ten-artifact pages. Full hashes remain readable. The empty
Findings view offers **Browse executable hashes** when hashed inventory exists.
Unavailable collectors, invalid/missing hashes, and unresolved shortcut targets
do not create report actions. Scores and Findings counts remain unchanged.

To test in your own PowerShell/browser using synthetic data:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual:network
```

Stop an older manual launcher in its own terminal before restarting. Connect
Admin using `dashboard-admin-deadbeef`; configure the fake key
`fixture-virustotal-key`, then open Findings → the service source scan →
Executable hashes. Search `FixtureUnscoredService`. Expected: full hash, 0 points,
source/index, and VirusTotal report. The test server never contacts VirusTotal.
Analyst can request a lookup; Viewer reads cache only. Search a nonexistent name
and clear filters to verify recovery. Escape closes the report and returns
keyboard focus to its report button.

The running live lab uses `http://127.0.0.1:3446`. Reload and reconnect through
API Integration using the host-only clipboard command in the live handoff, then
open scan `f9908424-ad51-4c94-817f-90e0517ffaee`. Expected: Findings 0 and
Executable hashes 350. Filter Windows Services and search `b0b36bff`; open the
first artifact's report. It should read the existing real cache without needing
a new lookup. A browser reload clears only the browser access-token session.

Verification: typecheck, production build, and all 64 browser tests passed.
Automated live Admin/Analyst/Viewer browser sessions confirmed all 350 real
hash-bearing artifacts remain accessible with Findings 0 and the existing report
is readable without an API write. Desktop/mobile screenshots and keyboard focus
return were reviewed. The report uses a portal so compact card styling does not
shrink or truncate its evidence text. User-operated review of this new view is
pending; these live checks used isolated headless sessions.


## Alert Suppression Phase 2

Stop any existing manual launcher with Ctrl+C in its own terminal. In your own
PowerShell (do not run Playwright/build concurrently in the same checkout):

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Expected: production build succeeds, then `MANUAL GUI TEST READY`; fixture API
3425 and dashboard 3426 bind to loopback. Open
[Alerts](http://127.0.0.1:3426/#alerts), connect through API Integration, and return
to Alerts. Use the existing synthetic role tokens from the Start section. No
real endpoints, database, or provider requests are involved.

1. Admin: **Suppression settings** opens a native dialog, enabled with 24 hours.
   Save disabled/enabled and 1/72 hours. Reopen to verify persistence. Empty, 0,
   73, and fractional hours show validation without a PATCH. Save cannot be
   submitted again while pending. Escape/Close returns focus to the opener;
   Tab and Shift+Tab stay within the modal.
2. Leave an unsaved 12-hour draft open for more than five seconds. Expected:
   background queue refresh preserves it. For a real revision conflict, open a
   second browser tab, connect with the same Admin token, and save 48 hours.
   Save the first tab's draft. Expected: 409 feedback, preserved 12-hour draft,
   disabled Save, and **Reload settings**. Explicit reload displays 48 and the
   latest revision; editing/saving works again.
3. Disconnect/log out before connecting Analyst or Viewer with the same suffix.
   Expected: policy readable, controls disabled, no Save. Analyst still has
   alert triage; Viewer has no triage control. Policy access comes from the
   settings permission, independently of triage.
4. Tenant-wide historical suppressed observations and the fixture alert's row
   count both show 26. Filter to Critical or an unmatched endpoint: no matching
   alerts, tenant historical total still 26. Resolve the fixture alert or
   disable policy: retained historical counts/history remain available.
5. **View evidence** keeps original immutable alert findings separate from
   **Suppressed evidence history**. Expand history: 25 observations on page 1,
   one on page 2, disabled previous/next at the boundaries. Expand the newest
   observation: evaluation time is Nov 29, 2026, 2:30 AM PST, three findings,
   full scan ID, and its saved rule versions. PST means Asia/Manila/UTC+08:00.
   The fixture uses distinct rule text to verify snapshot provenance.
6. The newest observation's service finding opens source scan
   `5b746050-eb06-414b-8cd0-2ab6bfda1b63`, rather than the original alert's
   `9d0be757-f8b9-4cbe-856e-dff4ba0c4e95`. Its VirusTotal report also uses the
   observation scan. Cache browsing makes no provider lookup; explicit lookup
   retains existing Admin/Analyst versus Viewer permissions. Configure only
   the synthetic `fixture-virustotal-key` if testing a fixture lookup.
7. Platform fixture role: close any dialog, switch to Second company, return to
   Alerts. Expected: zero historical count, no home-tenant alerts/history, and
   independent default policy. Switch back: the original tenant's count/policy
   returns. Log out: no tenant counters, settings modal, or history remains.
8. Check narrow mobile width, long evidence scrolling, keyboard use, and 200%
   zoom. Expected: readable full evidence, reachable modal controls, horizontal
   scrolling confined to the alert table, and the existing shell/footer intact.

Loading, unavailable/retry, empty history, delayed responses, cancellation, and
revision races are also exercised deterministically by the browser regressions:

```powershell
# Stop the manual launcher first.
npm run typecheck
npm run test:e2e -- tests/alert-suppression.spec.ts --workers=1
npm run test:e2e -- --workers=1
```

Expected targets: 16 dedicated and 91 full browser checks, no failures/skips.
Actual dedicated run: **16/16 passed in 29.9s**; full run: **91/91 passed in
1.7 minutes**, no failures/skips. Desktop/mobile
history and desktop settings screenshots were reviewed. User-operated GUI and
200% zoom confirmation remain pending. See [the Phase 2 guide](../features/ALERT_SUPPRESSION_GUI.md)
for actual backend acceptance status and the guarded PostgreSQL command. Database
and live Windows VM validation are separate from these synthetic fixture checks.


Phase 2 backend acceptance was subsequently supplied by the operator on
2026-11-29: SUP21–SUP24 4/4 (4.004s), full 120/120 (32.629s), no failures/skips or
targeted warnings, both isolated regression identities verified, Alembic 0024
head/no drift. This completes regression acceptance; manual browser/200% zoom
confirmation remains distinct. The owner authorized [live database and Windows
VM validation](ALERT_SUPPRESSION_LIVE_VALIDATION.md), using the existing lab.


## Current live suppression lab (2026-11-29)

The current-source live GUI is [loopback port 3447](http://127.0.0.1:3447/#alerts).
Port 3426 is synthetic; the older live dashboard on 3446 was preserved. Use the
[host clipboard command, VM watcher command and expected results](ALERT_SUPPRESSION_LIVE_VALIDATION.md#manual-review-and-local-resume-commands).
No new enrollment is required. Keep the existing VM Watch terminal open.

Expected live state: historical suppressed total 2, six resolved validation-rule
alerts, and one separate New informational alert with 64 new scheduled-task paths
for review. Filter Resolved and choose View evidence on the alert whose source
is `#f904bd2c` to inspect its two saved suppressed observations. The temporary rule is disabled and enabled/24-hour
suppression policy restored. Four automated live role/tenant browser sessions,
mobile history, cached-report/source identity, and a graceful restart/reconnect
passed. No new provider lookup was made. These are scoped live checks; manual
GUI/200% zoom review and production service rollout remain separate.


## Persistent username/password sign-in (2026-11-29)

Follow [current setup and expected results](../features/BROWSER_AUTHENTICATION.md). The live
URL remains loopback 3447. Username is the sign-in identifier; email is reserved
for contact/recovery/communications. No mail is sent by this increment. Reload
preserves a valid eight-hour server session, while logout clears it across tabs.
Core tenant access uses the existing server role/platform grant and needs no
external provider key. The locked footer remains on sign-in and protected views.
Regression check `AUTHGUI11`: sign in under the Next.js development server (React
Strict Mode enabled), then verify the dashboard/session profile requests complete,
no `Browser session ended` message appears, and the Dashboard heading renders. This
protects against effect-replay cleanup revoking a still-active in-memory API context.


## MSSP Platform Overview verification

1. Sign in as a verified Platform Super Admin. Confirm the `MSSP PLATFORM` navigation group and `Platform overview` link are visible.
2. Open `Platform overview`. Confirm KPI order: Tenants, Endpoints, New installs, Alerts, IOCs. Verify values load from `GET /api/platform/overview`; do not use fixture values in a live environment.
3. Confirm endpoint lifecycle counts, the two-minute heartbeat definition, alert severity breakdown, IOC/blocklist counts, and latest 10 platform audit events.
4. Confirm loading, API error/retry, and no-activity empty states. A zero endpoint count must not be described as a healthy fleet.
5. Sign in as Tenant Admin, Analyst, and Viewer. Confirm Platform Overview navigation is absent, direct navigation falls back to the tenant Dashboard, and direct `GET /api/platform/overview` returns 403.
6. Confirm the original Dashboard landing page, tenant switching, endpoint inventory, tenant administration, and existing operational sections remain functional.


## MSSP trend and drill-down verification

1. Platform Overview renders exactly seven UTC date buckets for each series: New tenants, Endpoint enrollments, Alerts created, and IOCs added.
2. Missing days render as zero-count bars; zero is not conflated with unavailable telemetry.
3. KPI drill-downs navigate to the existing Tenant, Endpoints, Alerts, and IOCs sections without duplicating their data views.
4. Tenant Admin, Analyst, and Viewer cannot see or directly open Platform Overview; the platform overview API continues to return 403 for non-platform accounts.


## Tenant, Users, and API Integrations verification — 2026-12-04

1. Open Tenant as Platform Super Admin. Confirm separate Tenant ID and Date Creation columns. Create a tenant and save it; the create dialog must close and Tenant Details must open automatically with the actual server-issued Tenant ID and Date Creation. Then click an existing tenant name and verify the complete details dialog shows name, ID, category, capacity, expiry, status, creation timestamp, and revision.
2. Confirm the Tenant search field is compact and right-aligned beside Refresh tenants. Confirm group viewing and editing actions appear only for roles authorized by the backend. Close the details dialog with its Close button and Escape; keyboard focus should return to the tenant name control.
3. Open Users as Platform Super Admin and Tenant Admin. Confirm the single Create user account form is positioned above search/filters and the account table. Tenant Admin sees only accounts in the current tenant and can manage only Analyst/Viewer accounts.
4. Sign in as Analyst and Viewer. Confirm Users is absent from the sidebar and direct #users navigation falls back to Dashboard. Confirm Alert Detection displays exactly one 17-column table containing both alert and case fields; there is no separate alert table or case table.
5. Sign in as Platform Super Admin and Tenant Admin. Confirm API Integrations is visible and opens. Only these administrator roles can access the integration settings page.
6. Sign in as Analyst and Viewer. Confirm API Integrations is absent from the sidebar; direct #api-integration navigation must show Access denied and no provider configuration content. Their permitted cached reputation and Analyst lookup workflows remain available through case/evidence views, not the settings page.
7. Confirm direct API authorization remains enforced; hiding controls in the browser is not an authorization boundary.



## Role-based navigation checks

- Sign in as Platform Super Admin and Tenant Admin: verify Users and API Integrations are present in the sidebar.
- Sign in as Analyst and Viewer: verify Users and API Integrations are absent. Navigate directly to #api-integration; the page must show Access denied and no provider configuration content.
- In Tenant management, verify Tenant ID and Date Creation columns show actual values. Click both the tenant name and Tenant ID; each must open the tenant details dialog with the complete tenant profile.


## Unified Alert Detection and Users pagination verification — 2026-12-04

1. Open Alert Detection and confirm there is exactly one Investigations table; no separate alert table or case table.
2. Verify the 13 columns appear in this exact order: Alert ID, HostName, Alert Description, MITRE ATT&CK, Alert Status, Detected (PST), Assignee, Alert Severity, Case Domain, Severity, Resolution SLA, Creation Date / Time, Evidence.
3. Confirm alert IDs use tenant-scoped chronological numbering (AID-01, AID-02, ...), remain unchanged when filtering or paging, and are searchable using the compact Alert ID/endpoint search field.
4. Confirm the MITRE ATT&CK column displays mapped technique IDs and known names from alert findings, and explicitly marks alerts with no recorded mapping.
5. Confirm the search field is compact and right-aligned immediately beside All severities; it remains responsive on narrow screens. Endpoint hostname/IP/MAC autocomplete continues to work.
6. As Admin and Analyst, open the Assignee dropdown, assign to another active user in the same tenant, choose Assign to Me, and clear the assignment. Verify the value persists after refresh and appears in the evidence timeline. Verify cross-tenant and inactive assignees are rejected. As Viewer, confirm the assignee is read-only.
7. Open alert evidence and verify the Overview, Issues & Insights, Executions, Artifacts, and Timeline tabs. Confirm the execution references the source scan job, artifact details come from the immutable evidence snapshot, and timeline entries show generated, assigned, and triaged activity with actor and timestamp. Missing evidence must remain explicitly unavailable.
8. Confirm alert rows have 13 cells, case rows have 13 cells, and both alert and case View Evidence actions are clickable. Case evidence continues to open the Case Issues view.
9. Confirm the investigations count/search toolbar, Suppression settings button, and Refresh alerts button are absent. Alert status triage, evidence, suppressed history, and automatic 15-minute polling remain functional.
10. Open Users as Platform Super Admin. Confirm the Create user account form appears once at the top of the User Accounts panel. Search, Tenant (All tenants by default), and Refresh users are compact and right-aligned. Verify the Access role and account-status dropdowns remain inline with visible spacing.
11. Verify Users pagination shows five rows per page, moves forward/back, and resets to page one after search, tenant selection, account creation, or refresh. Confirm no-result searches display a clear empty message.
12. Sign in as Tenant Admin. Confirm Users remains scoped to that tenant and no cross-tenant account can be selected or managed. Analyst and Viewer must not see or directly open Users.
13. Recheck the workspace at 390px and 1440px widths. Tables may scroll horizontally, but controls must remain reachable and the document must not gain horizontal overflow.


## Investigations summary ClassCard sizing and dropdown alignment — 2026-12-04

- Confirm the four summary ClassCards (Total Investigations, New, In Progress, Resolved) use the shared Dashboard card visual treatment and remain readable at desktop and mobile widths. Their icons, labels, colors, and counts remain visible and unchanged.
- Confirm the Tenant, All severities, and case Alert Status dropdown chevrons sit at the far-right inset of their controls. The Super Admin menu remains aligned within its existing trigger.
- Confirm no unrelated panel, filter, table, search, or page spacing changed.


## Investigations ClassCard inset and Dashboard sizing — 2026-12-05

- Verify the four summary ClassCards match the Dashboard `.stat` cards: 118px minimum height, 31px icon container, and `14px 16px 15px` padding.
- Verify the ClassCards group has 16px left/right inner padding and 14px inter-card gap on desktop; at 390px width it uses a two-column layout without shrinking the cards.
- Verify the embedded Alert Detection table scroll region has 16px left/right margins from the Investigations panel border.


## Case Executions detection process flow — 2026-12-05

1. Open a case with linked finding evidence and select **Executions**. Confirm findings are grouped by distinct scan-job ID and one process flow appears per scan job.
2. Verify the scan type, status, and queued timestamp match the tenant-scoped `GET /api/scan-jobs/{job_id}` response. Confirm the linked timestamp is labelled **Evidence linked**, not scan completion.
3. Confirm the seven stages appear in order: Scan queue, Agent dispatch, Endpoint collection, Result upload, Backend assessment, Detection rules, and Case evidence.
4. Confirm connector gradients and small particles animate toward arrowheads. Set `prefers-reduced-motion: reduce` and verify both line and particle animations stop.
5. Open a case without linked executions. Confirm the reference flow and explicit no-linked-execution message remain visible; the status must not be fabricated.
6. Verify the note states that the diagram is not endpoint parent/child process telemetry. Do not infer process IDs, process names, or execution events from persistence inventory evidence.
7. Recheck at 390px and 1440px widths. The process diagram may scroll horizontally but must not cause page-level overflow.
8. This is a dashboard-only change. Do not restart the Candidate API, PostgreSQL, or Candidate Supervisor.


## Custom Detection Rule modal, lifecycle, and Investigations panel — 2026-12-05

1. Sign in as Platform Super Admin or Tenant Admin and open Rules and Detection. Confirm **New rule** opens a modal dialog, not an inline editor.
2. Enter a rule definition. Confirm **Save draft** is disabled until **Test Rule** completes. Run the test and verify each sample is marked Match or No match and the matched count is shown.
3. Change the rule name, source, match field, pattern, score, or sample inventory after testing. Confirm the previous test result clears and Save draft becomes disabled until the revised rule is tested again.
4. Save a rule with a matching sample. Confirm the draft appears in the table as tested and the global toast reports success. Save a no-match draft in a separate disposable test and confirm it cannot be enabled.
5. Open Edit. Confirm the same modal is used. Test an unchanged saved rule and verify its tested state is recorded. Edit the definition, test it, save it, and verify the draft version increments while any currently published version remains active until the new draft is enabled.
6. Enable the tested draft. Confirm the enable dialog identifies the rule and publishing behavior. Verify the active published version appears in the table and an audit event is recorded.
7. Disable the rule. Confirm the disable dialog, verify future assessments will no longer apply it, and confirm the global toast appears.
8. While the rule is enabled, verify Delete is disabled. After disabling it, select Delete and verify the confirmation explicitly warns that published-version history will be permanently removed. Use only a disposable test rule; confirm deletion and verify the row and version history are gone while the audit event remains.
9. Verify stale revisions return a conflict and another tenant cannot edit, disable, or delete the rule. Analysts and Viewers must see the list/history but no New, Enable, Disable, Edit, or Delete controls.
10. Verify Test Rule, Save, Enable, Disable, Delete, and rollback feedback all use the shared global toast and the same dialog styling; no native browser confirm or new SweetAlert dependency is introduced.
11. In Alert Detection, verify each of the four ClassCards is exactly 48px high, the group has 16px left/right inset and 10px inter-card gap, and the outer Investigations panel has a 700px minimum height with pagination near the lower edge. Check 1440px and 390px widths.
12. Confirm the table columns, search field, severity filter, alert status controls, and page navigation remain functional and unchanged.

No live Candidate UI restart or deployment is part of this source-level verification. Obtain separate explicit authorization before changing a running service.


## Investigations fixed viewport and table-only scrolling — 2026-12-05

- At desktop widths (681px and above), open Alert Detection / Investigations and confirm the application content is locked to the available viewport height; the overall workspace must not scroll vertically.
- Confirm the Investigations panel fills the available content height below the Operations topbar, without extending the document or covering the global footer.
- Confirm only the alert table viewport scrolls vertically when the current page contains more rows than fit. The table header remains sticky while scrolling.
- Confirm the alert table retains its 16px left/right inset and horizontal scrolling for the wide 12-column layout.
- Confirm Alert pagination, empty-state text, and the evaluation note remain outside the table scroll viewport and visible at the bottom of the panel.
- Confirm scrolling the table does not move the application viewport. Use the Previous/Next alerts pagination to move between result pages.
- At mobile widths (680px and below), retain the existing responsive page-scrolling behavior; the desktop viewport lock must not be applied.

## Global fixed desktop shell, Endpoint Management, and security navigation — 2026-12-05

- At desktop widths (681px and above), verify the application shell does not scroll as a whole on Dashboard, Alert Detection, Endpoints, Tenant, Users, Network, Rules and Detection, IOCs, Blocklist, Platform Overview, Endpoint onboarding, Scan history, and API Integrations.
- Verify the active workspace content region owns vertical scrolling; the sidebar navigation has its own bounded scroll when its links exceed the available height; the Operations topbar and global footer remain anchored.
- On Alert Detection / Investigations, verify the existing inner alert table remains the only vertically scrolling region within the Investigations panel and the sticky table header remains visible.
- At mobile widths (680px and below), verify natural page scrolling remains enabled, the compact navigation wraps without clipping, and the document has no horizontal viewport overflow. Check at 390px and 320px widths.
- Expand **Endpoint Management**. Confirm **Endpoints** opens the existing endpoint inventory and **Endpoint onboarding** opens the existing onboarding workflow only for roles authorized by the server. Collapse and re-expand the disclosure with mouse and keyboard.
- Sign in as Platform Super Admin or Tenant Admin. Confirm **DLP** and **Audit Logs** open their explicit implementation-pending states. Sign in as Analyst and Viewer; confirm both links are absent and direct `#dlp` / `#audit-logs` navigation returns to Dashboard. Do not treat these navigation shells as completed backend features; do not display fabricated policies, endpoint DLP telemetry, or audit rows.
- Open Platform Overview and confirm **Recent platform activity** is absent. The dedicated searchable Audit Logs API/view remains a separate implementation gate.

## Stage B deployed dashboard smoke — 2026-12-05

- Verify the candidate dashboard process is serving the build recorded in `ENVIRONMENT.md`, not merely that repository `main` contains the source. The Stage B candidate UI is served on `127.0.0.1:3432` and proxies only to the Stage B Candidate API on `127.0.0.1:18000`.
- Verify the committed desktop shell, Endpoint Management dropdown, DLP/Audit Logs readiness pages, mobile layout, Platform Overview removal, and role-based link visibility on the deployed candidate process. For synthetic browser smoke tests, route API requests to a separate isolated fixture service; do not create test records in the candidate or production database.
- Confirm the previous `.next` build is preserved in the Stage B rollback directory before replacing a candidate build. Never deploy the repository dashboard to production as part of this candidate-only procedure.

## Global responsive parity and navigation — 2026-12-05

- Use Alert Detection as the 100% browser-zoom reference. Compare Dashboard / Platform Overview and other workspace routes at identical viewport sizes (1915, 1365, 1024, 960, 768, 390, and 320 CSS px); 960 CSS px approximates 200% zoom on a 1920px display. The workspace page root must occupy the full workspace column with no independent max-width or auto-centering; verify matching left edge and available width.
- Confirm the fixed desktop shell and workspace-owned scrolling above 680px; confirm natural page scrolling and no document horizontal overflow at 680px and below. Check table overflow inside table containers rather than allowing it to widen the document.
- Open Endpoint Management, then select another workspace destination. Confirm the disclosure collapses automatically. Confirm Audit Logs is the last Operations navigation item for Platform Super Admin and Tenant Admin; Analyst and Viewer must not see it.
- Verify both local dashboard endpoints `127.0.0.1:3426` and Stage B Candidate `127.0.0.1:3432` serve the same build ID after a shared UI release. Confirm the Stage B Candidate API rewrite remains pointed only at `127.0.0.1:18000`; preserve each previous build for rollback.


## Local dashboard parity checkpoint — 2026-12-05

- Read-only HTTP checks returned 200 for dashboard roots on `127.0.0.1:3426` and `127.0.0.1:3432`. Their returned HTML SHA-256 values and all 11 unique `/_next/static/` asset paths matched in this check, confirming identical currently served frontend content.
- The API-routing isolation is **not yet verified**: the documented fixture API port `3425` was not listening during inspection. Unauthenticated `/pg-api/session`, `/pg-api/alerts`, `/pg-api/tenants`, and `/pg-api/endpoints` requests returned 401 on both dashboards; this does not prove which upstream each build targets. Do not claim `3426` is safely fixture-isolated until its rewrite target is inspected and the fixture API is restored/verified.
- Stage B Candidate API `127.0.0.1:18000` and temporary Agent test API `127.0.0.1:18001` both returned health HTTP 200. The temporary dashboard on `3440` served a different HTML hash; it was not included in the 3426/3432 parity assertion.
- No dashboard build was performed and no process, API, database, or deployment configuration was changed during this checkpoint.
## Endpoint-row scan action — 2026-12-05

- In Endpoint Management, Tenant Admin and Analyst must see `Run scan` only for approved Windows endpoints in the active tenant. Selecting it opens the existing Queue Windows scan dialog with that endpoint preselected; the operator must still explicitly submit `Queue scan`. Viewers must not see the action. Platform-wide endpoint views must not expose scan actions for other tenants. Disconnected approved Windows endpoints may be queued, with the dialog explaining that the Agent must poll to receive the job.


## Local dashboard parity and API isolation — 2026-12-05 (resolved)

- The manual fixture launcher now sets `PERSISTGUARD_DASHBOARD_INSTANCE=manual-fixture` for both build and runtime. Its allowlisted Next.js `distDir` is `.next-3426`, and its baked rewrite target is `http://127.0.0.1:3425`.
- The Stage B Candidate build uses `PERSISTGUARD_DASHBOARD_INSTANCE=stageb-candidate`, `.next-3432`, and rewrite target `http://127.0.0.1:18000`. The default `.next` remains reserved for Playwright and ordinary local builds.
- Restored the documented synthetic fixture API on loopback port 3425. Its `/healthz` endpoint returned HTTP 200. No production database or external endpoint was contacted.
- Both isolated production builds completed successfully. Their `routes-manifest.json` files were inspected: all proxy rewrites point to the correct, distinct upstream. Temporary smoke instances on 3427 and 3433 returned HTTP 200. The original 3426/3432 processes were then restarted with their matching instance settings; both live roots return HTTP 200 and serve 11 static asset references.
- Build directories are separate so rebuilding one dashboard cannot overwrite the other's rewrite manifest or runtime assets. The build configuration is allowlisted and rejects unknown instance names.
