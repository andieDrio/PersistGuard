# Manual browser test with fixture data

Use this when you want to run a command in your own PowerShell terminal and
click through the dashboard yourself. The server stays running until Ctrl+C;
no automated browser actions run. This is a local fixture environment, not
live endpoint telemetry. No database, agent credentials, or identity-provider
account is required.

## Start

From your own PowerShell terminal:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Run `npm ci` first if dependencies are missing. Expected: a successful build
followed by `MANUAL GUI TEST READY`. The launcher binds a fixture API to
`127.0.0.1:3425` and the dashboard to `127.0.0.1:3426`. It refuses occupied
ports instead of reusing another server. Leave the terminal open. Do not run
Playwright or another dashboard build in this checkout at the same time.

Open this address in your normal browser:

[Startup Folder source scan](http://127.0.0.1:3426/#scan-history?scan=9d0be757-f8b9-4cbe-856e-dff4ba0c4e95&source=startup_folders&artifact=0)

Open **API Integration** in the sidebar, enter a test-only token in **Access
token**, then click **Connect API**. The top bar displays **Operations**, tenant
context, Notifications, and the user menu. API connection controls stay in the sidebar.
After connecting, open **Findings** in the sidebar and follow the finding's
source-scan link. Use in-app navigation so the browser session stays connected:

| Role | Test-only token |
| --- | --- |
| Platform Admin | `dashboard-platform-deadbeef` |
| Tenant Admin | `dashboard-admin-deadbeef` |
| Analyst | `dashboard-analyst-deadbeef` |
| Viewer | `dashboard-viewer-deadbeef` |

These strings work only with the local fixture API. For cases, tokens with the
same suffix (`deadbeef` above) share one test workspace across roles. A different
suffix uses an isolated case workspace. This is a local test convention, not
production authentication. API-connected and live-session
labels indicate an API connection; in this lab its data is fixtures. Reloading
the browser clears the token, so reconnect after reloading. To switch roles,
open **API Integration → Disconnect**, then connect with another role token.

## Checks and expected results

For company CRUD, endpoint company filtering, Blocklist, custom API credentials,
notifications, and profile/logout, follow the
[administrator workspace checklist](MULTITENANT_WORKSPACE.md#manual-browser-test).
Use only the synthetic keys documented there in this fixture environment.

For the unresolved environment-target increment, stop the previous manual server
with Ctrl+C, then run this alternative from the dashboard folder:

```powershell
npm run test:manual:environment
```

Use the same browser URL and role tokens above. Expected: **Environment target
(unresolved)** is `%SystemRoot%\System32\cmd.exe`, its source is **Shell Link
EnvironmentVariableDataBlock**, and parse status remains **unsupported**. The page
explains that variables were not expanded or assessed as a command. Follow the
case workflow below: the saved snapshot must retain that exact unexpanded value.
Coverage stays Partial. This is fixture data; no environment target is executed.

For stored network evidence, stop the previous manual server with Ctrl+C and run:

```powershell
npm run test:manual:network
```

Use the same source-scan link and test tokens. Expected: parse status
**unsupported**, **Network share (stored)** `\\files.example.invalid\share`,
**Mapped device (stored)** `Z:`, and **Network path suffix (stored)**
`Tools\agent.exe`. **Network source** names CommonNetworkRelativeLink / LinkInfo.
The text explains that no network connection or mapping lookup occurred and
the fields were not assessed as a command. No clickable network link is rendered.
Create/attach/review a case as below; its snapshot must preserve all three fields.
Viewer can read the saved evidence but cannot attach or edit. These are synthetic
strings, and no share or endpoint is contacted. Restarting resets fixture cases.

1. **Baseline:** Source scan `#9d0be757` displays exactly **No baseline** without
   garbled dash characters. A saved baseline ID still displays its first eight
   characters prefixed by `#`.
2. **Evidence:** **New persistence entry**, the fixture `.lnk` path, and
   **T1547.001** appear. **Stored shortcut evidence** shows status `parsed`,
   target `C:\Fixture\agent.exe`, arguments `--fixture-only`, working directory
   `C:\Fixture`, and source **Shell Link LinkInfo**. The page states that the
   target was not resolved, opened, hashed, or executed.
3. **Coverage:** Click **Coverage** and scroll its content. **Startup Folders**
   shows **Partial**, the common fixture path, collection limits, and
   **linked · Reparse point skipped**.
4. **Admin:** **Attach to case** appears on the finding. Open **Rules and
   Detection → New rule** and choose **Startup Folders** in **Source**.
5. **Analyst:** **Attach to case** appears; **New rule** is unavailable.
6. **Viewer:** **Attach to case** and **New rule** are unavailable.
7. **Mobile:** Set a 390 px viewport in browser developer tools. Evidence and
   coverage remain reachable by scrolling without horizontal page overflow;
   navigation and the locked footer remain usable.
8. **Connection controls:** On the initial Dashboard, no token field or Connect
   button appears. Open **API Integration** from the sidebar. Verify the
   PersistGuard connection form, Connected/Disconnected status, and empty
   External APIs section. Connect, Disconnect, and role switching work here.
   External API provider setup is not implemented by this increment.

The fixture API implements case creation, status changes, finding attachment,
saved evidence review, and selected regression actions. Rule creation/publication
and agent scan execution still require a configured backend and test endpoint.
Main Scan history starts empty in this fixture; use the source-scan link above
or **Findings** to open the saved scan.

## Manual case workflow

With the launcher running and Admin or Analyst connected:

1. Open **Cases**. Enter `Shortcut investigation` in **Case title**, then click
   **Create case**. Expected: **Case created.** and a card in **New**.
2. Open **Findings**, find **New persistence entry**, and follow its source-scan
   link. Expected: the `.lnk` finding and **Stored shortcut evidence**.
3. Click **Attach to case**. Search for `Shortcut investigation`, select that
   case, and click **Attach finding**. Expected: **Finding attached to Shortcut
   investigation.** The dialog closes only after the API confirms success.
4. Open **Cases → Evidence** for that case. Expected: one saved finding, the
   source scan ID, shortcut target/arguments, and an **Attached** timestamp with
   a timezone. Repeating the same attachment preserves that single snapshot.
5. Close the evidence dialog and change the case status to **Resolved**.
   Expected: **Case status updated.** and the card moves to **Resolved**.
6. Disconnect and reconnect with `dashboard-viewer-deadbeef`. Open **Cases**.
   Expected: the same case and saved evidence are readable; **Create case**,
   case status editing, and **Attach to case** are unavailable.

If case options or evidence fail to load temporarily, use **Retry cases** or
**Retry evidence**. A changed finding reference displays a conflict message;
close the attach dialog, refresh the scan, and re-open it. Saved evidence is
never replaced by a retry. Fixture isolation is checked with another token
suffix in the automated tests.

If the picker is empty, it explains that search does not create a case. Use
**Go to Cases**, create a case, and return to the finding. An unmatched query
offers **Clear case search**. **Attach finding** remains disabled until a valid
existing case is selected; loading failures show Retry rather than a false
empty-state message.

All case changes here are in-memory fixtures. This does not establish real
endpoint detection or production database/audit verification.

## Stop and reset

Press **Ctrl+C** in the launcher terminal to stop both servers. Restarting
`npm run test:manual` resets fixture actions. No production database or real
endpoint is contacted.

## Automated verification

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
picker guidance from the Findings-list attachment button, creation in Cases,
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
[VirusTotal setup, fixture commands, and expected results](VIRUSTOTAL_INTEGRATION.md#manual-gui-test-with-synthetic-data).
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
