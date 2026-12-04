# Automatic Alerts and IOC management

Owner-approved simplification, 2026-11-28. The sidebar now has one **Alerts**
queue in place of Cases and Findings. There is no manual Create case or Attach
to case step. Legacy `#cases` and `#findings` links open Alerts. Existing case
records and backend compatibility APIs are retained.

Later refinement: all timestamps use Philippine **PST** (`Asia/Manila`); detected
type is a locked textbox and Blocklist forms do not show a membership checkbox.
The checkbox remains in IOC forms. Detail/delete modals use compact metadata cards.
[Current endpoint search and timezone behavior](PST_ENDPOINT_SEARCH.md).

## Alerts versus findings

- An **alert** is the automatic queue item for a completed/partial scan with one
  or more scored detections. It has New / In Progress / Resolved triage status.
- **Findings** are its supporting artifact evidence: reason/rule, score, severity,
  source collector, endpoint, path, shortcut metadata, and ATT&CK context. They
  appear inside **View evidence**, with a link to the exact source scan.
- One scan creates at most one alert, grouping its findings. A zero-score scan
  produces an evaluation receipt but no alert. These are configuration/inventory
  detections, not proof of malicious execution or endpoint prevention.

The backend lifespan starts an automatic worker alongside the scan scheduler.
Every five seconds it evaluates up to 20 previously unevaluated terminal scans
from active tenants. Existing completed/partial scans are evaluated on upgrade
using the rules and IOCs available then. Suspended tenants wait until reactivated.
Each transaction locks one scan with `FOR UPDATE SKIP LOCKED`, inserts its receipt,
and persists any alert together. Unique scan constraints and receipts prevent
duplicates across workers, restarts, refreshes, or zero-result scans. GET requests
never generate alerts; there is no manual alert-creation endpoint.

The saved snapshot contains the scored evidence, collection status, and enabled
published custom rule definitions/versions at evaluation. Built-in signals and
tenant IOC matching use the same assessment pipeline as source scans. Unpublished
draft rules do not participate. Alert severity is the highest-scoring finding.
The zero UUID in `alerts.generated` audit events identifies the system worker,
not an application user. The queue reports the last persisted evaluation time.

Later rule edits, IOC edits/removal, and VirusTotal context do not alter saved
alerts. Changes apply to future scans; historical retrospective re-evaluation is
not automatic. Source scans show the current assessment, which can therefore
differ from the saved alert snapshot. Partial collection is explicitly labeled.
Admin/Analyst may triage in the selected tenant with optimistic revisions; Viewer
reads. Tenant headers still require a database-backed Platform Admin grant.

## One IOC catalog and Blocklist

IOCs and Blocklist share indicator records. Blocklist is a membership view of
that catalog, not an independent duplicate list. Both use Add, View, Edit, and
confirmation modals with keyboard focus, Escape, loading/error states, and
server-verified tenant permissions.

| Field | Behavior |
| --- | --- |
| Entity | Required; backend infers and normalizes the value |
| Detected type | IP (IPv4/IPv6), domain, HTTP(S) URL, or SHA-256 |
| Comment | Optional analyst context; at most 2,000 characters |
| Severity | Info / Low / Medium / High / Critical; default Medium |
| Include in Blocklist | Shared catalog membership |
| Revision / timestamps | Used for stale-edit protection and provenance |

Shorter hash formats, invalid numeric IPs, and unsupported entities are rejected.
The hash matching pipeline currently supports collected executable SHA-256 only.
No DNS request, file access, URL visit, or provider request occurs during type
detection. Entity values and comments render as text. Duplicate entities produce
a conflict; open Edit rather than overwriting another record's metadata.

Comment/severity are analyst metadata and do not override the detection engine's
scoring. All catalog indicators participate in the existing matching pipeline.
Blocklist membership does not enable endpoint/network blocking. **Remove from
Blocklist** retains the IOC. **Delete IOC** removes it from both views after
confirmation; existing saved alert/case evidence is preserved.

Admin/Analyst can manage entries. Viewer can open View details but has no mutation
controls, and the backend denies direct writes. Every mutation is tenant scoped,
revision guarded where a record exists, and audited. Existing records migrate
with empty comments and Medium metadata severity; matching behavior is retained.

## Setup

With the existing backend Python environment and database configuration:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard
python -m alembic -c backend/alembic.ini upgrade head
```

Migration `0022_automatic_alerts_iocs` adds alert/evaluation tables and indicator
metadata. Restart the backend to start the worker, then rebuild the dashboard
using its configured API URL. No agent/gateway update or VM re-enrollment is
required. Downgrade drops the new alert/evaluation data and metadata; use backups
and the project's rollout procedure for any production deployment.

## Manual browser test

Run from **your own host PowerShell**. Stop any previous manual launcher with
Ctrl+C first; fixtures reset when the server restarts.

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Expected: `MANUAL GUI TEST READY`. Open
[API Integration](http://127.0.0.1:3426/#api-integration), use
`dashboard-admin-deadbeef`, then **Connect API**. Test strings work only in this
synthetic environment. No real keys or endpoint are needed.

1. **Investigations workspace:** confirm the page opens directly on the Investigations panel without a redundant Alert Detection page heading or breadcrumb. Four compact status cards show Total investigations, New, In progress, and Resolved with distinct icons. The full-width panel keeps the four cards aligned above the unified table.
2. **Unified 12-column table:** inside Investigations, confirm exactly one HTML table with these columns in order: Alert ID, HostName, Alert Description, MITRE ATT&CK, Alert Status, Detected (PST), Creation Date / Time, Assignee, Alert Severity, Severity, Resolution SLA, and Actions. Case Domain is not displayed. Creation Date / Time immediately follows Detected (PST).
3. **Sequential Alert IDs:** the API assigns tenant-scoped chronological display IDs (AID-01, AID-02, ...), ordered by immutable alert creation time with the UUID as a deterministic tie-break. IDs are computed at read time, require no schema migration, remain stable as new alerts are appended, and are filtered server-side through the alert_id query parameter. The underlying UUID remains the immutable resource/evidence key.
4. **MITRE ATT&CK:** replace the former Alert Detections count with the technique IDs and known technique names captured from the alert's finding evidence. Do not invent an ATT&CK mapping when the finding has none; display an explicit no-mapping state.
5. **Assignee:** Admin and Analyst can choose an active user from the same tenant, select **Assign to Me**, or clear an assignment. The assignment is persisted with revision checking and audit/timeline history. Cross-tenant and inactive users are rejected. Viewers see the assignee but have no assignment control.
6. **Search and severity controls:** the compact right-aligned search field sits immediately beside All severities. An AID-NN query filters by Alert ID; other text retains hostname/IP/MAC search and endpoint autocomplete.
7. **Evidence viewer:** mirror the Case evidence workflow with Overview, Issues & Insights, Executions, Artifacts, and Timeline tabs. Show the immutable alert evidence snapshot, source scan execution metadata, captured artifact attributes, and persisted generated/assigned/triaged events. Do not fabricate missing execution or artifact details.
8. **Record rows:** alert rows show the display Alert ID, endpoint hostname, detection description, ATT&CK mapping, status/severity, timestamps, assignee, and clickable View Evidence action. Case rows remain in the same table and expose case title, hostname/count where available, creation time, a styled New / In Progress / Resolved status selector for managers, and a single Open Case action. Case rows do not show a duplicate Evidence action. Fields not supplied by the current case API remain explicitly marked as unavailable. Do not infer alert-to-case links from hostname alone.
9. **Removed controls:** the investigations count/search toolbar and embedded Suppression settings / Refresh alerts buttons are not displayed. Automatic alert refresh remains every 15 minutes (900,000 ms). Suppressed history remains accessible from alert evidence.
10. **Source navigation:** inspect reasons, collector, shortcut fields, partial-scan notice, and published rule versions in Issues & Insights. Follow **Open source scan**, then return using **Back to Alert Detection**. Status triage and VirusTotal context continue to work. No real provider requests occur.
11. **IOCs → Add IOC:** paste a 64-character hexadecimal test hash, select severity,
   enter a comment, and choose Blocklist membership. Expect **SHA-256** automatic
   detection and normalized lowercase. Use a test domain/IP/URL to check the other
   types. Invalid values disable Save and show guidance.
12. Use View/Edit modals. Expect the same comment/severity in Blocklist. Remove
   membership there, then confirm the IOC remains in IOCs. Explicit IOC deletion
   uses a separate confirmation modal. Duplicate/stale edits show a conflict.
13. Reconnect with `dashboard-analyst-deadbeef`, then
   `dashboard-viewer-deadbeef`. Analyst can triage/manage; Viewer reads details
   without mutation controls. Only `dashboard-platform-deadbeef` can change the
   operational company; another company's alerts/IOCs must not appear.

The live VM lab may correctly show **0 alerts** if its collected scan has no
scored detections. An empty queue is not proof that the endpoint is safe. Use
the synthetic dashboard to demonstrate a positive alert without changing the VM.

## Verification — 2026-11-28

- **72 backend tests passed** with migrated PostgreSQL. Migration 0022 downgrade /
  upgrade and Alembic model checks passed on a disposable test database. Concurrent
  worker tests verified one receipt/alert per scan, zero-score receipts, saved
  rule-version evidence, triage revisions, tenant ownership, role permissions,
  inferred-type validation, catalog CRUD, and snapshot retention after IOC deletion.
- **73 browser tests passed** in an isolated production build. All three tenant
  roles, Platform Admin switching, desktop/mobile footer/navigation, grouped
  evidence, nested VirusTotal dialog return, modal focus/labels, View/Edit/Delete,
  duplicate/stale/invalid states, inert attacker text, and current scan provenance
  passed. TypeScript and production builds passed.
- The existing live VM lab was upgraded with the same CA, enrolled endpoint,
  integration encryption key, real provider configuration, and saved cache.
  Live acceptance passed for Platform Admin, Tenant Admin, Analyst, and Viewer.
  Temporary IOC entries were created, edited, removed from Blocklist, and deleted;
  the original user entries were retained. The actual zero-score VM scan correctly
  appears as evaluated with no generated alert. Its endpoint remained connected.
- The live cached-report browser regression still shows **350 executable hashes**,
  **0 scored findings**, and cached reports for permitted roles with **0 API writes**
  during report checks. No provider request was required by this increment.

Real keys, JWTs, local trust state, database files, logs, and screenshots remain in
ignored local storage; they are excluded from the source commit. These checks
validate this local increment and do not constitute production acceptance.
