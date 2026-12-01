# Multi-tenant administrator workspace — 2026-11-28

Current UI refinement: manual Cases and standalone Findings navigation have been
replaced by **automatic Alerts** and evidence details. IOC/Blocklist CRUD now uses
modals with inferred entity type, Comment, and Severity.
[Current workflow and tests](AUTOMATIC_ALERTS_IOCS.md). The verification record
below describes the administrator increment before this later refinement.

The owner approved Platform Admin plus Tenant Admin: ordinary Admin/Analyst/Viewer
permissions remain scoped to one company. A separate database-backed Platform
Admin grant is available only to Admin accounts, provisioned by an operator rather
than through a customer-facing API or JWT claim. It permits company management
and explicit operational tenant selection. Existing accounts default to no grant.

Current authentication refinement (2026-11-29): use [username/password sign-in
and persistent server sessions](BROWSER_AUTHENTICATION.md). Manual browser token
connection/reconnect instructions below are historical. Existing role/platform
grants and verified tenant selection remain authoritative.

## Data and access decisions

- Migration 0021 adds the platform grant, tenant/profile revisions, profile/activity
  preferences, notification read position, IOC blocklist membership, and encrypted
  custom integration records. Existing tenant foreign keys remain unchanged.
- Every authenticated request resolves its local account first. An optional
  `X-PersistGuard-Tenant` selection is honored only for an active Platform Admin.
  Both reads and writes use that verified effective tenant; a customer cannot
  forge a tenant header to gain access. An inactive home organization cannot use
  a platform grant. Operational reads/writes require an active selected company.
- Frontend sessions use memory-only opaque handles bound to an immutable bearer
  and selected tenant. Tenant switches revoke/abort the old handle and remount the
  workspace, clearing old data, forms, and dialogs. A late callback cannot use the
  newly selected company with the previous operation's credentials/context.
- Platform Admin can create/read/update companies. Archiving suspends agent and
  operational access and preserves evidence. Hard deletion is limited to empty
  tenants; foreign-key dependencies produce a conflict. Organizations hosting a
  Platform Admin cannot be archived/deleted through the dashboard. Mutations are
  revision guarded and audited.
- Tenant selector changes the operational company. The Platform dashboard is
  explicitly labeled as a platform-wide overview; tenant/customer dashboards are
  limited to their own company. Endpoint filtering can show all or one company
  only for Platform Admin, with tenant names on every row.
- Profile/settings edits are self-only and cannot change role/platform access.
  Log out clears this browser session and in-flight work; it does not claim to
  revoke an external identity-provider session or already-issued JWTs.

## Notifications and activity

Use actual organization/account/endpoint timestamps and scan records.
Endpoint enrollment is described as enrollment, not independent proof of software
installation. Recent scan assessments may contribute detection-signal summaries;
they are not malicious-execution proof. The feed is bounded recent activity, not
a durable alert-delivery guarantee. Tenant Admin sees own-company events; Platform
Admin sees labeled company activity. Account details are Admin-only. Read position
and preferences are per user and never shared between customer accounts.

## Blocklist and integrations

Blocklist classifies tenant IOC records that participate in the existing matching
pipeline. It flags matching inventory evidence; no network/endpoint blocking is
claimed. Admin/Analyst manage entries; Viewer reads. Removing blocklist membership
keeps the underlying IOC record. Tenant boundaries and normalized indicator
validation apply on every operation.

Custom API setup accepts platform name and API key. Keys are encrypted with the
backend master key, bound to tenant and integration ID, and never returned or
logged. Unknown platforms are labeled credentials saved / adapter unavailable;
name and key alone cannot imply a functioning provider connector. VirusTotal uses
its existing implemented adapter, manual connection test, hash-only requests,
cache/quota controls, and separate encrypted settings. No arbitrary URL proxy or
automatic provider request is introduced.

## Verification required

Test Platform Admin, Tenant Admin, Analyst, Viewer, inactive organizations, forged
headers, stale revisions, cross-tenant writes, switching during in-flight work,
and credential redaction. Verify real activity timestamps, empty/error/retry/read
notification states, profile/logout, responsive navigation, footer, and manual
GUI commands. Real keys and local test state stay outside source control.

## Setup and permissions

Run from the repository root with the existing Python environment and backend
database/authentication configuration. Keep secrets in the operator environment
or ignored files; do not put keys or JWTs in Git or paste them into chat.

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard
python -m alembic -c backend/alembic.ini upgrade head
$env:PYTHONPATH = "$PWD\backend"
python -m persistguard.provision_platform_admin --user-id <existing-admin-user-uuid>
```

Replace the final placeholder with the existing local Admin account ID. The
operator command records the grant in the database and audit trail; it can be
reversed with `--revoke`. All existing accounts default to Tenant Admin/Analyst/
Viewer without a platform grant. Restart the backend after migration, then build
the dashboard using its configured API URL. Deploy backend authorization before
exposing the tenant selector; an old backend must not accept new scoped requests.

Customer identity/account provisioning still uses the existing authenticated
issuer/subject-to-local-user mapping. Creating a tenant does not create customer
passwords, identity-provider accounts, or a deployment package. A customer Admin
is an ordinary `admin` local user linked to that company's organization with
`platform_admin=false`. There is no dashboard privilege-escalation endpoint.

| Capability | Platform Admin | Tenant Admin | Analyst | Viewer |
| --- | --- | --- | --- | --- |
| Company CRUD / platform overview | All authorized companies | Own-company details | Own-company details | Own-company details |
| Select/filter another tenant | Yes | No | No | No |
| Configure API credentials | Selected tenant | Own tenant | Read metadata | Read metadata |
| Blocklist membership | Selected tenant | Own tenant | Own tenant | Read only |
| Profile, preferences, notification read state | Self only | Self only | Self only | Self only |

Read position for a Platform Admin covers that user's platform activity feed.
The feed shows bounded current records; deleting an empty test company removes
its creation entry from the recent feed, while its CRUD audit records remain.
Detection signals use current assessment settings and are labeled signals, not
an immutable history of alert delivery. Alert execution/containment is outside
this increment. Suspending a company stops new operational authentication; an
already-running read-only collection is not remotely terminated by archiving.

## Manual browser test

Start this synthetic environment in **your own host PowerShell**, then operate
the normal browser yourself. Stop any previous manual server with Ctrl+C first.
This launcher uses ports 3425/3426, separate from the live VM lab at 3446.

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Expected: `MANUAL GUI TEST READY`; leave that terminal open. Open
[the test dashboard](http://127.0.0.1:3426/#api-integration). In **API Integration**,
connect using `dashboard-platform-deadbeef`. These fixture strings cannot log in
to the real backend.

1. **Tenant:** create `Example Customer`, edit its name, archive, restore, and
   delete it while empty. Expect revision/conflict feedback for stale changes or
   tenants with retained records. The operator tenant cannot be archived/deleted.
2. **Endpoints:** choose **All tenants** and **Second company**. Expect company
   names/IDs on endpoint rows. Use the top tenant selector to change the entire
   operational context; forms, dialogs, filters, and old requests clear. Deleting
   a currently selected empty company returns the session to its home company.
3. **Dashboard / Notifications:** expect tenant counts, recently enrolled endpoints,
   and company-labeled activity. Open the bell with Enter, mark recent activity
   read, and close with Escape; focus returns to the bell.
4. **Blocklist:** add `blocked.example.test` as a Domain. Expect normalized IOC
   membership. Remove it; the ordinary IOC record is retained. This does not block
   endpoint traffic or execute a response action.
5. **API Integration:** add `Example Platform` with `fixture-custom-api-key`.
   Expect **Credentials saved · Adapter unavailable**. Edit the name with the key
   field blank to retain it; the saved key is never returned. For **VirusTotal**,
   use only `fixture-virustotal-key`; its implemented settings/test/report controls
   remain available. The fixture makes no provider requests.
6. **User menu:** open Profile/Settings, change your display name, activity timezone,
   and badge preference. Save, inspect Notifications, then Log out. Expect the
   preview workspace and cleared browser session. Reloading also requires reconnecting.
7. Reconnect with `dashboard-admin-deadbeef`, `dashboard-analyst-deadbeef`, and
   `dashboard-viewer-deadbeef`. Expect a disabled company selector and no company
   CRUD. Viewer has no Blocklist mutation controls. Analyst/Viewer cannot configure
   custom API keys. Own profile/preferences remain editable in every role.

## Verification record — 2026-11-28

- All **69 backend tests** passed against a migrated disposable PostgreSQL database.
  Migration 0021 downgrade/upgrade roundtrip and Alembic schema check passed there.
- All **74 browser tests** passed. The final company-name/ID layout and selected-
  company deletion refinement also passed **13 focused management/footer checks**.
  TypeScript checking and production builds passed.
- Tests cover database-backed grants, forged tenant headers, inactive companies,
  cross-company reads/writes, revision conflicts, secret validation redaction,
  encrypted tenant/record binding, notification/profile ownership, and an old
  in-flight browser response during a company switch. Desktop/narrow layouts,
  keyboard popovers, permission controls, and the fixed footer were verified.
- The existing local VM lab was migrated to 0021 with its original CA, TLS keys,
  enrolled endpoint, database, integration encryption key, and configured VirusTotal
  key preserved. Only its existing pilot Admin received the local Platform grant.
  Tenant Admin, Analyst, and Viewer remained without the grant.
- Live browser checks passed in all four account types. A newly created empty
  smoke-test company was edited, archived, restored, and deleted; original customer
  records were retained. Existing inventory still shows **350 executable hashes**
  and **0 scored findings**; cached VirusTotal reports remain readable across the
  permitted roles. These report checks made **0 API writes** and no provider lookup.

Live lab launchers, JWTs, signing keys, trust backup, screenshots, and database
state remain in ignored `.venv` storage. The lab certificates and JWTs are
temporary; this validation is not a production rollout or durable user-login flow.
