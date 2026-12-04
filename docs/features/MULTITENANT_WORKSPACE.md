# Multi-tenant administrator workspace and account hierarchy

The approved PersistGuard authorization hierarchy is explicit and non-interchangeable:

| Principal | Scope | May manage | Must never manage |
|---|---|---|---|
| **Platform Super Admin** (`role=admin`, `platform_admin=true`) | Entire platform | All tenants/companies, Tenant Admin accounts, Analyst accounts, Viewer accounts, and platform-wide settings/operations | The platform grant is never assignable through tenant/customer APIs or a user-editable profile |
| **Tenant Admin** (`role=admin`, `platform_admin=false`) | Exactly one assigned tenant | That tenant's Analyst and Viewer accounts, tenant configuration and permitted tenant operations | Other tenants, other Tenant Admins, Platform Super Admin accounts, global settings, platform-wide data |
| **Analyst** (`role=analyst`) | Exactly one assigned tenant | Analyst-authorized investigation and operational actions in that tenant | Account administration, other tenants, platform administration |
| **Viewer** (`role=viewer`) | Exactly one assigned tenant | Read-only permitted views in that tenant | Mutations, account administration, other tenants, platform administration |

`role=admin` alone means **Tenant Admin**. Only the additional database-backed `platform_admin=true` grant makes an account the Platform Super Admin. Never infer platform authority from username, email, account creation order, JWT claims, a selected tenant, or frontend visibility.

## Bootstrap and account lifecycle

- The deployment owner is designated out-of-band during controlled bootstrap. The initial owner account must first exist as a linked `admin` account, then an authorized local operator grants `platform_admin=true` using `backend/persistguard/provision_platform_admin.py`. There is no first-user-wins auto-promotion and no public API for granting the platform privilege.
- A missing owner account must be recovered from the authoritative database/backup and identity binding before creating a replacement. A synthetic fixture account or a Stage B test analyst is never a substitute for the owner's account.
- As of 2026-12-02, the inspected Stage B candidate contains only `stageb-analyst` (`platform_admin=false`); the Stage C restore is synthetic-only. Neither is an authoritative source for the original Platform Super Admin identity. Do not promote this analyst or the fixture `candidate-platform-admin` account to recover the owner's access.
- Platform Super Admin creates tenants and provisions Tenant Admin accounts for each tenant. Platform Super Admin can also manage Analyst/Viewer accounts across tenants.
- Tenant Admin can list, create, and update only Analyst/Viewer accounts whose `organization_id` equals the Tenant Admin's authenticated operational tenant. A caller-supplied tenant ID is never trusted as authorization.
- Account creation requires a unique username, tenant-bound immutable identity issuer/subject, and a password stored only in the protected encrypted browser credential store. Passwords are never returned in API responses, audit records, or logs.
- Every account has a database-backed `is_active` flag (existing accounts default to active) and `auth_changed_at` timestamp. Deactivation blocks login and every subsequent authenticated request; role changes also invalidate previously issued identities. Re-activation does not revive old bearer tokens or browser sessions: the principal must authenticate again with a fresh identity issued after `auth_changed_at`.
- User profile/role/status changes are revision-guarded and audited. Users cannot deactivate themselves. Platform Super Admin accounts and platform grants are protected from the customer account API; recovery/grant changes remain operator-controlled.
- Deactivation preserves the user row, identity binding, audit trail, and historical evidence. Hard deletion is intentionally not exposed; never delete accounts or cascade historical evidence as a workaround.

## Data and access decisions

- Migration 0021 adds the platform grant, tenant/profile revisions, profile/activity preferences, notification read position, IOC blocklist membership, and encrypted custom integration records. Existing tenant foreign keys remain unchanged.
- Every authenticated request resolves the local account first. An optional `X-PersistGuard-Tenant` selection is honored only for an active Platform Super Admin. Both reads and writes use that verified effective tenant; a customer cannot forge a tenant header to gain access. An inactive home organization cannot use a platform grant. Operational reads/writes require an active selected company.
- Frontend sessions use memory-only opaque handles bound to an immutable bearer and selected tenant. Tenant switches revoke/abort the old handle and remount the workspace, clearing old data, forms, and dialogs. A late callback cannot use the newly selected company with the previous operation's credentials/context.
- Platform Super Admin can create/read/update companies. Archiving suspends agent and operational access and preserves evidence. Hard deletion is limited to empty tenants; foreign-key dependencies produce a conflict. Organizations hosting Platform Super Admin accounts cannot be archived/deleted through the dashboard. Mutations are revision guarded and audited.
- Tenant selector changes the operational company only for Platform Super Admin. The Platform dashboard is explicitly labeled as a platform-wide overview; tenant/customer dashboards are limited to their own company. Endpoint filtering can show all or one company only for Platform Super Admin, with tenant names on every row.
- Profile/settings edits are self-only and cannot change role/platform access. Log out clears this browser session and in-flight work; it does not claim to revoke an external identity-provider session or already-issued JWTs.

## Account-management API contract

- `GET /api/managed-users`: Platform Super Admin receives the platform account inventory; Tenant Admin receives only Analyst/Viewer accounts in the authenticated tenant. The existing `GET /api/users` authentication/identity endpoint remains unchanged.
- `POST /api/managed-users`: Platform Super Admin may provision Tenant Admin, Analyst, or Viewer in an active tenant. Tenant Admin may provision Analyst/Viewer only in the authenticated tenant.
- `PATCH /api/managed-users/{user_id}`: Platform Super Admin may update non-platform accounts across tenants. Tenant Admin may update only Analyst/Viewer in the authenticated tenant. Role and `is_active` changes use the same scope restrictions and increment `profile_revision`.
- All operations are server-authorized, revision-guarded where applicable, audited, and use no-store responses. Platform grants and identity bindings remain operator-controlled. Migration `0027_user_account_lifecycle` adds the active flag and authentication-change timestamp; readiness requires this schema head.
- Integration verification against the isolated PostgreSQL regression database is required before this workflow is considered accepted. Do not infer live account availability from fixture tests.

## Notifications and activity

Use actual organization/account/endpoint timestamps and scan records.
Endpoint enrollment is described as enrollment, not independent proof of software
installation. Recent scan assessments may contribute detection-signal summaries;
they are not malicious-execution proof. The feed is bounded recent activity, not
a durable alert-delivery guarantee. Tenant Admin sees own-company events; Platform
Super Admin sees labeled company activity. Account details are limited to authorized
administrators. Read position
and preferences are per user and never shared between customer accounts.

## Blocklist and integrations

Blocklist classifies tenant IOC records that participate in the existing matching
pipeline. It flags matching inventory evidence; no network/endpoint blocking is
claimed. Tenant Admin, Platform Super Admin, and Analyst manage entries; Viewer reads. Removing blocklist membership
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

Test Platform Super Admin, Tenant Admin, Analyst, Viewer, inactive organizations, forged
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

Replace the final placeholder with the existing identity-linked `role=admin` account ID. The
operator command records the grant in the database and audit trail; it can be
reversed with `--revoke`. All existing accounts default to Tenant Admin/Analyst/
Viewer without a platform grant. Restart the backend after migration, then build
the dashboard using its configured API URL. Deploy backend authorization before
exposing the tenant selector; an old backend must not accept new scoped requests.

Customer identity/account provisioning still uses the existing authenticated
issuer/subject-to-local-user mapping. Creating a tenant does not create customer
passwords, identity-provider accounts, or a deployment package. A Tenant Admin
is an ordinary `admin` local user linked to that company's organization with
`platform_admin=false`. There is no dashboard privilege-escalation endpoint.

| Capability | Platform Super Admin | Tenant Admin | Analyst | Viewer |
| --- | --- | --- | --- | --- |
| Company CRUD / platform overview | All authorized companies | Own-company details | Own-company details | Own-company details |
| Select/filter another tenant | Yes | No | No | No |
| Configure API credentials | Selected tenant | Own tenant | Read metadata | Read metadata |
| Blocklist membership | Selected tenant | Own tenant | Own tenant | Read only |
| Profile, preferences, notification read state | Self only | Self only | Self only | Self only |

Read position for a Platform Super Admin covers that user's platform activity feed.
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


## Tenant directory and Users navigation — 2026-12-03

- Tenant directory rows display Tenant Name, Tenant ID, Category, Agent Capacity, Expiration Date, Status, and Date Creation as separate fields.
- Tenant names and generated Tenant IDs open an accessible details dialog with the full tenant profile, including Date Creation. Group viewing and tenant editing remain permission-gated.
- User account administration is a dedicated Users sidebar destination for Platform Super Admins and Tenant Admins. Analysts and Viewers do not receive the Users navigation item or access to the account-administration view. Existing API authorization remains authoritative.
- API Integrations navigation and its settings page are limited to active Tenant Admins and Platform Super Admins. Analyst and Viewer roles do not see the navigation item; direct hash navigation renders Access denied. Existing read-only metadata and cached reputation APIs remain available only as specified by the architecture role matrix.

## Tenant creation confirmation — 2026-12-04

- After a successful tenant create, the create dialog closes and the details dialog immediately displays the API-returned Tenant ID and Date Creation. These values are server-generated and are never fabricated by the browser.
