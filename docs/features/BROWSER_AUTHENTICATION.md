# Username/password sign-in and persistent browser sessions

Owner-approved on 2026-11-29. Sign in with a **username and password**. Email
remains account contact/recovery/communications metadata; it is not the sign-in
identifier. No external provider key is needed to read or manage PersistGuard
data. API Integration contains external providers and supported connectors only.

## Identity and session boundaries

- The operator provisions a unique, case-insensitive username for an existing
  issuer/subject-linked PostgreSQL user. Provisioning cannot create users, change
  roles, or grant Super Admin. Usernames allow 3–64 letters, digits, dots,
  underscores or hyphens. Passwords are 12–128 characters, entered privately.
- Passwords use salted scrypt (`N=32768`, `r=8`, `p=1`, 32-byte output). Credential
  records are encrypted using a separate stable Fernet key, outside Git and
  independent of external-provider encryption keys. Unknown/wrong/inactive
  credentials receive a generic failure. Submitted secrets are not echoed by
  request-validation errors, API responses, or application logs.
- Sign-in creates a random 256-bit opaque cookie. The server stores its encrypted
  identity binding under a hash of the cookie value. The cookie is HttpOnly,
  host-only, SameSite Strict, Path `/`, Secure by default, with an absolute
  eight-hour lifetime. No access token or password enters localStorage or
  sessionStorage. Refresh and API process restart retain a valid session when
  the same protected auth directory/key are used.
- Existing database identity binding, user UUID, role, organization status and
  platform grant are resolved on every request. They are not trusted from a
  cookie, browser flag, username, provider key or submitted role. Super Admin
  retains existing platform overview and verified operational tenant selection;
  customer Admin/Analyst/Viewer remain scoped as before. Tenant switches abort
  old immutable request contexts and clear old workspace state.
- Cookie-authenticated mutations require an exact configured Origin and a
  session-bound CSRF token. Existing explicitly authenticated bearer API clients
  remain supported; invalid Authorization never falls back to a cookie.
- Logout revokes the server record and clears the cookie. Other open tabs clear
  protected content through a BroadcastChannel notification. Network failures
  offer retry rather than claiming logout succeeded. Successful login rotates
  any previous browser session. Expiry, credential revocation/replacement, or an
  inactive/rebound account prevents continued access. Password replacement
  invalidates sessions for that provisioned username; account deactivation blocks
  every identity. Operator audit failure rolls a credential change back.
- Five attempts per username per five minutes and 200 attempts deployment-wide
  per five minutes are enforced in encrypted shared state. OS file locks
  coordinate local API workers; successful login clears its username counter.
  Unknown usernames use the same limits. Up to 1,000 active throttle buckets and
  10,000 live sessions bound local storage; expired sessions are pruned at login.

The UI restores `/api/auth/session` before rendering protected navigation/data.
The in-memory API request context is bound to the authenticated browser session.
Its unmount cleanup defers revocation by one task so React Strict Mode development
effect replay cannot revoke the still-mounted session; a real unmount still revokes
the context. Tenant switches revoke the previous context immediately.
Signed-out users see the sign-in screen with the locked global footer. API
Integration no longer contains a PersistGuard access-token or Connect API form.
Email reset delivery, reminders, marketing and announcements are not implemented
or sent by this change. Password recovery currently uses the operator reset flow.

## Configure the deployment

Use protected local disk for a single deployment. All API workers must share the
same auth directory and stable key. This file store is not a distributed/multi-host
identity service. Do not generate a new key on each process start, put this state
in a public/download directory, or commit it. Losing/rotating the key invalidates
the encrypted credential/session state; back up the key/state securely together.

When two PersistGuard instances share a browser hostname but use different ports,
configure a distinct `PERSISTGUARD_SESSION_COOKIE_NAME` for each instance. Browser
cookies are not isolated by port. The default is `pg_browser_session`; Stage B
Candidate uses `pg_browser_session_candidate`. This keeps the two browser sessions
independent when logging in or out of either application. Keep auth directories,
session keys, issuers, audiences and databases independently scoped as well.
MFA and a managed SSO provider are separate future work.

Example in your **backend PowerShell**, keeping the existing database/issuer
configuration. Replace the dashboard HTTPS origin and existing user UUID:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\backend
$env:PERSISTGUARD_AUTH_DIRECTORY = Join-Path $env:LOCALAPPDATA 'PersistGuard\browser-auth'
$env:PERSISTGUARD_SESSION_KEY_FILE = Join-Path $env:PERSISTGUARD_AUTH_DIRECTORY 'session.key'
$env:PERSISTGUARD_DASHBOARD_ORIGINS = 'https://persistguard.example.test'
New-Item -ItemType Directory -Path $env:PERSISTGUARD_AUTH_DIRECTORY -Force | Out-Null

# Restrict inheritance to the current backend/operator account and SYSTEM.
$authAcl = [System.Security.AccessControl.DirectorySecurity]::new()
$authAcl.SetAccessRuleProtection($true, $false)
foreach ($authPrincipal in [System.Security.Principal.WindowsIdentity]::GetCurrent().Name, 'SYSTEM') {
    $authAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $authPrincipal, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
Set-Acl -LiteralPath $env:PERSISTGUARD_AUTH_DIRECTORY -AclObject $authAcl

& 'C:\Users\APM\AppData\Local\PersistGuard\venv-compat\Scripts\python.exe' -m persistguard.provision_login --user-id <existing-user-uuid> --username myusername
```

Expected: two hidden password prompts and confirmation that roles/platform grant
are unchanged. The command creates a key only if absent. Configure the actual
backend service account's access if it differs from the operator account. Start
the API with these same environment variables. The frontend only needs its
existing backend URL; no browser token, provider key, or embedded admin secret.

For explicit local HTTP testing only, set
`PERSISTGUARD_SESSION_INSECURE_LOOPBACK=true` and an origin such as
`http://127.0.0.1:3447`. This mode refuses any configured non-loopback hostname.
Production HTTPS keeps the Secure cookie; never enable the exception there.

Reset or revoke in your own terminal:

```powershell
python -m persistguard.provision_login --user-id <existing-user-uuid> --username myusername --replace
python -m persistguard.provision_login --user-id <existing-user-uuid> --username myusername --revoke
```

The first prompts for a new password. The second disables that username's login.
Neither changes the database role or Super Admin grant. No signup/privilege-grant
HTTP endpoint is added. Existing CLI bearer tokens retain their separate lifecycle.

## Current live host and manual verification

The existing live tenant, endpoints, scans, alerts, trust and provider state are
preserved. The canonical live dashboard remains
[http://127.0.0.1:3447](http://127.0.0.1:3447). The local password helper binds a
chosen username to the existing verified pilot Super Admin account. In your own
**host PowerShell**, from the project root:

```powershell
& '.\.venv\virustotal-vm-20261128\Set-SuperAdmin-Password.ps1' -Username myusername
```

Replace `myusername` with your chosen username. Use `-Reset` only when replacing
an already configured password. Enter secrets only at its hidden prompts, not in
chat or command arguments. Local auth assets/supervisors remain ignored and do
not transfer with a clone. The host API launcher is `Start-Username-Host.ps1`;
`Start-Username-Dashboard.ps1` serves the production build in `dashboard-username`
on port 3447. Both run hidden and reuse the original lab database, trust,
enrollment and provider configuration. The owner confirmed private password
provisioning succeeded; no password was supplied through chat.

Expected manual checks:

1. Sign in with username/password. Super Admin sees server-provided tenant options
   and management controls; core data loads without adding an external API key.
2. Refresh: remain signed in. Deep links restore after authentication. Operational
   tenant selection is memory-bound and returns to the account's home tenant on
   a full page reload; select the company again when needed.
3. API Integration has only external-provider setup. Existing unknown adapters
   remain honestly labeled unavailable; saving a key alone does not ingest logs.
4. Log out: protected navigation/data disappear. Reload stays signed out. Logout
   in one tab clears another tab; stale reads must not populate a new account.
5. Analyst/Viewer get their existing permissions, never Super Admin by signing in.
6. Check keyboard navigation, desktop/mobile, 200% zoom and locked footer.

For synthetic manual testing, stop the old launcher first:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Expected: `MANUAL GUI TEST READY`; use `platform-deadbeef`, `admin-deadbeef`,
`analyst-deadbeef`, or `viewer-deadbeef`, with fixture-only password
`Fixture-signin-only-2026!`. Matching suffixes share fixture data. These synthetic
credentials cannot sign in to the real backend.

## Verification record

Current browser regression: **101/101 passed in 1.4 minutes**, including all 16
suppression cases, ten new auth cases, and six updated sign-in/integration cases.
The dedicated auth/integration browser run passed **16/16 in 16.4s**. Desktop
sign-in and mobile workspace screenshots were visually reviewed. TypeScript and
production build passed. Python compileall and pip check passed; HTTPX 0.28.1 and
HTTPX2 2.16.2 are preserved.

The final backend regression passed **149/149 in 90.922s**, including all 120
previous cases and 29 authentication/store cases. No failures or skips, targeted
ResourceWarnings, StarletteDeprecationWarnings, or connection closure errors
were detected. Compileall and pip check passed. Alembic current is
`0024_alert_suppression (head)`; Alembic check detected no new upgrade operations.
Both database URL identities are verified before every database run:
`persistguard_regression`, user `persistguard_regression`, superuser off. Testing
uses a separate database on the existing isolated cluster's port 25489; the live
VM database and operator's original port-5432 regression server are untouched.
No test assertions were skipped or loosened; existing connection-specific browser
expectations were replaced with the approved login/persistence behavior.

Live browser verification passed for four existing account bindings: Super Admin,
Analyst, Viewer and an Admin in another tenant. Each signed in through the normal
form, retained its session after refresh, preserved its server-provided platform
grant, opened external-only API Integration, and stayed signed out after logout
and reload. The Super Admin also switched to the second authorized tenant and
back, and retained the same HttpOnly session cookie across a graceful API restart.
The first restart harness attempt timed out while waiting on inherited process
pipes; correcting the private harness to observe supervisor exit allowed the
rerun to pass. All four temporary, audited test aliases were revoked afterward;
owner credentials and account grants were preserved. This was scoped lab
verification, not a production deployment or a fresh Windows VM inventory run.

No new package, PostgreSQL migration, platform grant, or sidebar entry is added.
Mail delivery, MFA, distributed session storage, production load and signed
Windows service deployment remain outside this increment.
