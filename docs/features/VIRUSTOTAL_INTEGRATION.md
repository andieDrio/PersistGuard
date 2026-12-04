# VirusTotal hash reputation integration

This connector looks up collected executable SHA-256 hashes on explicit request.
Admin manages the tenant key; Admin/Analyst requests lookups; Viewer reads cached
results. A file report is external context, not execution evidence, a safety
verdict, or an automatic score adjustment. Existing case snapshots stay unchanged.

## Backend setup

Install the current backend requirements and apply migration
`0020_virustotal_connector` using the existing README setup entry points:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\backend
python -m pip install -r requirements.txt
python -m alembic upgrade head
python -m alembic check
```

Configure a persistent Fernet master key file under the backend service identity.
For a local backend running as your current Windows account, create a private
directory outside the repository. The following refuses to overwrite an existing
key file; keep the same file across restarts and database backups.

```powershell
$vtKeyDirectory = Join-Path $env:LOCALAPPDATA 'PersistGuard\backend-secrets'
New-Item -ItemType Directory -Path $vtKeyDirectory -Force | Out-Null
$vtAccount = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $vtKeyDirectory /inheritance:r /grant:r ('{0}:(OI)(CI)F' -f $vtAccount)
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the secret directory' }
$env:PERSISTGUARD_INTEGRATION_KEY_FILE = Join-Path $vtKeyDirectory 'integration-master.key'
if (!(Test-Path -LiteralPath $env:PERSISTGUARD_INTEGRATION_KEY_FILE)) {
    python -c "import os; from cryptography.fernet import Fernet; f = open(os.environ['PERSISTGUARD_INTEGRATION_KEY_FILE'], 'xb'); f.write(Fernet.generate_key()); f.close()"
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the integration master key' }
}
python -m uvicorn persistguard.api:app
```

Keep the existing database/authentication variables in that same backend process.
For a service deployment, grant the service account access instead and persist
the file-path environment variable in its service configuration. The master key
is separate from the VirusTotal API key. Back it up securely with the database;
replacing it makes saved connector credentials unreadable. Master-key rotation
with re-encryption is not implemented. Never commit either key or send it in chat.

In the dashboard sidebar, open **API Integration**, connect the PersistGuard
session as Admin, then enter the provider key in **VirusTotal API key**, enable
manual lookups, and select **Save VirusTotal settings**. Saving makes no provider
request. **Test connection** makes a metadata GET for the SHA-256 of an empty
file; a report or authenticated not-found response verifies API access. Configured
and Enabled are settings; **Verified** is the last explicit connection check.
Removing the key disables future requests and retains cached context.

Use the appropriate provider license. The [VirusTotal public API](https://docs.virustotal.com/docs/difference-public-private)
has non-commercial restrictions and a four-requests-per-minute limit. This
implementation spaces requests by at least 16 seconds per saved credential
across workers/tenants sharing that key, including connection tests. Requests
made outside PersistGuard can still consume the provider quota. Provider 429
responses establish a shared cooldown of 60–3600 seconds.
After Test connection, wait at least 16 seconds before a live lookup. A cooldown
message includes the remaining wait; cached reads do not consume this quota.

## Lookup workflow and limits

1. Open **Scan history**, select a result, and choose **Executable hashes** in
   Scan details. This lists reported hashes even when Findings is zero. Search
   by artifact/source/hash, filter by source, and page through matching artifacts.
   Source-scan views expose the same browser. Select **VirusTotal report** on an
   artifact. Existing scored findings retain their report action too.
   Only Collected/Partial collector artifacts with valid reported executable
   SHA-256 values qualify. Shortcut-file hashes are never target hashes.
2. Opening the dialog reads the tenant cache only. Select **Look up hash** to
   request metadata from VirusTotal as Admin/Analyst. Fresh cache is reused.
3. Review engine counts, provider analysis time, community reputation, and cache
   check/expiry timestamps in SGT. Viewer has no request button.

Found reports cache for 24 hours; not-found results for one hour. Not found does
not mean safe. Expired cache remains readable with a stale label; a manual lookup
refreshes it. Upstream authentication, timeout, malformed-response, and quota
errors preserve the previous cache. Refresh settings after a revision conflict.

The backend verifies tenant ownership, collector scope, artifact index, and the
stored hash before reading cache or contacting the fixed
[file metadata endpoint](https://docs.virustotal.com/reference/file-info).
It validates TLS, disables redirects/environment proxies, limits response size,
uses bounded timeouts, and retains only approved counters/timestamps/reputation.
It never uploads, rescans, downloads, executes, or resolves files. A provider GUI
link opens VirusTotal only when the user follows it. Network/environment shortcut
targets with no collected executable hash do not qualify. Changing connector
configuration while a request is running prevents its result being saved under
the new revision. Quota reservations and outcomes are audited without secrets.

## Manual GUI test with synthetic data

If an older manual launcher is running, stop it in its own terminal with Ctrl+C.
Restarting resets synthetic cases and connector state.

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual:network
```

Wait for **MANUAL GUI TEST READY**, then open `http://127.0.0.1:3426` in your own
browser. These tests never contact VirusTotal. Use **only** the fake provider key
`fixture-virustotal-key`; the fixture rejects real keys.

1. Open API Integration; connect with `dashboard-admin-deadbeef`.
2. Enter the fake key, check Enable manual VirusTotal lookups, save, and test.
   Expected: Enabled, key input cleared, and Connection check: Verified.
3. Open Findings → Fixture service finding → VirusTotal report → Look up hash.
   Expected: full collected hash, cached synthetic report, malicious 2, suspicious
   1, harmless 10, undetected 50, provenance and SGT times. The network shortcut
   finding has no VirusTotal button.
4. Disconnect via API Integration and reconnect with `dashboard-viewer-deadbeef`.
   Expected: settings are read-only; the report remains readable; no Look up hash
   button. `dashboard-analyst-deadbeef` can request lookups but cannot configure.
5. As Admin, Remove VirusTotal key and accept confirmation. Expected: Not
   configured; cached reports remain readable; new lookups are disabled.

For the inventory improvement, before removing the fake key, open the service
source scan, choose **Executable hashes**, search `FixtureUnscoredService`, and
open its report. Expected: 0 points, full SHA-256, source/index provenance, and
the same cached-report permissions. This entry does not add a scored finding.

Keep the launcher terminal open while testing; Ctrl+C stops both servers.
For automated GUI verification, from the same dashboard directory:

```powershell
npm run typecheck
npm run test:e2e -- tests/virustotal.spec.ts --workers=1
```

The backend suite uses `PERSISTGUARD_TEST_DATABASE_URL` pointing to a disposable,
migrated PostgreSQL database. Provider transport is mocked; no paid quota or real
provider key is needed. Live VirusTotal key/entitlement validation remains a
separate administrator-operated check after deployment configuration.

## Verification record — 2026-11-28

- All 65 backend tests passed against disposable PostgreSQL, including tenant and
  role boundaries, encrypted org-bound secrets, sanitized validation/transport
  failures, fixed-host metadata transport, quota shared by matching credentials,
  cache reuse/expiry/not-found, stale preservation on failure, collected-hash
  ownership, unresolved shortcut rejection, and settings changes during requests.
- Migration 0020 upgrade, downgrade to 0019, re-upgrade, and Alembic model check
  passed on that disposable database. The database was stopped afterward.
- Typecheck and all 59 Playwright tests passed in an isolated dashboard copy.
  Admin/Analyst/Viewer connector and reputation flows, mobile layout, keyboard
  dialog dismissal, read-only controls, empty/stale/not-found/error states,
  retry, key clearing, removal, source-scan navigation, and existing dashboard
  workflows passed. Desktop settings and mobile report screenshots were reviewed.
- Synthetic provider responses were used throughout. No real provider key,
  lookup, quota consumption, live endpoint scan, or production rollout was
  validated. No user-run manual server was stopped by these checks.

The operator subsequently confirmed the synthetic GUI flow worked. Live test
host readiness, fresh VM enrollment, and certificate approval are recorded in
[the Windows/VirusTotal live validation handoff](../testing/WINDOWS_VIRUSTOTAL_LIVE_VALIDATION_2026-11-28.md).
That run subsequently verified guest heartbeat/full inventory, a real hash report,
cache reuse, and live role/tenant checks. The operator acknowledged the guest
hash-comparison step; its raw output was not separately retained. Unscored
inventory initially lacked a GUI report entry point. The new Executable hashes
view now exposes that report without changing its score; verification is recorded
in the live validation handoff.


## API Integrations navigation visibility

The API Integrations settings page is available only to active Tenant Admins and Platform Super Admins. The sidebar link is omitted for Analyst and Viewer roles, and direct hash navigation renders an Access denied state without exposing provider configuration content. The server supplies the can_manage_integrations capability through the authenticated session response. Existing read-only integration metadata and cached reputation access remain governed by the role matrix in PROJECT_ARCHITECTURE.md; this UI restriction does not grant additional API privileges.
