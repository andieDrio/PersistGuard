# Windows VM and VirusTotal live validation — 2026-11-28

Status: fresh VM enrollment, approval, heartbeat, full inventory, and real
VirusTotal hash lookup/cache/access checks completed. The operator acknowledged
completion after the guest hash-comparison instructions; its raw terminal output
was not separately retained. The unscored-inventory GUI gap is now closed by
the Executable hashes browser, with automated live UI checks for all roles.
The operator confirmed the new VM is running and signed in, and will operate
guest PowerShell and the browser. The previous VM enrollment is not reused.

## Prepared host assets

- Fresh ignored lab directory: `.venv/virustotal-vm-20261128`.
- New agent version: `v0.1.0-vtvm.20261128`, unsigned test binary from the current
  development worktree, not a production release.
- Agent SHA-256:
  `d7d06fbcb05c8b2748fb71cbbf7ebfd8b947a6d28d7a94397e31afb823024cea`.
- Gateway SHA-256:
  `ed87ad69fc6e6f8533f5447ad809381cf5aaf1c366a714502f642a0e30c4a32c`.
- Agent and gateway Go tests passed. Agent native fixture/loopback tests needed
  execution outside the restricted sandbox. These results do not validate the
  new VM or database-dependent gateway acceptance.
- Host scripts parsed/compiled successfully and started a dedicated test
  database on loopback port 25489, migration 0020, fresh tenant/auth/CA state,
  permission-restricted encrypted connector storage, and guest-IP-scoped TLS
  forwarding scoped to the confirmed guest `192.168.134.148`.
- An isolated dashboard copy is running on port 3446, with the lab CA trusted
  explicitly by Node. Existing manual fixture servers are not replaced.

The host VMware VMnet8 address is `192.168.134.1`. The operator's VM screenshot
confirmed Ethernet0 `192.168.134.148` (NAT) and Ethernet1 `192.168.124.129`;
this run uses Ethernet0. Guest
keys and enrollment state are created inside the VM; no private guest key is
copied to the host. The package contains no invitation or VirusTotal key.

## Host readiness and fresh package

At 09:36 SGT, 2026-11-28, the fresh stack started with TLS API 8054, mTLS
gateway 8454, guest-IP-scoped package endpoint 8084, and loopback dashboard 3446.
API health, dashboard HTML, and the dashboard's TLS-verified proxy returned HTTP
200. The tenant's connector status reported encrypted secret storage ready and
VirusTotal unconfigured. No actual VirusTotal request was made.

Fresh package SHA-256:
`c1e28eb2b9c15bdffbfbc546be23c328269720f0419c1d8a8d7d6d32c6ae91ad`.
Package size: 6,509,539 bytes. It contains the new unsigned test agent, helper,
public CA certificate, public lab configuration, and checksums. The invitation
is stored separately in permission-restricted host state and is single-use with
a 15-minute validity window. The operator copies it locally to the VM prompt;
it must not be pasted into chat. The operator downloaded and verified this package
and completed enrollment, as confirmed by their screenshot and the live API.

## Enrollment and approval evidence

At 09:39 SGT the operator's guest terminal returned a pending endpoint after
the pinned-checksum download and enrollment. The host independently confirmed
the exact pending endpoint before issuing its client certificate at 09:41 SGT.

- Endpoint: `5aab68d8-6303-40af-b903-ec042d588a7d`.
- Organization: `c957fdb4-dff2-4cf6-a9e5-2d619ecebd5d` (isolated test tenant).
- Reported hostname: `DESKTOP-ITDE5J2`; guest account MAT, displayed FLARE-VM prompt.
- Approval timestamp: `2026-11-28T01:41:27.320905+00:00`.
- The certificate is prepared for the guest helper's download step. Successful
  identity and heartbeat were subsequently confirmed by the guest Watch output
  and the live scan-target API, which reported `connected=true`.

## Live scan and hash-boundary evidence

The operator ran Watch and provided its successful identity/heartbeat screenshot.
The host verified recent authenticated gateway activity and queued one read-only
full scan. It completed without changing endpoint persistence configuration.

Scan ID: `f9908424-ad51-4c94-817f-90e0517ffaee`.

| Collector | Status | Entries | Artifacts with executable hashes | Scored findings |
| --- | --- | --- | --- | --- |
| Registry | Collected | 7 | 6 | 0 |
| Windows Services | Collected | 269 | 269 | 0 |
| Scheduled Tasks | Collected | 165 | 75 | 0 |
| Startup Folders | Collected | 0 | 0 | 0 |

Every reported coverage scope was Collected. The result and assessment both
contained exactly the four requested collectors and the enrolled endpoint ID.
The reported native System32 `svchost.exe` hash was selected from services
artifact index 0 for guest-side comparison:
`b0b36bff7ae4057f687d839cd4b3d81159ab646f1ee1b22106a927e93decbb61`.
This is collected telemetry. The operator replied "Okay na" after the prescribed
guest `Get-FileHash` comparison and live connection setup. The guest comparison
is operator-confirmed in context; no separate raw hash-output screenshot was
retained. The live connection and provider result were independently verified by
the host API. Initial reputation cache status was `not_cached`.

Live checks against this actual scan/hash returned Admin/Analyst/Viewer cache
reads HTTP 200, denied Viewer lookup HTTP 403, and other-tenant cache read HTTP
404. Replaying the consumed enrollment invitation with another valid CSR was
rejected HTTP 401. No provider lookup was made by these checks.

Initially observed UI limit: Findings and source-scan finding cards display scored
assessments only. This scan has zero scored findings, so its collected hashes
cannot currently be opened using a VirusTotal button in those views. Do not
invent scores or modify persistence to make a button appear. The authorized
hash-reference API can still validate this collected hash. A future inventory
hash browser was added and verified below to close this GUI gap.

## Real VirusTotal result and cache verification

The host confirmed the live integration was configured/enabled, secret storage
ready, and connection status `connected` (09:55:22 SGT). At 09:56:44 SGT on
2026-11-28, one explicit Admin hash-reference request retrieved a real report for
the selected collected hash. No file was uploaded to VirusTotal.

| Provider field | Value |
| --- | --- |
| Lookup status | Found |
| Malicious | 0 |
| Suspicious | 0 |
| Undetected | 69 |
| Harmless | 0 |
| Type unsupported | 4 |
| Failure / timeout / confirmed-timeout | 0 / 0 / 0 |
| Community reputation | 1 |
| Provider analysis timestamp (Unix seconds) | 1795816565 |
| Cache checked | 2026-11-28 09:56:44.838417 SGT |
| Cache expires | 2026-11-29 09:56:44.838417 SGT |

The repeat Admin POST returned identical report/check timestamps without changing
the outbound lookup-request audit count or shared quota reservation. Exactly one
new `virustotal.lookup.requested` event was observed for this lookup. The fresh
cache TTL was 24 hours. Analyst and Viewer read the identical cached report
(HTTP 200); Viewer lookup was denied (403), and another tenant's read was denied
(404). Audits included lookup requested (202), lookup success (200), provider
connection success (200), and denied Viewer writes (403), without secret fields.

These are external reputation counts, not proof that a file is safe or that the
endpoint executed it. The real backend lookup, cache, and access-control path is
verified. Displaying this unscored artifact's report in the GUI is also verified
in the subsequent inventory-browser checks below.

## Inventory hash browser verification

The new Executable hashes view uses the existing assessment and cache endpoints;
no migration or score changes were needed. It lists Collected/Partial artifacts
with valid reported hashes, provides artifact/source/hash search, source filters,
and ten-artifact pages. Missing/invalid hashes and unavailable collectors do not
produce actions. Empty Findings links to the browser. Report dialogs restore
keyboard focus and are rendered outside compact artifact-card styles.

Typecheck, production build, and all 64 browser tests passed, including five new
inventory tests for all roles, zero-score report access, exact artifact/hash
references, no automatic lookup, filters/pagination, malformed values, and empty
legacy/unresolved inventory. Desktop/mobile screenshots were visually reviewed.

The final UI build is active on `http://127.0.0.1:3446`. Isolated headless sessions
for Admin, Analyst, and Viewer verified this real saved scan shows **Findings 0**
and **Executable hashes 350**. Filtering Services and the collected hash opened
the actual cached report from artifact index 0 for every role. Admin/Analyst had
a manual lookup button; Viewer did not. Each UI run made zero API writes and
used the existing cache. Desktop/mobile layout, readable report text, Escape,
and focus return were checked. These are automated live GUI checks; operator
manual review of the newly added view remains the next handoff.

The active local build directory is
`.venv/virustotal-vm-20261128/dashboard-inventory-final`; its launcher is
`Start-Dashboard-Inventory-Final.ps1` alongside it. The dashboard supervisor PID
file points to that launcher. The original backend/gateway/database and VM
watcher continue running. Reload the browser and reconnect its access-token
session to load the new UI; no provider key re-entry is required.

## Resume on this host

The user requested a local commit so they can push to GitHub themselves.
The existing lab runs independently in hidden host processes. Its credentials,
database files, binaries, logs, and dashboard build are ignored under `.venv/`
and must remain outside Git. These local assets do not transfer with a clone.
Supervisor PID files and readiness summaries are in
`.venv/virustotal-vm-20261128/`; never print or paste its secret-state files.

The watcher is running. If it stops, restart it in the **VM's** PowerShell terminal:

```powershell
Set-Location (Join-Path $env:LOCALAPPDATA 'PersistGuard-VT-VM-20261128')
.\Test-VM.ps1 -Step Watch
```

Expected: the helper downloads the issued public certificate, verifies the
enrolled endpoint/organization identity, sends an authenticated heartbeat, and
prints that it is watching for read-only inventory scans. Leave that terminal
open. Connected status and the first full scan are already verified above.
No persistence settings should be changed.

The guest hash comparison provided to the operator was run in a second VM
PowerShell terminal, leaving the watcher open (operator-confirmed in context):

```powershell
$vtExecutable = Join-Path $env:windir 'System32\svchost.exe'
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $vtExecutable = Join-Path $env:windir 'Sysnative\svchost.exe'
}
$vtActualHash = (Get-FileHash -LiteralPath $vtExecutable -Algorithm SHA256).Hash.ToLowerInvariant()
$vtActualHash -eq 'b0b36bff7ae4057f687d839cd4b3d81159ab646f1ee1b22106a927e93decbb61'
```

Expected: `True`. A mismatch must be investigated before interpreting any
reputation lookup. Live provider setup, the hash-reference lookup, and cache
reuse are completed above. No provider key should be sent in chat.

The live host dashboard is `http://127.0.0.1:3446` (the synthetic dashboard is on
3426). To connect as the test Admin, copy the live access token locally in
**host** PowerShell, then paste it directly in sidebar API Integration:

```powershell
Get-Content 'C:\Users\APM\Desktop\PersistGuard\.venv\virustotal-vm-20261128\state\mat-pilot-admin.jwt' -Raw | Set-Clipboard
```

Do not copy another command between copying and pasting that access token. It is
different from the consumed enrollment invitation and from the VirusTotal key.
Only enter a real provider key in the live integration form. The operator has
configured one in this lab; keep it out of logs, source control, and chat.
Dashboard tokens expire after 24 hours;
refresh expired authentication using the protected lab signing state. If the
host restarts or lab services stop, inspect and recover the existing lab first;
the fresh-start script refuses to overwrite existing trust/enrollment state.

## VM address confirmation (completed)

In PowerShell **inside the new VM**:

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    Select-Object InterfaceAlias,IPAddress
```

The resulting VM addresses are recorded above. Do not reuse the
November 22 package, invitation, certificate, or device-state directory.

## Remaining acceptance evidence

1. Completed: start the fresh control plane and verify health, migration, and
   secret storage. Guest download and enrollment connectivity also succeeded.
2. Completed: pinned ZIP delivery, fresh enrollment, certificate approval,
   guest mTLS identity, and authenticated heartbeat.
3. Completed: full read-only inventory and hash selection; guest comparison
   operator-confirmed after instructions, without separately retained output.
4. Completed: real provider connection, collected-hash lookup, and cache reuse.
5. Completed: actual cached-report reads, denied Viewer writes, other-tenant
   isolation, and sanitized audit outcomes. Live not-found/quota/error cases
   were not deliberately induced; automated coverage remains separate evidence.
6. Completed: sanitized evidence and the unscored inventory browser are recorded
   above. Remaining handoff: operator manual review of the new view. Live
   reputation alone is not detection-effectiveness or execution evidence.

See [Windows integration testing](WINDOWS_AGENT_INTEGRATION_TESTING.md) and
[VirusTotal configuration](../features/VIRUSTOTAL_INTEGRATION.md) for the normal entry points.
