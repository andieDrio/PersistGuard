# Windows VM and VirusTotal live validation — 2026-11-28

Status: fresh host stack verified; VM enrollment and certificate approval completed.
VM mTLS identity/heartbeat, inventory scans, and live provider requests remain pending.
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
  identity and heartbeat have not yet been claimed.

## Resume on this host

The user requested a local commit so they can push to GitHub themselves.
The existing lab runs independently in hidden host processes. Its credentials,
database files, binaries, logs, and dashboard build are ignored under `.venv/`
and must remain outside Git. These local assets do not transfer with a clone.
Supervisor PID files and readiness summaries are in
`.venv/virustotal-vm-20261128/`; never print or paste its secret-state files.

Next, in the **VM's** PowerShell terminal:

```powershell
Set-Location (Join-Path $env:LOCALAPPDATA 'PersistGuard-VT-VM-20261128')
.\Test-VM.ps1 -Step Watch
```

Expected: the helper downloads the issued public certificate, verifies the
enrolled endpoint/organization identity, sends an authenticated heartbeat, and
prints that it is watching for read-only inventory scans. Leave that terminal
open. The host can then verify Connected status and queue a full scan using the
normal authenticated scan API. No persistence settings should be changed.

The live host dashboard is `http://127.0.0.1:3446` (the synthetic dashboard is on
3426). To connect as the test Admin, copy the live access token locally in
**host** PowerShell, then paste it directly in sidebar API Integration:

```powershell
Get-Content 'C:\Users\APM\Desktop\PersistGuard\.venv\virustotal-vm-20261128\state\mat-pilot-admin.jwt' -Raw | Set-Clipboard
```

Do not copy another command between copying and pasting that access token. It is
different from the consumed enrollment invitation and from the VirusTotal key.
Only enter a real provider key in the live integration form. No provider key is
currently configured in this lab. Dashboard tokens expire after 24 hours;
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
2. Completed: pinned ZIP delivery, fresh enrollment, and certificate approval.
   Remaining: verify guest mTLS identity and heartbeat using the Watch step.
3. Run read-only inventory. Choose a reported local executable hash and compare
   it with `Get-FileHash` on that same VM. Do not modify persistence settings or
   fabricate detection scores to force a finding. A clean scan can have no
   scored findings; record any resulting dashboard workflow limitation.
4. Configure the real provider key only in the live API Integration page. Verify
   authenticated provider access and one collected-hash lookup, then cache reuse.
5. Check Viewer cached access and denied writes, other-tenant isolation, and
   sanitized audit outcomes. Record not-found/quota/provider errors honestly.
6. Record sanitized scan IDs, role outcomes, timestamps, hash-match result, and
   reputation provenance. No raw inventories, keys, tokens, or private material
   belong in this record. Live reputation alone is not detection-effectiveness
   or malicious-execution evidence.

See [Windows integration testing](WINDOWS_AGENT_INTEGRATION_TESTING.md) and
[VirusTotal configuration](VIRUSTOTAL_INTEGRATION.md) for the normal entry points.
