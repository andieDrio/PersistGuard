# MAT Windows VM end-to-end validation — 2026-11-22

This run uses a fresh isolated test tenant, disposable PostgreSQL database,
temporary issuing CA, TLS API, and mTLS gateway. It is separate from the manual
dashboard fixture API. The test binary is unsigned and versioned
`v0.1.0-vme2e.20261122`; it includes uncommitted development changes above
`f2f43a9`, so this is not a production release qualification.

The operator unlocked and signed in to the encrypted MAT VM, then ran the guest
PowerShell steps under the current Windows account. The existing registered
agent service was not replaced or reconfigured. The guest generated its own
DPAPI-protected key; no guest private key was transferred to the host.

## Verified results

- The operator downloaded the package and checked SHA-256 before execution.
  The final package hash is
  `de705f1df266c1455766c533183ae1ab717165896f07914c15d9c8741c929652`.
- Enrollment produced a pending endpoint in the fresh test tenant. The host
  approved its certificate; the guest's identity check and authenticated
  heartbeat succeeded. The API reported the endpoint connected.
- Replaying the consumed invitation with a different valid CSR returned HTTP
  401. Tokens and private keys are excluded from this record.
- All four scans completed. Result uploads and server assessments contained
  exactly the requested collectors and the enrolled VM endpoint ID.

| Scan | Job ID | Status | Collected entries |
| --- | --- | --- | --- |
| Full inventory | `21263d95-5af4-46bc-bbe0-1548874b2871` | Completed | Registry 7; Scheduled Tasks 221; Services 263; Startup Folders 0 |
| Registry only | `273e407e-2bfc-43df-a1ae-76f96e674204` | Completed | Registry 7 |
| Scheduled Tasks only | `339d3c4c-8a51-49cd-96f0-9b3714848b7b` | Completed | Scheduled Tasks 221 |
| Services only | `ee2018a0-1b78-4cea-8dce-609eae651c33` | Completed | Services 263 |

All reported collectors were `collected` with no reported issue codes. The
assessments had zero scored findings. There were no Startup Folder entries, so
this run does not validate detection effectiveness or real `.lnk` parsing on
an endpoint artifact. Existing parser fixtures remain separate evidence.

Analyst and Viewer could read the saved scan/assessment in the test tenant.
Viewer scan creation and invitation issuance returned 403. Another tenant's
Admin received 404 for the saved scan, assessment, and certificate-approval route.

The gateway PostgreSQL integration suite also passed, including duplicate-upload
receipt preservation, mismatched-scope rejection, credential failures, and
fixture revocation. These are automated fixtures; no VM network interruption
was induced to claim a live retry test.

## Manual host-browser review

Leave the VM watcher running while reviewing the results. In the **host**
browser, open [the live test dashboard](http://127.0.0.1:3446/#scan-history) and
click **Connect API**. Then, in host PowerShell, copy the dashboard token:

```powershell
Get-Content 'C:\Users\APM\Desktop\PersistGuard\.venv\vm-e2e-20261122\state\mat-pilot-admin.jwt' -Raw | Set-Clipboard
```

Return to the browser, paste into **Access token**, and connect. Do not copy
another command between copying and pasting the token. This is the dashboard
access token, not the earlier single-use enrollment invitation.

Expected: four **Completed** scans for the VM. Open full scan `#21263d95` and
select **Coverage**. Registry, Scheduled Tasks, Windows Services, and Startup
Folders should all show **Collected**. Findings can legitimately be empty.
Do not add persistence entries to make a detection appear.

## Closeout after VM reinstall

The operator reported reinstalling the VM before the remaining closeout checks.
The old disposable endpoint was revoked through the authenticated API. All four
completed scans and their assessments remained readable afterward. The temporary
API/gateway/download listeners, dashboard process, and test database server were
stopped; the database files and sanitized evidence were retained.

Guest-side rejection of the revoked certificate was **not tested**, because the
old VM was being reinstalled. Operator confirmation of the live dashboard review
was not received. The positive enrollment/mTLS/scan results above remain valid
historical evidence, but the entire acceptance checklist is not marked complete.
The new Windows installation requires fresh enrollment after its IP is confirmed;
old invitation tokens, certificates, and device-state folders must not be reused.

This run does not validate service-account deployment, production signing/trust,
certificate rotation, or renewal. During the long interruption, test dashboard
tokens expired and were refreshed locally; device enrollment and saved scans
were preserved during that refresh.
