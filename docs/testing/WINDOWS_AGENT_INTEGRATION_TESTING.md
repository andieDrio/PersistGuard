# Windows Agent Integration Verification

This runbook separates **local collector smoke tests** from **end-to-end deployment tests**. A passing local test does not prove that enrollment, mTLS, heartbeat, or remote scan delivery works.

## Prerequisites

- Work on `main` only; do not reset, force-push, or create feature branches.
- Windows test endpoint with Go installed, PowerShell 5.1+, and access to its own persistence configuration.
- For end-to-end testing: a separately configured FastAPI backend, migrated PostgreSQL, a TLS-enabled gateway, an agent CA, a provisioned admin account, and a test-only enrollment invitation.
- Use an authorized, non-production test endpoint. Do not paste enrollment tokens, private keys, access tokens, certificate PEMs, or full inventory reports into tickets or chats.
- No dashboard layout, sidebar, top navigation, or footer modifications are part of this test.

## Stage 1: local Windows collector smoke test

From the repository root:

```powershell
git status -sb
git pull --ff-only origin main
& .\agent\tests\windows-integration-smoke.ps1
```

The script runs `go test ./...`, checks HTTPS agent configuration, and invokes `go run . --windows-inventory`. It validates JSON schema, aggregate status, and Registry, Scheduled Tasks, Services, and Startup Folders collector results. Partial coverage is reported, not silently treated as complete. This stage performs no enrollment or network writes. See [Startup Folder coverage](../features/STARTUP_FOLDER_COVERAGE.md) for scope limits and deployment order.

Expected terminal message: `PASS: Windows agent local smoke test completed.`

If a collector reports `partial`, inspect the corresponding coverage locally before declaring full visibility. Never change endpoint persistence settings to make a test pass.

## Stage 2: enrollment and approval (manual, test environment)

1. Start the configured backend and gateway with valid TLS trust and a migrated test database.
2. In **Endpoint onboarding**, generate a **single-use** invitation for the intended organization. Keep the token private.
3. On the Windows endpoint, run the agent's `--enroll` flow with the HTTPS enrollment URL, organization ID, DPAPI device-key path, and trusted server CA. Provide the invitation through standard input, not a command-line argument.
4. Confirm the endpoint appears as **Pending** in the correct tenant. Approve it as an authorized admin and install the issued client certificate PEM beside the existing DPAPI-protected device key.
5. Verify replay of the invitation is rejected. Do not share the token in test output.

See the repository README for the complete device enrollment command syntax and environment configuration.

## Stage 3: authenticated gateway operations

Using the enrolled agent and its configured `--gateway-url`, `--device-key`, `--client-cert`, and `--server-ca`:

1. Run `--check-identity` and confirm the returned endpoint/organization identifiers match the approved record.
2. Run `--heartbeat` and verify `last_seen` advances for that endpoint only.
   With migration 0023 and the updated agent/gateway, also verify reported IP/MAC
   fields and tenant-scoped endpoint search. Legacy heartbeats preserve existing
   metadata; missing reports show Not reported. See [PST and endpoint checks](../features/PST_ENDPOINT_SEARCH.md).
3. Open **Queue scan**, select the approved endpoint, and confirm it shows
   **Connected** with the new heartbeat timestamp. Queue the persistence scan.
4. Run `--run-inventory-job` (or `--watch-inventory-jobs` for ongoing polling), then verify the scan reaches a terminal status and its collector coverage is visible.
5. Check that registry, scheduled-task, and service findings are attributable to the correct endpoint. A clean endpoint may legitimately produce no suspicious findings.
6. Repeat with a second tenant or endpoint to verify no cross-tenant scan job or findings leakage.
7. In a disposable test environment, revoke a test device credential and verify identity, heartbeat, poll, and result submission are rejected.

**Never revoke a production device credential for this test.** Keep endpoint collectors read-only; no arbitrary remote shell or remediation.

### Manual GUI check for Source scan updates

1. With the API connected, open **Scan schedules** and create or resume a
   test schedule for an approved Windows endpoint. Set its next run in the near
   future and start with an empty job queue for that endpoint.
2. Keep **Run history** open until the scheduled job appears as **Queued**.
   Follow its scan link and select **Coverage**.
3. In your own PowerShell terminal, run one inventory job from the repository
   root. Use the gateway URL and enrolled device credentials from Stage 3.

   ```powershell
   Push-Location agent
   try {
       go run . --run-inventory-job --gateway-url $gatewayURL --device-key $deviceKey --client-cert $clientCert --server-ca $serverCA
   } finally {
       Pop-Location
   }
   ```

4. Return to the same browser tab. Verify **Source scan** shows the same scan ID
   and the terminal status from the agent receipt. **Coverage** should remain
   selected and show the collector result without clicking **Refresh scan**.
   The page checks about every five seconds while visible.
5. Pause the test schedule after validation.

## 2026-12-05 isolated Nginx mTLS preflight evidence

A separate synthetic preflight ran the Nginx-terminated FastAPI path against the isolated Stage B database (`persistguard_stageb_20261201`, non-superuser `persistguard_stageb_app`, PostgreSQL `127.0.0.1:55432`, Alembic `0029_alert_assignment_evidence`). Pinned Nginx 1.30.8 passed 17/17 checks covering TLS 1.3, required client certificates, missing/untrusted/expired client rejection, TLS 1.2 rejection, proxy-header overwrite, direct API spoof rejection, certificate/endpoint/tenant binding, heartbeat/network inventory, endpoint-scoped job polling, cross-tenant denial, result ingestion/idempotency, and revoked/expired/superseded/unapproved/suspended states. Temporary API/Nginx processes and all synthetic fixtures were removed; database counts returned to baseline. Sanitized evidence is held in the Stage B target `evidence/agent-gateway-mtls-acceptance-20261205.json`.

**This is not Stage 2/3 acceptance.** No real Windows agent was enrolled or run, no DPAPI device key or real agent certificate delivery was tested, and no production or operational deployment/rollback drill occurred. Stages 2–4 remain the required real Windows endpoint flow.

## Evidence and acceptance

Record only sanitized metadata: test date, test endpoint alias, agent version, organization alias, scan-job ID, collector status, heartbeat result, expected vs actual behavior, and any redacted error. Do not publish raw commands, persistence entries, certificates, or credentials.

Acceptance criteria:
- Local smoke test passes; any partial coverage is documented.
- Enrollment is single-use and pending approval is enforced.
- Approved mTLS identity and heartbeat succeed; unapproved/revoked credentials fail.
- A queued scan is picked up and its result/coverage is stored against the correct endpoint.
- Tenant isolation and retry/idempotency are verified.
- Dashboard layout remains unchanged.

Automated gateway integration tests may skip database-dependent cases when `PERSISTGUARD_GATEWAY_TEST_DATABASE_URL` is absent. A skipped test is **not** a pass for end-to-end integration.


## Stage 4: mTLS gateway deployment verification (isolated environment only)

1. Configure a dedicated agent-gateway hostname and virtual host using the Nginx example in docs/operations/nginx-agent-mtls.conf.example. Do not enable client-certificate requirements on the browser/dashboard hostname.
2. Configure TLS 1.3, the trusted agent-client CA, and certificate verification at the reverse proxy. The proxy must overwrite all PersistGuard agent identity headers, including the escaped client certificate.
3. Generate a random 64-character lowercase hexadecimal proxy secret and configure the same value as PERSISTGUARD_AGENT_PROXY_SECRET in the backend environment and the proxy-auth header. Use the approved secret manager; never paste the value into a chat, test log, or committed file.
4. Bind the FastAPI upstream to loopback or a protected Unix socket and firewall it so remote agents cannot bypass the proxy. A proxy secret alone is not a network boundary.
5. Verify an approved certificate can call identity and heartbeat. Verify a missing certificate, untrusted CA certificate, altered certificate, wrong proxy secret, revoked certificate, superseded certificate, expired certificate, unapproved endpoint, and expired tenant are rejected.
6. Queue a scan for the authenticated endpoint. Verify poll claims only that endpoint's queued job; a different tenant/endpoint cannot retrieve it. Submit a valid report, repeat the exact report to verify idempotency, and submit a different terminal report to confirm it is rejected.
7. Exercise certificate renewal and confirmation with a disposable endpoint. Verify the successor certificate works and the prior credential is retired.
8. Repeat the job flow with a second tenant. Confirm no cross-tenant job or evidence disclosure.

The checked-in Nginx file is an example only. It has not been installed, enabled, or tested against a live proxy. Do not use a production agent or production CA for this stage.
