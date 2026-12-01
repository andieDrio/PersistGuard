# PersistGuard Failure Register

This register distinguishes confirmed defects from hypotheses and historical environment/test-harness issues. Update entries only with evidence.

| ID | Component | Failure / gap | Classification | Severity | Root cause | Regression / evidence | Status |
|---|---|---|---|---|---|---|---|
| PG-AUDIT-001 | Backend CI | PostgreSQL lifecycle regression test expected database/user `persistguard_regression`, while CI configured its test URL to `persistguard_test` and user `persistguard` | CI configuration defect | High | Test contract and CI identity did not match | CI now provisions a separate non-superuser role/database and points `PERSISTGUARD_TEST_DATABASE_URL` at it; CI run pending | FIXED IN SOURCE; CI NOT RUN |
| PG-AUDIT-002 | Windows supervisor CI | Supervisor candidate/security test suite was not invoked by the workflow | CI coverage gap | High | Missing Windows supervisor job | Dedicated Windows unittest discovery job added; CI run pending | FIXED IN SOURCE; CI NOT RUN |
| PG-AUDIT-003 | Windows supervisor | Child process ownership after password stdin writer failure | Regression risk | High | Writer failure can occur after child creation; controller must retain and drain owned child | `test_controller_drains_owned_child_after_password_transfer_failure`; full local supervisor suite: 245 tests passed on Windows host; hosted CI rerun pending | LOCAL REGRESSION PASS; CI PENDING |
| PG-AUDIT-004 | Supervisor diagnostics | Structured lifecycle events and correlation identifiers were absent | Observability gap | Medium | Controller emitted unstructured generic messages | JSON event records now include allowlisted component/event/correlation/state/exit-code fields; regression tests verify stable per-controller correlation and omission of exception secrets; 245-test local supervisor suite passed; CI pending | LOCAL REGRESSION PASS; CI PENDING |
| PG-AUDIT-005 | Stage B | Integrated candidate runtime/API acceptance remains incomplete | Acceptance gap | High | No candidate runtime health, separate Windows service identity, or approved drill evidence | PostgreSQL cluster and build artifacts provisioned on 2026-12-01; DB migration and artifact hashes verified. Separate OS identity and runtime validation still pending | BLOCKED; NOT ACCEPTED |
| PG-AUDIT-006 | Stage C | Representative recovery evidence remains preliminary | Acceptance gap | High | No approved representative non-synthetic backup or separately isolated Windows service identity | Synthetic-only Stage B backup restored to Stage C on 2026-12-01; SHA-256 and all 21 public-table row counts verified. Production/representative recovery remains unproven | PRELIMINARY; NOT ACCEPTED |
| HIST-01 | Windows supervisor | Virtual-environment launcher PID indirection | Historical implementation issue | Medium | Windows venv launcher spawned a second interpreter process | Direct base-interpreter bootstrap and subsequent local test evidence | HISTORICALLY CORRECTED |
| HIST-02 | Gateway tests | Shutdown test controller attached to its own console | Historical test-harness issue | Low | Test harness process/console setup | Detached-controller rerun reported passing | HISTORICALLY CORRECTED |
| HIST-03 | PowerShell validation | Initial security-module load failed | Historical environment issue | Low | Initial PowerShell environment/module invocation | PowerShell 7 rerun reported passing | HISTORICALLY CORRECTED |
| HIST-04 | Browser tests | Two sandboxed browser regression attempts ended without final summaries | Historical interrupted verification | Low | Sandbox execution interruption; not a test pass | Later full browser regression was reported passing outside sandbox | HISTORICAL; INTERRUPTED RUNS NOT PASSES |

## Entry rules
- Never convert a hypothesis into a confirmed root cause without reproduction.
- Keep exact command, environment, relevant output, commit SHA, and test reference in the linked issue/evidence when available.
- A fix is not fully closed until its regression test and relevant CI run pass.
- Preserve historical failures; update status rather than deleting entries.


| PG-AUDIT-007 | Stage B / Stage C | Environment provisioning partially complete; runtime and representative recovery acceptance remain open | Acceptance gap | High | Stage B candidate API is not running; no representative approved non-synthetic backup exists | Separate PostgreSQL clusters, loopback ports, databases, app roles, SCRAM, distinct virtual service accounts, process-owner checks, per-environment ACLs, synthetic restore, and rollback procedures verified | PARTIAL; NO DRILLS AUTHORIZED |


| PG-AUDIT-008 | Stage B / Stage C OS process identity | Separate Windows service identities provisioned and verified | Isolation gap | High | Services are manual/demand-start; restart persistence and runtime application isolation not yet accepted | `NT SERVICE\PersistGuardStageB` and `NT SERVICE\PersistGuardStageC`; unrestricted service SIDs; postmaster process owners match service identities; ACLs isolate each cluster/log tree and exclude cross-environment/private credential access | VERIFIED; MANUAL START |


| PG-AUDIT-009 | Cross-platform endpoint support | Non-Windows platforms are not functionally implemented despite successful cross-compilation | Platform coverage gap | High | `!windows` fallback adapters reject service mode, device-key storage, certificate renewal and Windows persistence inventory; Android has no dedicated mobile app/agent; iOS build requires Apple toolchain | Go agent/gateway test binaries compiled for Windows, Linux, macOS and Android targets; compile success is not runtime acceptance. See `docs/operations/CROSS_PLATFORM_SUPPORT_MATRIX.md` | OPEN; NOT SUPPORTED |
| PG-AUDIT-010 | Stage B candidate runtime configuration | Candidate launcher configuration does not match the provisioned Stage B database or documented API endpoint | Isolation/configuration defect | High | Launcher hard-codes legacy DB/role and port 5432, and API port 18081; isolated Stage B uses DB `persistguard_stageb_20261201`, role `persistguard_stageb_app`, port 55432; runbook specified API port 18000 | Read-only source/config review on 2026-12-01; no candidate API process started | BLOCKED; FIX AND TEST BEFORE STARTUP |


| PG-AUDIT-011 | Product security posture | Security controls exist in selected areas but there is no complete evidenced product-wide security baseline/acceptance | Security governance gap | Critical | Advanced XDR control plane, dashboard, endpoint agents, device enrollment, update/signing, telemetry and cross-platform adapters form a high-value attack surface | Canonical baseline and SEC-01–SEC-11 gates created; repository Markdown audit identified partial controls and material unverified areas. No runtime security test or hardening implementation claimed in this documentation pass | OPEN; SECURITY REVIEW REQUIRED |
