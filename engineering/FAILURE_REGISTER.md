# PersistGuard Failure Register

This register distinguishes confirmed defects from hypotheses and historical environment/test-harness issues. Update entries only with evidence.

| ID | Component | Failure / gap | Classification | Severity | Root cause | Regression / evidence | Status |
|---|---|---|---|---|---|---|---|
| PG-AUDIT-001 | Backend CI | PostgreSQL lifecycle regression test expected database/user `persistguard_regression`, while CI configured its test URL to `persistguard_test` and user `persistguard` | CI configuration defect | High | Test contract and CI identity did not match | CI now provisions a separate non-superuser role/database and points `PERSISTGUARD_TEST_DATABASE_URL` at it; CI run pending | FIXED IN SOURCE; CI NOT RUN |
| PG-AUDIT-002 | Windows supervisor CI | Supervisor candidate/security test suite was not invoked by the workflow | CI coverage gap | High | Missing Windows supervisor job | Dedicated Windows unittest discovery job added; CI run pending | FIXED IN SOURCE; CI NOT RUN |
| PG-AUDIT-003 | Windows supervisor | Child process behavior when password stdin writer fails while child remains alive needs a complete ownership/recovery regression | Unverified risk | High | Not established from current evidence | Add failure-injection test covering writer failure, child still alive, no duplicate spawn, shutdown, and recovery marker | OPEN |
| PG-AUDIT-004 | Supervisor diagnostics | Generic sanitized errors can make operational root-cause analysis difficult | Observability gap | Medium | Detailed protected diagnostic channel not yet demonstrated | Add correlation/event identifiers and redaction tests without exposing secrets | OPEN |
| PG-AUDIT-005 | Stage B | Integrated candidate database launch/acceptance has not been evidenced | Acceptance gap | High | Candidate integration drill not yet completed | Isolated candidate DB/API integration evidence and approved drill | NOT VERIFIED |
| PG-AUDIT-006 | Stage C | Restore/recovery evidence remains preliminary | Acceptance gap | High | Representative controlled recovery drill not evidenced | Approved restore/rollback drill with verified artifacts | NOT VERIFIED |
| HIST-01 | Windows supervisor | Virtual-environment launcher PID indirection | Historical implementation issue | Medium | Windows venv launcher spawned a second interpreter process | Direct base-interpreter bootstrap and subsequent local test evidence | HISTORICALLY CORRECTED |
| HIST-02 | Gateway tests | Shutdown test controller attached to its own console | Historical test-harness issue | Low | Test harness process/console setup | Detached-controller rerun reported passing | HISTORICALLY CORRECTED |
| HIST-03 | PowerShell validation | Initial security-module load failed | Historical environment issue | Low | Initial PowerShell environment/module invocation | PowerShell 7 rerun reported passing | HISTORICALLY CORRECTED |
| HIST-04 | Browser tests | Two sandboxed browser regression attempts ended without final summaries | Historical interrupted verification | Low | Sandbox execution interruption; not a test pass | Later full browser regression was reported passing outside sandbox | HISTORICAL; INTERRUPTED RUNS NOT PASSES |

## Entry rules
- Never convert a hypothesis into a confirmed root cause without reproduction.
- Keep exact command, environment, relevant output, commit SHA, and test reference in the linked issue/evidence when available.
- A fix is not fully closed until its regression test and relevant CI run pass.
- Preserve historical failures; update status rather than deleting entries.
