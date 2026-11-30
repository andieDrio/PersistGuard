---
name: security-and-hardening
description: Apply when changing authentication, authorization, secrets, databases, process control, TLS, files, or external trust boundaries.
---

# PersistGuard Security and Hardening

1. Identify assets, trust boundaries, threat actors, and abuse cases before changing controls.
2. Validate all untrusted input at boundaries; use parameterized database operations and least privilege.
3. Keep secrets out of source, command-line arguments, inherited environments, logs, crash output, and persistent files.
4. Enforce tenant/subject authorization server-side; authentication alone is not authorization.
5. Preserve TLS/mTLS identity verification, certificate validation, replay protection, and fail-closed behavior.
6. For process supervision, prove exact process/listener ownership before readiness or lifecycle actions; never kill by executable name alone.
7. For recovery and filesystem cleanup, preserve evidence and require positive ownership/identity checks; ambiguity means stop and escalate.
8. Test negative paths and information leakage. Never weaken a control to make CI green.
9. Obtain separate authorization before any production database or running-service operation.
