---
name: ci-cd-and-automation
description: Apply when modifying PersistGuard CI, quality gates, build pipelines, test automation, or release verification.
---

# PersistGuard CI/CD

1. Read the current workflow and actual component manifests before editing.
2. Keep jobs isolated and least-privileged; use ephemeral service containers for database tests.
3. Verify database name, user, privilege, and URL contract. Never point CI at a production endpoint.
4. Run platform-specific suites on the platform they exercise; Windows process/service behavior needs a Windows runner.
5. Keep tests blocking. Do not convert failures to continue-on-error, skip, or warning without explicit approval.
6. Pin or constrain toolchains consistently with project manifests; avoid introducing dependencies without need.
7. Upload useful failure artifacts without secrets or sensitive payloads.
8. Verify workflow syntax, changed commands, commit, and actual Actions run. A committed workflow with pending CI is not validated.
