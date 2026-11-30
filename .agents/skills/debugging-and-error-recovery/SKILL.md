---
name: debugging-and-error-recovery
description: Apply when PersistGuard tests, builds, runtime behavior, CI, or integrations fail.
---

# PersistGuard Debugging and Error Recovery

1. Preserve the exact command, complete relevant output, commit, OS/runtime, configuration shape, and timestamp.
2. Reproduce in the narrowest safe isolated environment; do not use production systems to reproduce a failure.
3. Classify as source defect, test-harness defect, environment/configuration, dependency/toolchain, or architecture/security gap.
4. Form a falsifiable root-cause hypothesis and test it. Keep root cause UNKNOWN until verified.
5. Use TDD for behavioral fixes. Do not add broad retries, suppressions, skips, or generic fallbacks to hide failures.
6. Re-run focused tests, component regression, and relevant CI checks.
7. Update the failure register with evidence and status. Interrupted checks are NOT RUN, not PASS.
