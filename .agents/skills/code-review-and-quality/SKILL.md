---
name: code-review-and-quality
description: Apply before committing PersistGuard changes and when reviewing implementation or security-sensitive diffs.
---

# PersistGuard Code Review and Quality

1. Review the complete diff, not only the edited lines.
2. Check correctness, security, maintainability, compatibility, and observability.
3. Look for weakened assertions, new skips/suppressions, broad exception handling, unsafe defaults, secret exposure, and unrelated changes.
4. Verify database/process ownership and fail-closed behavior at trust boundaries.
5. Confirm tests exercise both success and failure paths.
6. Confirm documentation and failure-register state match actual evidence.
7. Commit only the authorized scope to `main`; verify resulting commit and CI state.
