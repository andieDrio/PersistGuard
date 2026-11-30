---
name: test-driven-development
description: Apply before changing behavior, fixing defects, or adding regression coverage in PersistGuard.
---

# PersistGuard Test-Driven Development

1. Inspect the actual runtime, test runner, test naming, and CI command for the affected component.
2. For a defect, write the smallest deterministic regression test that reproduces it before changing implementation.
3. Run the focused test and record RED evidence. If it unexpectedly passes, reassess the reproduction.
4. Implement the minimum correction without weakening existing assertions or security controls.
5. Run the focused test (GREEN), then the complete relevant component suite.
6. Run cross-component tests when contracts or lifecycle behavior cross boundaries.
7. Report exact commands, outcomes, skips, warnings, and unverified environments. Never claim an unrun test passed.
8. Do not point tests at live databases or production services.
