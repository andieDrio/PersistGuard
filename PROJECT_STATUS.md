# PersistGuard Project Status

Last updated: 2026-11-30
Source of truth: GitHub `main`.

## Current engineering integration
- Repository-wide agent instructions, constraints, development workflow, quality gates, and failure register have been introduced.
- CI provisions a separate non-superuser PostgreSQL regression database for the backend lifecycle identity test.
- CI has a Windows job for the process supervisor and candidate security test suite.
- These CI changes are committed to `main`; automated CI results are pending verification.

## Verified in this integration session
- Previous source head before integration: `910d0b11e8c1514f306cb55b904b6b7ac1a04516`.
- Workflow file was updated after confirming its original blob SHA.
- No production/live database was contacted, migrated, seeded, or modified.
- No running service was started, stopped, restarted, installed, upgraded, or reconfigured.
- Existing baseline documents were not modified.

## Not yet verified
- GitHub Actions execution of the updated workflow.
- Windows supervisor test discovery and runtime results on the hosted Windows runner.
- Backend lifecycle test against the newly provisioned CI regression database.
- Full component and integrated candidate acceptance.
- Stage B integrated candidate database drill and Stage C representative recovery drill.

## Current blockers and risks
See `engineering/FAILURE_REGISTER.md`. In particular, supervisor stdin-writer failure with a still-running child needs a focused failure-injection regression before closure.

## Gate status
All project-wide quality gates are defined in `engineering/QUALITY_GATES.md`. Do not mark a gate PASS without actual evidence from the relevant execution.
