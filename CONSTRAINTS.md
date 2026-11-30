# PersistGuard Engineering Constraints

Status: Initial repository-wide floor, established 2026-11-30.
Review owner: project maintainer.

This file defines enforceable invariants. It supplements and does not replace the existing architecture, capability, and UI/UX baselines.

## Always enforced
- `main` is the sole source of truth; no branches, pull requests, force pushes, or history rewrites.
- Do not modify baseline documents unless explicitly requested.
- Never touch a live database or running service without separate explicit authorization.
- Never commit credentials, tokens, private keys, populated `.env` files, or sensitive operational data.
- Do not weaken or remove tests, assertions, validation, authorization, TLS checks, or security controls to obtain a green build.
- No unexplained test skips, xfails, suppressions, ignored failures, or broad exception swallowing.
- Database tests must use disposable databases and least-privileged roles; verify target identity before connecting.
- Process supervision must retain ownership evidence and fail closed on ambiguous process/listener state.
- Secrets must not appear in process arguments, inherited environment variables, logs, crash output, or persistent files unless an explicitly approved design requires it.
- Changes must be minimal, reviewable, and supported by reproducible evidence.

## Quality rules and enforcement

| Dimension | Rule | Enforcement |
|---|---|---|
| Python | Existing unit/integration suite passes; lint/type tools are only gates when configured and actually run | CI and recorded commands |
| Go | Tests pass on Linux and Windows where supported | CI matrix |
| Dashboard | Typecheck and browser E2E pass | CI |
| Database | Test database identity is explicit; regression role is non-superuser | CI identity assertion |
| Windows supervisor | Supervisor tests run on Windows CI | CI supervisor job |
| Security | No secrets committed; dependency and static-analysis results recorded | Security review/scan evidence |
| Tests | No unexplained skip/delete/suppression; regressions have focused tests | Review and CI |
| Release | Artifact identity, version, and checksums are reproducible | Release verification |

## Baseline and ratchet policy
Do not invent coverage, performance, latency, or vulnerability thresholds without measuring the current baseline and obtaining maintainer approval. Initially enforce the checks already defined by the repository and the explicit identity/safety assertions above. Propose measurable ratchets with baseline evidence before making them blocking.

## Required failure handling
Every unresolved failure must be recorded in `engineering/FAILURE_REGISTER.md` with exact evidence, component, severity, reproduction, verified root cause (or explicitly unknown), assigned skill, fix, regression test, and status. A failed or interrupted check is not a pass.

## Change control
Changes to these constraints require explicit maintainer approval. Security exceptions must state scope, reason, expiry/review date, and compensating control.
