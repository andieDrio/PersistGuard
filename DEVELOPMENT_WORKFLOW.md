## Mandatory documentation reread

At the start of every new implementation task and every meaningful checkpoint, reread `AGENTS.md`, `CONSTRAINTS.md`, `DEVELOPMENT_WORKFLOW.md`, `PROJECT_ARCHITECTURE.md`, `PROJECT_STATUS.md`, and `README.md`. Read `docs/README.md` and the affected feature, security, API, testing, operations, and UI documents before changing behavior. Prior chat summaries are navigation aids only; the repository Markdown is the source of truth. If documentation conflicts, stop and reconcile the canonical docs in the same change as the implementation.

# PersistGuard Development Workflow

## 1. Establish context
- Confirm current `main` commit and working-tree/repository state.
- Read `AGENTS.md`, `CONSTRAINTS.md`, and relevant existing baseline documents.
- Inspect actual source, tests, package manifests, lockfiles, CI workflow, and prior failure evidence. Do not rely on stale notes when current source can be checked.

## 2. Plan
- State scope, assumptions, trust boundaries, affected components, acceptance criteria, and prohibited operations.
- Identify the applicable `.agents/skills/*/SKILL.md` instructions.
- Classify the task as defect, feature, refactor, environment/configuration, documentation, or operational work.

## 3. Reproduce and implement
- For behavioral changes, write a focused regression test first and establish the failing condition.
- Distinguish source defects from test-harness defects, environment/configuration failures, dependency/toolchain issues, and architecture gaps.
- Implement the smallest complete fix. Do not alter unrelated code or relax security controls.

## 4. Verify
- Run the focused test first, then the component suite, then relevant cross-component checks.
- For database tests, verify the exact disposable target, role, and privileges before connecting.
- Do not run production migrations, database maintenance, or service lifecycle actions without separate explicit authorization.
- Record exact commands and relevant output. Record failures, skips, warnings, and environment limitations.

## 5. Review and commit
- Inspect the complete diff and ensure baseline documents, secrets, and unrelated files are untouched.
- Verify no tests were weakened or removed and no unsupported success claim is made.
- Commit directly to `main`; no branches, PRs, force pushes, or history rewriting.
- Verify the resulting commit and CI status. A pushed change with pending CI is not fully validated.

## 6. Failure lifecycle
1. Capture exact failure and command.
2. Reproduce in a safe isolated environment.
3. Classify the failure and identify the responsible boundary.
4. Apply the relevant debugging and TDD skills.
5. Fix and add a regression test.
6. Run focused and full relevant regression.
7. Update `engineering/FAILURE_REGISTER.md` with evidence and disposition.
8. If root cause or safe reproduction is uncertain, leave the issue open and escalate rather than guessing.


## 7. Documentation is part of implementation

- Treat the canonical Markdown set as versioned project baselines. Start from [the documentation index](docs/README.md) and read the documents for the affected purpose.
- Update the relevant architecture, feature, API/interface, security, test, operations, and UI baseline in the same change as the behavior it describes.
- Update `PROJECT_STATUS.md` for current state; `engineering/QUALITY_GATES.md` for acceptance criteria/evidence; and `engineering/FAILURE_REGISTER.md` for unresolved risks. Do not duplicate these records in feature guides.
- Keep implementation instructions executable and current. Move superseded instructions into a clearly labeled historical record or remove them only when their history is preserved elsewhere.
- When moving/renaming Markdown, update inbound links and `docs/README.md`; validate links before commit.
