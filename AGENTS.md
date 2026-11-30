# PersistGuard project baselines

- Follow the project update loop for architecture, tenant boundaries, role permissions, and implementation priorities. [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md)
- Use the capability catalog to select detection work and validate it with observable evidence. [XDRCapabilities.md](XDRCapabilities.md)
- Read the UI standards before changing the dashboard and apply the relevant verification checks. [Standard_UIUX.md](Standard_UIUX.md)
- Use the documented entry points for setup and testing. Consult the Windows integration and rollout runbooks for changes to agent or deployment workflows. [README.md](README.md) · [Windows integration testing](docs/WINDOWS_AGENT_INTEGRATION_TESTING.md) · [Windows production rollout](docs/windows-production-rollout.md)
- At testing and implementation handoffs, offer options for the next step. Use selectable buttons when available and put the recommended option first.
- For manual GUI tests, provide the PowerShell commands and expected results so the user can run the commands in their own terminal.

## Repository-wide agent operating rules

These instructions apply to the entire repository and all supported coding agents.

### Authority and source of truth
1. GitHub `main` is the only source of truth. Work directly on `main`; do not create or switch branches, open pull requests, force-push, or rewrite history.
2. Before changes, read the relevant existing project baselines: `PROJECT_ARCHITECTURE.md`, `XDRCapabilities.md`, `Standard_UIUX.md`, relevant `docs/` architecture/phase documents, and this file. These documents are authoritative and must not be modified unless the user explicitly asks.
3. Do not invent implementation status, test results, architecture decisions, or operational evidence. Distinguish verified, historical, inferred, and unverified facts.
4. Touch only files required for the authorized task. Surface contradictions and stop rather than silently choosing an interpretation.

### Non-negotiable safety boundaries
- Never connect to, query, migrate, seed, truncate, reset, or otherwise affect a live/production database unless the user gives separate, explicit authorization for that exact operation.
- Never start, stop, restart, install, upgrade, disable, or reconfigure a running service or production process without separate explicit authorization.
- Use disposable, uniquely identified test databases and least-privileged test roles. Verify database name, role, host, and environment before database-backed tests.
- Never use production credentials or secrets in tests. Never commit secrets, private keys, tokens, passwords, or populated local environment files.
- Treat destructive filesystem, process, database, and recovery operations as fail-closed. Preserve evidence before cleanup.
- Do not weaken, delete, skip, or quarantine tests to make a check pass without an explicit, documented reason and approval.

### Engineering workflow
1. Load this file and relevant baseline documents.
2. Identify impacted components and trust boundaries; inspect actual manifests, test runners, CI jobs, and neighboring tests.
3. Select the applicable skills under `.agents/skills/`.
4. Reproduce defects with focused tests before implementation when behavior changes.
5. Make the smallest complete change; preserve public contracts and security invariants.
6. Run focused checks, then component regression and relevant project-wide checks.
7. Review the complete diff for scope, secrets, unsafe operations, and baseline-document changes.
8. Record exact commands, environment, results, skips, warnings, commit SHA, and remaining risks in the project status/failure register.
9. Commit verified work directly to `main`. Never claim validation that was not actually run.

### Component routing
- Backend, API, persistence, migrations: backend test, API/interface, database safety, and security skills.
- Dashboard: frontend, browser testing, accessibility and performance skills where relevant.
- Gateway and agent: API/interface, security, lifecycle, cross-platform build and test skills.
- Windows process supervisor and candidate launchers: TDD, debugging, security, process ownership, secret handling, and controlled-drill skills.
- CI, quality gates and supply chain: CI/CD, constraint-driven development, and code-review skills.
- Documentation and decisions: documentation-and-ADRs skill.

### Definition of done
A change is done only when acceptance criteria are explicit, tests and checks relevant to the change have actually passed, no unexplained regression or suppression was introduced, documentation/status evidence is updated, and the final diff and commit are verified. A code change that has not been tested must be reported as unverified.
