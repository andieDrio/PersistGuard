# Documentation Index

This directory contains the canonical feature guides, test procedures, and operational runbooks. Use the folder that matches the document's purpose; do not create parallel copies of an existing baseline.

## Architecture and control-plane flows — `architecture/`
- `PLATFORM_SUPER_ADMIN_SEQUENCE_AND_DATA_FLOW.md` — end-to-end sequence diagrams, API/data flow, MSSP dashboard information architecture, database safety facts, and delivery gates.
- `AGENT_GATEWAY_MTLS.md` — dedicated reverse-proxy mTLS trust boundary, agent gateway routes, tenant capacity/expiry policy, and verification status.
- `DETECTION_RULE_LIFECYCLE.md` — custom detection-rule preview, save, publish, disable, and delete lifecycle.
- `DETECTION_EXECUTION_FLOW.md` — scan queue, agent collection, result upload, assessment, detection, and case-evidence lifecycle.

## API contracts
- `api/DETECTION_RULES.md` — custom rule preview, save, edit, activation, and deletion API contracts.
- `api/WORKSPACE_CASES.md` — case evidence and tenant-scoped scan-job metadata used by Executions.


## Features and product behavior — `features/`
- `ALERT_SUPPRESSION_GUI.md` — suppression workspace behavior, implementation and acceptance.
- `AUTOMATIC_ALERTS_IOCS.md` — alert presentation and IOC/blocklist workflows.
- `BROWSER_AUTHENTICATION.md` — sign-in, session, reset and authentication behavior.
- `MULTITENANT_WORKSPACE.md` — tenant, company and role workflows.
- `PST_ENDPOINT_SEARCH.md` — endpoint search and timezone behavior.
- `SCHEDULED_TASKS_COVERAGE_NEXT.md` — scheduled-task coverage roadmap.
- `STARTUP_FOLDER_COVERAGE.md` — Startup Folder coverage and limitations.
- `VIRUSTOTAL_INTEGRATION.md` — VirusTotal integration and fixture behavior.
- `CUSTOM_DETECTION_RULE_MANAGEMENT.md` — modal rule authoring, Test Rule-before-save, lifecycle controls, and global notifications.
- `DETECTION_PROCESS_FLOW.md` — case Executions lifecycle diagram, scan-status mapping, animated connectors, and telemetry limitations.

## Verification and test procedures — `testing/`
- `ALERT_SUPPRESSION_LIVE_VALIDATION.md` — scoped live/lab validation evidence and limits.
- `DEPENDENCY_COMPATIBILITY.md` — dependency compatibility checks.
- `MANUAL_GUI_TESTING.md` — manual dashboard verification.
- `SUPPRESSION_REGRESSION.md` — suppression regression suite.
- `WINDOWS_AGENT_INTEGRATION_TESTING.md` — Windows agent integration test entry points.
- `WINDOWS_VM_E2E_2026-11-22.md` — dated Windows VM end-to-end evidence.
- `WINDOWS_VIRUSTOTAL_LIVE_VALIDATION_2026-11-28.md` — dated VirusTotal live-validation record.
- `DETECTION_RULES_REGRESSION.md` — dashboard and backend custom-rule regression commands and acceptance criteria.
- `DETECTION_PROCESS_FLOW_REGRESSION.md` — dashboard card sizing, table inset, animated case execution flow, and reduced-motion checks.

## Operations, resilience and rollout — `operations/`
- `DATABASE_LIFECYCLE.md` — database startup, shutdown and lifecycle constraints.
- `PRODUCTION_RESILIENCE_HARDENING.md` — resilience workstream overview.
- `PRODUCTION_RESILIENCE_STAGE_A.md` — Stage A implementation and evidence.
- `PRODUCTION_RESILIENCE_STAGE_B.md` — Stage B implementation, local evidence and blockers.
- `PRODUCTION_RESILIENCE_STAGE_C.md` — Stage C restore evidence and acceptance gaps.
- `STAGE_B_CONTROLLED_DRILL_PLAN.md` — preflight, approvals, execution and rollback requirements.
- `windows-production-rollout.md` — Windows production rollout checklist.

## Repository-level canonical baselines
These remain at repository root because they govern the entire project:
- `../README.md` — setup, supported commands and operator entry points.
- `../PROJECT_ARCHITECTURE.md` — architecture, trust boundaries and durable design decisions.
- `../PROJECT_STATUS.md` — current verified state, blockers and next actions.
- `../AGENTS.md`, `../CONSTRAINTS.md`, `../DEVELOPMENT_WORKFLOW.md` — contributor and agent governance.
- `../XDRCapabilities.md` — capability and detection coverage baseline.
- `../Standard_UIUX.md` — dashboard UX and visual standards.

## Engineering control records
See `../engineering/README.md` for the engineering-record ownership map, `../engineering/QUALITY_GATES.md` for gate criteria, and `../engineering/FAILURE_REGISTER.md` for open risks and evidence. Supervisor-specific recovery instructions remain beside the implementation in `../operations/process_supervisor/RECOVERY.md`.

## Documentation maintenance contract
1. Read the applicable root baseline and the relevant feature, test, and operational documents before changing behavior.
2. Update the canonical document in the same change whenever implementation, interface, security boundary, supported behavior, test procedure, or operational status changes.
3. Keep `PROJECT_STATUS.md`, quality gates, and the failure register synchronized with verified evidence. Do not promote planned or historical work to PASS.
4. Record dated experiments as evidence, not as timeless guarantees. Preserve prior evidence and clearly mark superseded procedures.
5. Update links and this index when adding, moving, renaming, or retiring a Markdown document. Never leave duplicate competing baselines.
6. Review Markdown links and repository status before completion. Documentation changes are part of the definition of done.


## Isolated resilience environments

- [Stage B / Stage C environment provisioning](operations/STAGE_ENVIRONMENT_PROVISIONING.md) — target identities, isolation requirements, database provisioning gates, backup/restore controls, rollback model, and acceptance criteria.
- `operations/CROSS_PLATFORM_SUPPORT_MATRIX.md` — product OS scope, current evidence, platform-specific gaps and cross-platform acceptance gates.



## Product security baseline — `security/`
- `security/SECURITY_FEATURES.md` — canonical Advanced XDR security features, implementation status, cross-platform security contract and SEC-01–SEC-11 acceptance gates.
- `security/CUSTOM_DETECTION_RULES.md` — administrator, tenant, revision, test-before-enable, and deletion controls.

## OS implementation specifications — `platforms/`
- `platforms/WINDOWS.md` — Windows endpoint security implementation.
- `platforms/MACOS.md` — macOS endpoint security implementation.
- `platforms/LINUX_UBUNTU.md` — Linux and Ubuntu endpoint security implementation.
- `platforms/ANDROID.md` — Android mobile XDR capability and security implementation.
- `platforms/IOS.md` — iOS mobile XDR capability and security implementation.

- [Endpoint OS inventory and tenant groups](features/ENDPOINT_OS_TENANT_GROUPS.md)
