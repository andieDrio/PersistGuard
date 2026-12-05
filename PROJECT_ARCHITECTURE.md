# **PersistGuard — Centralized Security Dashboard**

Technical Architecture v1.0 | Multi-Endpoint Malware Persistence Detection Platform

> **Project scope:** PersistGuard is a new, standalone project developed from scratch. This architecture does not depend on or migrate code, folders, configuration, or history from any previous local project. The canonical repository is `andieDrio/PersistGuard`, using the existing `main` branch only.

## Loop Instruction for Project Updates

Current resilience milestone (2026-11-29): the owner approved Stage A and later
authorized Stage B of
[Production Resilience Hardening](docs/operations/PRODUCTION_RESILIENCE_HARDENING.md),
with Detection Coverage Expansion afterward. Stage A preserves liveness, adds bounded
readiness and server-authorized operator diagnostics, and configures per-connection
database deadlines through the existing lifecycle. Readiness probes use one
in-flight check per API process; timing out a response must not spawn unlimited
abandoned synchronous probes. Database transactions are never automatically
replayed. Stage B is in progress. The owner authorized continued work including
Stage C; its synthetic restore has [preliminary evidence](docs/operations/PRODUCTION_RESILIENCE_STAGE_C.md),
but is not yet fully accepted. Production rollout remains a separate decision.
See [Stage B progress and recovery runbook](docs/operations/PRODUCTION_RESILIENCE_STAGE_B.md).
The local Stage B worker update supervises the alert and scheduler loops with
bounded exponential restart attempts, marks exhausted workers unready, and
drains consumers before disposing database engines. Readiness shares probes and
caches dependency results for a bounded interval; tenant and role checks remain
unchanged. The cache can delay observing dependency changes by its configured
TTL. This is not evidence of deployment or real endpoint recovery.
The candidate supervisor CLI treats readiness as healthy only when the
supervised process owns the IPv4 loopback listener before and after the probe.
Unverifiable or foreign ownership remains unready and never authorizes a
process termination. Candidate supervision is not production deployment.
The candidate-only supervisor validates the fixed candidate storage layout and
ACLs, then transfers an operator-entered database password to each launcher via
a bounded private stdin pipe. The launcher repeats its own guards. The password
remains in supervisor memory for restarts and is not a command-line argument or
an inherited environment value. This does not authorize a live deployment.
See [implementation, actual acceptance and operational limits](docs/operations/PRODUCTION_RESILIENCE_STAGE_A.md).
Stage A acceptance: dedicated backend 23/23; full backend 172/172 in 121.416s;
browser 103/103 in 58.4s; no skips/failures or targeted backend warnings.
Compileall, pip check, TypeScript/build and Alembic head/no-drift checks passed.
The existing live host remains on the accepted login build pending controlled
deployment review; this increment does not claim production rollout validation.

Owner-approved authentication refinement (2026-11-29): replace manual browser
bearer-token connection with normal sign-in and a persistent server-side session.
API Integration owns external providers only. The browser receives an opaque
HttpOnly cookie; tokens/credentials never enter localStorage or sessionStorage.
Encrypted, bounded-lifetime session files and separately provisioned credentials
live in an operator-protected authentication directory outside Git, using an
independent stable encryption key. This is a single-deployment shared-local-disk
session store, not a distributed identity service. Existing PostgreSQL users,
issuer/subject bindings, active status, role/platform grant and verified tenant
selection remain authoritative on every request. Preserve bearer authentication
for existing non-browser API clients. Mutations authenticated by cookie require
an exact configured Origin and a session-bound CSRF token. Logout deletes the
server session; password replacement/revocation invalidates existing sessions.
Refresh/restart restores a valid session without manual API connection. A signed
out browser sees sign-in rather than sample tenant data. No new dependency,
PostgreSQL migration, tenant/platform override or sidebar entry is introduced.
Owner selected username/password sign-in. Usernames bind to existing accounts
through operator provisioning without changing tenant data tables. Email remains
contact/recovery/communications metadata, not the sign-in identifier. Email
delivery/reset links require a separately configured mail workflow; this change
provides operator password reset/revocation without claiming mail delivery.
Acceptance: 149/149 backend and 101/101 browser tests passed, with no skips or
targeted connection/deprecation warnings. Existing schema remains at 0024 with
no Alembic drift. Four live role/account sessions passed, including refresh,
logout, verified tenant selection and Super Admin session survival across API
restart. See [setup, evidence and limitations](docs/features/BROWSER_AUTHENTICATION.md).

Owner-approved refinement (2026-11-28): use Philippine Standard Time (PST,
`Asia/Manila`, UTC+08:00) throughout displayed dates and scheduling inputs;
database/transport instants remain timezone-aware. Endpoint search filters the
verified tenant scope by hostname, reported IPs, or normalized MAC. Optional
bounded network identity in authenticated heartbeats updates only the certified
endpoint; legacy heartbeats preserve existing metadata. IP/MAC are reported
context, never authentication identity. Missing reports are shown explicitly.

Owner-approved refinement (2026-11-28): replace manual Cases and the duplicate
Findings navigation with one automatic Alerts queue. A backend worker evaluates
completed/partial inventory scans once, using the published enabled detection
rules, built-in signals, and tenant IOCs available at evaluation time. One
immutable alert snapshot groups a scan's scored findings; zero-score scans
produce no alert. Evaluation receipts prevent repeated/duplicate alerts across
workers/restarts. Admin/Analyst may triage status; Viewer reads. Evidence and
rule-version provenance are retained when rules/IOCs later change. GETs do not
create alerts. Existing case records/APIs remain as historical compatibility;
the current UI has no Create case or Attach to case workflow.

IOCs and Blocklist share one tenant indicator catalog and modal CRUD controls.
The backend infers and validates IP/domain/HTTP(S) URL/SHA-256, normalizes the
entity, and stores analyst comment plus severity as metadata (not a scoring
override). Blocklist is membership on that catalog, without endpoint enforcement.
Removal from Blocklist keeps the IOC; explicit IOC deletion removes the catalog
entry but never edits already-saved alert/case evidence. Mutations are revision
guarded, audited, and limited to the verified tenant's Admin/Analyst.

Owner-approved alert cooldown backend: tenant policy defaults enabled, 24 hours.
The worker serializes decisions with the organization row lock, then compares
the latest generated alert on the same certified endpoint. Only unchanged
noncritical evidence within the fixed generation-time window is suppressed;
resolved alerts, changed evidence/rules and expired windows generate new alerts.
Existing alerts without fingerprints are not suppression candidates. Suppressed
receipts retain the complete evidence snapshot and parent alert reference; audit
events identify the suppressed scan. Admin alone may edit revision-guarded
policy; all authorized roles may read policy and suppressed observations.
Migration 0024 adds the fields. Phase 2 GUI regression acceptance and scoped live
VM verification are complete; see [the GUI guide](docs/features/ALERT_SUPPRESSION_GUI.md)
and [live validation evidence](docs/testing/ALERT_SUPPRESSION_LIVE_VALIDATION.md).

This file owns system design, data flows, authorization, and implementation order.
Use the complementary baselines when planning and verifying changes.

- Capability requirements and validation criteria. [XDRCapabilities.md](XDRCapabilities.md)
- GUI interaction, accessibility, layout, and verification standards. [Standard_UIUX.md](Standard_UIUX.md)

1. Start with this architecture. Identify the affected component, data flow,
   tenant boundary, allowed roles, and implementation milestone.
2. Consult the capability baseline for the relevant use case. Confirm the telemetry,
   detection rule, and evidence needed to validate it. Read the GUI baseline before
   each GUI update and identify the applicable standards.
3. Implement through the existing architecture. If the update needs an architectural
   change, document the decision here before implementing it.
4. Test through the normal entry point. Verify positive and negative cases, and
   check role and tenant boundaries for tenant-scoped features.
5. Update this architecture when an implementation decision changes. Update the
   baseline when capability requirements change and the GUI guide when GUI standards
   change. Record verified detection
   evidence in the coverage matrix and use the remaining gaps to choose the next priority.
   Return to step 1 for the next update.

Para sa centralized version ng PersistGuard, irerekomenda ko ang **agent-based, zero-trust architecture**. Mag-i-install ka ng lightweight agent sa bawat Windows, macOS, at Linux endpoint, habang ang isang central web dashboard ang magko-control ng scanning, searching, detection, investigation, at reporting.

Ang pinakaimportanteng design decision: **ang endpoint agent ang nagbabasa ng OS artifacts, hindi ang browser o central backend nang direkta.** Ito ang mas secure, mas reliable, at mas madaling i-scale.

## **1. Target System Architecture**

**Centralized Web Dashboard**

Next.js • TypeScript • RBAC • Scan Management • Threat Hunting

HTTPS + Session Authentication

Central Backend — FastAPI

Auth & RBAC

Endpoint Manager

Scan Orchestrator

Search API

Detection Engine

Report Service

PostgreSQL

Assets, scans, findings

Redis / Queue

Jobs and processing

Object Storage

Evidence and reports

Agent Gateway • TLS 1.3 + mTLS • Outbound Connections

Windows

Go Agent

Registry, Tasks, Services, WMI

macOS

Go Agent

Launch Services, Login Items

Linux

Go Agent

systemd, cron, autostart

Ang agents ay **outbound-only**: sila ang kumokonekta sa Agent Gateway sa port 443 para mag-check ng pending jobs at mag-upload ng findings. Hindi kailangang buksan ang inbound remote administration ports ng endpoints.

Para sa MVP, isang backend deployment at worker pool muna. Huwag agad gumamit ng Kubernetes o microservices kung hindi pa kailangan.

## **2. Endpoint Enrollment Architecture**

Ang enrollment ang proseso ng secure registration ng bagong computer sa PersistGuard.

1. **Admin creates enrollment invitation**

   Gumagawa ang server ng short-lived, single-use enrollment token na naka-scope sa organization at endpoint group.
2. **Install endpoint agent**

   Admin installs the signed Go agent using MSI/EXE sa Windows, PKG sa macOS, o DEB/RPM sa Linux.
3. **Agent generates its own private key**

   Gumagawa ang agent ng device-specific key pair. Hindi dapat lumabas sa endpoint ang private key.
4. **Agent submits enrollment request**

   Isinusumite nito ang token, public key, agent version, at minimal device metadata sa HTTPS enrollment endpoint.
5. **Server validates and approves identity**

   Vine-verify ang token, organization scope, approval policy, at device identity. Nag-i-issue ang server ng short-lived client certificate.
6. **Agent establishes mTLS session**

   Lahat ng susunod na agent communications ay authenticated at encrypted. May certificate rotation at revocation support.

### **Enrollment security controls**

- Store only a cryptographic hash of enrollment tokens in the database.
- Limit token lifetime, uses, and permitted endpoint groups.
- Require admin approval for high-security environments.
- Protect private keys with OS-native facilities such as Windows CNG/DPAPI, macOS Keychain, or appropriate Linux key storage.
- Support certificate renewal, endpoint revocation, and re-enrollment.
- Do not rely on hostname, MAC address, or IP address as proof of device identity.

Ang enrollment token ay para lamang sa bootstrap. **Hindi ito permanent authentication credential.**

## **3. Agent and Server Communication**

Irerekomenda ko ang **HTTPS polling muna**, kaysa full-time WebSocket connection, para simple at compatible sa corporate networks.

| Operation           | Direction      | Purpose                        |
| ------------------- | -------------- | ------------------------------ |
| Enrollment          | Agent → Server | Register identity              |
| Heartbeat           | Agent → Server | Health and status              |
| Poll jobs           | Agent → Server | Retrieve assigned scans        |
| Upload results      | Agent → Server | Submit findings                |
| Rule updates        | Agent → Server | Fetch signed detection bundles |
| Certificate renewal | Agent → Server | Rotate credentials             |

Sample flow:

```
Admin clicks "Scan 50 Endpoints"
             |
             v
Backend creates 50 scan jobs
             |
             v
Agents poll for assigned jobs
             |
             v
Each agent validates job scope
             |
             v
Collectors run locally (read-only)
             |
             v
Results are batched and uploaded
             |
             v
Detection workers analyze findings
             |
             v
Dashboard updates scan progress
```

Ang server ay hindi dapat makapagpadala ng arbitrary shell commands. Gumamit ng allowlisted job types, halimbawa `persistence_full_scan`, `persistence_targeted_scan`, at `inventory_refresh`.

Maglagay ng maximum job runtime, output size limits, retry with backoff, at idempotency keys para hindi madoble ang processing kapag may network interruption.

# **4. Database Design**

**PostgreSQL** ang primary database. Sa centralized platform, mahalagang paghiwalayin ang endpoints, scan jobs, collected artifacts, detections, at investigation records.

## **Entity Relationship Diagram**

### **Core Tables**

| Table                  | Important fields                                               |
| ---------------------- | -------------------------------------------------------------- |
| `organizations`        | id, name, status                                               |
| `users`                | id, organization_id, email, role_id                            |
| `endpoints`            | id, organization_id, hostname, os, agent_version, last_seen    |
| `agent_credentials`    | endpoint_id, certificate_serial, expires_at, revoked_at        |
| `enrollment_tokens`    | token_hash, organization_id, expires_at, used_at               |
| `scan_jobs`            | id, endpoint_id, scan_type, status, created_at                 |
| `scan_runs`            | id, job_id, started_at, finished_at, collection_status         |
| `artifacts`            | id, endpoint_id, scan_run_id, mechanism, path, command, sha256 |
| `findings`             | id, artifact_id, severity, score, confidence, status           |
| `detection_rules`      | id, rule_version, platform, enabled                            |
| `finding_rule_matches` | finding_id, rule_id, evidence                                  |
| `cases`                | id, organization_id, title, status                            |
| `case_findings`        | case_id, scan_job_id, source, artifact_index, evidence, attached_at |
| `coverage_validations` | organization_id, use_case_id, result, tested_on, reference, recorded_by |
| `audit_events`         | actor_id, action, target_id, timestamp                         |

**Important:** Lahat ng tenant-owned records ay dapat may organization scope, directly or through enforced parent relationships. Gumamit ng database constraints, scoped queries, at optional PostgreSQL Row-Level Security para maiwasan ang cross-organization data leakage.

The ATT&CK Coverage Matrix stores tenant deployment test records with their
outcome, test date, reference, recorder, and audit event. The catalog identifies
each use case by its group code and technique ID. Deployment records remain
separate from product fixture evidence and product coverage classifications.

Historical compatibility note: the case workflow below was superseded in the
current GUI by automatic Alerts on 2026-11-28. The records and legacy APIs are
retained. See [current Alerts and IOC behavior](docs/features/AUTOMATIC_ALERTS_IOCS.md).

Admin and analyst users previously attached scored findings from **Scan History** to an existing
case. The backend verifies the current server assessment and stores a snapshot
with the source scan ID, score, reasons, and ATT&CK context. Composite foreign
keys enforce that both records belong to the same tenant. **Cases → Evidence**
shows the saved snapshot even when a later assessment changes.

The local manual GUI fixture also supports case creation, status changes,
finding attachment, duplicate/conflicting references, and saved evidence review.
It copies fixture-owned assessment data into an in-memory snapshot; browser
evidence values are ignored. Fixture role tokens with the same suffix share a
case workspace, while different suffixes are isolated. This is a test convention,
not production identity or authorization. Fixture state resets on server restart.
Production cases continue through the database-backed tenant and audit controls
above. Case/evidence loading failures expose retry actions, and saved attachment
timestamps display their Singapore timezone.

### API Integration navigation and case guidance (2026-11-27)

The 2026-11-28 approved administrator workspace adds notifications, profile,
settings/logout, and a scoped tenant selector alongside Operations. The sidebar
adds API Integration (`#api-integration`), which owns the existing PersistGuard
browser-session token connection and disconnect controls. All three roles can
connect their own session; backend identity, tenant isolation, and action
permissions remain authoritative. Tokens remain in memory and clear on reload;
no external API keys or connector configuration are persisted by this increment.
The page separates the PersistGuard session from an honest external-API empty
state. Provider-specific setup and secret storage require a subsequent scoped
integration; the current increment adds no generic proxy or outbound requests.

Finding attachment explains that case search finds existing cases and does not
create them. Empty/no-match states offer a clear-search action where relevant
and a Go to Cases action; navigation closes the dialog. Creation remains in the
authorized Cases workflow, and no case is created automatically by a search.

### VirusTotal hash reputation connector (2026-11-28)

VirusTotal is the first external connector. Admin configures/enables/removes a
tenant-owned API key; Admin/Analyst may explicitly look up collected executable
SHA-256 values from an owned scan artifact. Viewer reads existing cached results
only. The server re-normalizes the stored collector and verifies the artifact
index and hash before any cache read or provider call. Missing/unresolved shortcut
target hashes are never inferred. Reputation remains separate from detection
scores and immutable case snapshots; reports do not establish execution or safety.

Migration 0020 adds tenant-owned encrypted connector settings and hash cache, plus
an internal credential-fingerprint quota table shared across workers/tenants using
the same provider key. A backend-only Fernet master key file protects API keys and
binds ciphertext to the organization; API responses/audits never contain the key.
The master key must be backed up and permission-restricted by the deployment owner.
Provider URLs are fixed to HTTPS VirusTotal file metadata GETs, with TLS validation,
redirect/proxy suppression, bounded reads/timeouts, sanitized output, and no file
uploads, downloads, rescans, automatic lookups, or arbitrary URL proxying.

Successful hash reports cache for 24 hours; not-found results cache for one hour.
Stale cached context remains readable and is labelled. A database quota reservation
spaces requests sharing a credential by at least 16 seconds, including connection
tests; provider 429 responses apply a shared cooldown. Errors preserve prior cache.
Changing/removing configuration during a request prevents that response from being
saved under the new revision. Provider setup and lookup attempts/outcomes are
audited. The Admin connection test queries the SHA-256 of an empty file; a provider
404 still verifies authenticated access. Public API use/quotas follow the provider's
non-commercial/academic terms; commercial deployment requires appropriate access.

Live validation on 2026-11-28 verified fresh Windows VM inventory, one real
collected-hash report, cache reuse, and cached-report role/tenant boundaries.
The inventory hash browser extends GUI report access to zero-score artifacts
without inventing detection scores. See the [live validation record](docs/testing/WINDOWS_VIRUSTOTAL_LIVE_VALIDATION_2026-11-28.md).

### Inventory hash browser (2026-11-28)

Add an Executable hashes view to scan details, including source-scan links, using
the existing tenant-authorized assessment response. List hash-bearing artifacts
from Collected/Partial collectors regardless of score, with source, artifact,
full reported SHA-256 values, and collection status. Search, source filters, and
client pagination keep large inventories usable. Missing/invalid hashes and
unavailable collectors must not produce lookup actions. This requires no new
endpoint or migration and makes no outbound request when browsing inventory.

Reuse the existing VirusTotal dialog and server-authorized hash-reference API:
all roles can read cached context; Admin/Analyst may explicitly request a lookup;
Viewer has no request control. Existing score, Findings counts, and saved case
evidence remain unchanged. Label zero-score entries as having no scored signals,
without implying safety. An empty Findings view links to the hash browser when
hash-bearing inventory exists. The shell/navigation/footer layout stays fixed.

### Multi-tenant administrator workspace and account hierarchy (2026-12-02)

The authorization hierarchy is explicit: Platform Super Admin (`role=admin` plus
`platform_admin=true`) manages all tenants; Tenant Admin (`role=admin` without the
platform grant) manages only Analyst/Viewer accounts and permitted operations in
its assigned tenant; Analyst and Viewer remain tenant-scoped. Tenant Admin cannot
manage another Tenant Admin, another tenant, or a platform principal. Platform
privilege is granted only by the local operator, never by a customer API or profile
edit. Platform Super Admin provisions tenant companies and Tenant Admin accounts.
The authoritative role matrix, bootstrap/recovery policy, API contract and tests are
in [the multi-tenant workspace design](docs/features/MULTITENANT_WORKSPACE.md). Account
lifecycle uses `users.is_active` and `users.auth_changed_at`: deactivation denies all
subsequent authenticated requests, role/status changes invalidate older identities,
and reactivation requires a fresh authentication. Deactivation preserves evidence;
hard deletion is not exposed. Migration `0029_alert_assignment_evidence` is the current schema/readiness head.
Alert enrichment is tenant-scoped:
- `detection_alerts.attack_techniques` stores ATT&CK technique IDs from the immutable finding snapshot. `assigned_to_id` uses a composite foreign key to `users(id, organization_id)`.
- `alert_activity_events` records generated, assigned, and triaged actions with actor, prior/new assignee, status transition, and timestamp. Alert and assignee references are tenant-scoped.

### **Example SQL Schema**

```

CREATE TABLE organizations (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE endpoints (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL
        REFERENCES organizations(id),
    hostname TEXT NOT NULL,
    os_family TEXT NOT NULL,
    os_version TEXT,
    agent_version TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    last_seen TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (id, organization_id)
);

CREATE TABLE scan_jobs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    endpoint_id UUID NOT NULL,
    scan_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    requested_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (endpoint_id, organization_id)
        REFERENCES endpoints(id, organization_id)
);

CREATE TABLE artifacts (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    endpoint_id UUID NOT NULL,
    scan_run_id UUID NOT NULL,
    mechanism TEXT NOT NULL,
    artifact_path TEXT NOT NULL,
    executable_path TEXT,
    sha256 CHAR(64),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE findings (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    artifact_id UUID NOT NULL REFERENCES artifacts(id),
    severity TEXT NOT NULL CHECK (
        severity IN ('critical','high','medium','low','info')
    ),
    risk_score SMALLINT NOT NULL
        CHECK (risk_score BETWEEN 0 AND 100),
    confidence TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_endpoints_org
    ON endpoints(organization_id);

CREATE INDEX idx_jobs_endpoint_status
    ON scan_jobs(endpoint_id, status);

CREATE INDEX idx_artifacts_endpoint
    ON artifacts(endpoint_id, collected_at DESC);

CREATE INDEX idx_findings_org_severity
    ON findings(organization_id, severity);

```

Ito ay starter schema lamang. Bago production, idagdag ang missing foreign keys para sa `scan_runs`, tenant-consistency constraints sa artifacts/findings, unique job execution identifiers, at migration management gamit ang Alembic.

# **5. Security Architecture**

Dahil centralized ang platform at may endpoint access, kailangan mong protektahan hindi lang ang dashboard kundi pati ang agents laban sa unauthorized commands at server compromise.

**Security Boundaries**

User Identity

SSO/OIDC, MFA, RBAC

Agent Identity

mTLS certificates, revocation

Job Authorization

Allowlisted jobs, scope validation

Data Protection

Tenant isolation, encryption

Auditability

Immutable-style event history

Supply Chain

Signed agents and rule bundles

## **Role-Based Access Control**

PersistGuard has three application roles. Apply the permissions below within
the user's authorized organization. GUI presentation follows the GUI baseline.

| Permission             | Admin | Analyst | Viewer |
| ---------------------- | ----- | ------- | ------ |
| View endpoints         | ✓     | ✓       | ✓      |
| View findings          | ✓     | ✓       | ✓      |
| Start scans            | ✓     | ✓       | —      |
| View recurring scan schedules | ✓ | ✓ | ✓ |
| Create, edit, pause, and resume scan schedules | ✓ | ✓ | — |
| Attach findings and update cases | ✓ | ✓ | — |
| Enroll endpoints       | ✓     | —       | —      |
| Revoke approved endpoints | ✓ | — | — |
| View detection rules and version history | ✓ | ✓ | ✓ |
| View deployment validation evidence | ✓ | ✓ | ✓ |
| Record deployment validation evidence | ✓ | ✓ | — |
| Create, test, publish, import, or export detection rules | ✓ | — | — |
| Manage users           | ✓     | —       | —      |

Magkaroon din ng endpoint group permissions para halimbawa, ang analyst ng Finance department ay hindi automatic na makakapag-scan ng HR computers.

Revocation applies to an approved endpoint in the administrator's organization.
The API locks the endpoint row and commits the revoked status, credential
revocations, cancellation of unfinished scans, and audit event in one transaction.
Completed scan evidence remains available. The gateway denies the endpoint's
certificates, and repeated requests return the existing revoked status.

### **Endpoint hardening**

Iminumungkahi ko ang mga sumusunod na controls:

- Run the agent as an OS-managed service with the minimum necessary privileges.
- Separate privileged artifact collection from network communication where practical.
- Verify signed scan jobs and rule updates before execution.
- Never deserialize untrusted data into executable code.
- Prevent symlink/path traversal attacks when collecting file metadata.
- Apply CPU, memory, execution-time, and upload-size limits.
- Encrypt sensitive stored evidence, and redact secrets from collected command lines or configuration values.
- Maintain an append-only audit trail with restricted deletion permissions and external backup.

Kung makompromiso ang central server, dapat limitado pa rin ang puwedeng ipagawa nito sa endpoints. Kaya mahalaga ang fixed scan operations at hindi generic command execution.

# **6. Detection Engine Architecture**

Ang detection pipeline ay dapat may apat na magkahiwalay na stages.

Collection

Enrichment

Detection

Risk Scoring

**Collection:** Kunin ang persistence entries gamit ang OS-specific collectors.

**Enrichment:** Kunin ang file hash, digital signature status, process association, file owner, creation/modification timestamps, at baseline history.

**Detection:** I-match sa custom rules, threat intelligence, at behavioral indicators.

**Risk Scoring:** I-compute ang severity at confidence, at ilagay ang explanation sa findings.

Halimbawa, ang isang unsigned executable sa `C:\ProgramData` ay hindi awtomatikong malicious. Pero kung bagong registry autostart entry ito, gumagamit ng obfuscated PowerShell, at may confirmed malicious hash match, magiging mas mataas ang risk.

## **Suggested Detection Rule Format**

```

id: PG-WIN-001
title: Suspicious Registry Autostart
platform: windows
category: persistence

conditions:
  mechanism: registry_run_key
  executable_path:
    location: user_writable
  signature_status:
    - unsigned
    - invalid

risk:
  base_score: 45
  confidence: medium

mitre:
  tactic: persistence
  technique: T1547.001

response:
  action: alert_only

```

Mas mainam na gumawa ng typed, validated rule schema kaysa direktang mag-execute ng YAML expressions o user-supplied scripts.

The current YAML import profile uses the fields supported by the Windows rule
editor. Use **Rules and Detection → Import YAML** to validate it and create an
unpublished draft. The existing sample test and publication flow applies to
imported drafts. The broader rule format above describes target capabilities.

```yaml
schema_version: 1
title: Fixture service command
platform: windows
conditions:
  source: services
  field: command
  contains: fixture-agent.exe
risk:
  base_score: 40
response:
  action: alert_only
```

The source accepts `registry`, `scheduled_tasks`, `services`, or `startup_folders`. The field accepts
`path` or `command`, and `contains` uses a case-insensitive literal comparison.
Each import accepts one YAML document of up to 16 KiB.
Admins can export the saved draft and individual published versions as YAML.
Exported files contain the definition. Importing an export starts a new draft
with its own rule identity and sample-test workflow.

# **7. Centralized Scan Scheduling**

Dapat suportahan ang tatlong scan modes:

| Mode              | Trigger                  | Purpose                          |
| ----------------- | ------------------------ | -------------------------------- |
| Full Scan         | Manual / scheduled       | Comprehensive enumeration        |
| Targeted Scan     | Manual / scheduled       | One supported Windows collector  |
| Differential Scan | Scheduled / event-driven | Changes since last baseline      |

The API scheduler persists one daily or weekly schedule per Windows endpoint and
scan scope. Each due occurrence rechecks the endpoint and schedule owner's access
and queues an ordinary inventory job with its schedule ID. PostgreSQL row locks
coordinate API replicas and the manual queue. An existing unfinished scan skips
that occurrence. A late scheduler tick handles at most one occurrence per schedule
and advances to the next future UTC time on the same interval.

Run history records the planned time, attempt time, and outcome of each processed
occurrence in the same transaction as the schedule update and any new scan job.
The tenant-scoped history shows the current status of linked jobs using the
existing scan queue and preserves skipped and automatically paused attempts.

The tenant-scoped scan target list includes the approved Windows endpoint's last
authenticated heartbeat and uses the same two-minute freshness window as the
Endpoints view. The manual and recurring scan forms display this status.
Approved endpoints remain eligible when their heartbeat is stale or missing.

## **Suggested Scan Lifecycle**

```
QUEUED
   |
   v
DISPATCHED
   |
   v
ACKNOWLEDGED
   |
   v
RUNNING
   |
   v
UPLOADING
   |
   v
ANALYZING
   |
   +----> COMPLETED
   |
   +----> PARTIAL
   |
   +----> FAILED
```

Ang `PARTIAL` status ay mahalaga. Halimbawa, kung hindi mabasa ng Linux agent ang isang protected system directory, dapat ipakita iyon bilang coverage gap at hindi bilang clean scan.

Para sa malaking fleet, gumamit ng concurrency limits per organization at endpoint group. Huwag sabay-sabay magpatakbo ng resource-intensive full scans sa libo-libong machines.

# **8. Implementation Steps**

Ito ang recommended order ng development.

Sprint 1

Backend Foundation

Create FastAPI project and PostgreSQL migrations

Implement organizations, users, and endpoint models

Add authentication and RBAC

Build audit logging middleware

Sprint 2

Agent Enrollment

Create Go agent service skeleton

Implement single-use enrollment tokens

Add device key generation and mTLS

Implement heartbeat and credential rotation

Sprint 3

Windows Persistence Collection

Implement Registry Run/RunOnce collector

Implement Scheduled Tasks and Services collectors

Normalize artifacts into common schema

Build collection errors and coverage reporting

Sprint 4

Scan Orchestration

Implement job queue and polling

Add full and targeted scan APIs

Implement result upload and deduplication

Build scan status and retry handling

Sprint 5

Detection and Dashboard

Build YAML rule validator and engine

Implement explainable severity scoring

Create five severity cards and findings table

The Findings view uses the existing tenant-scoped scan assessment pipeline.
Cards and table results cover the displayed batch of scans. Newer and Older scans
move between batches while findings are paginated within the selected batch.
The scan ID on each finding opens that scan and its exact collector evidence
through tenant-scoped lookups, including scans outside the loaded history page.

Add search, filtering, and investigation view

Sprint 6

Cross-Platform and Hardening

Add macOS and Linux collectors

Implement differential scanning

Add signing, tests, and telemetry

Run security and performance validation

## **9. Recommended MVP Acceptance Criteria**

### Startup Folder collection increment (2026-11-20)

Full Windows scans add an optional `startup_folders` collector alongside the
three existing collectors. Deploy the backend, gateway, and dashboard before
upgrading agents; older three-collector reports remain valid. Targeted scan
types remain Registry, Scheduled Tasks, and Services.

The agent reads the current account's Startup known folder and the common
Startup known folder without creating folders, executing files, resolving
shortcuts, following reparse points, or reading network locations. Inventory
retains file paths, scope, current-user SID, and bounded executable hashes.
Other users' profiles are outside this increment.

The next read-only increment parses bounded local `.lnk` bytes using the
Microsoft Shell Link format, without COM, Shell resolution, environment expansion,
target access, or target hashing. Supported local LinkInfo paths and StringData
arguments/working directories become typed stored shortcut evidence. Relative,
network, environment, advertised, or unrecognized target representations remain
unsupported; they are never guessed. Malformed, unreadable, oversized, and
budget-limited shortcuts retain their inventory paths and report collection
issues. Limits are 1 MiB per shortcut, 8 MiB/256 shortcuts/10 seconds per full
Startup Folder collector. Legacy reports without shortcut evidence stay valid.

The environment-evidence increment (2026-11-22) additionally reads the fixed-size
Shell Link EnvironmentVariableDataBlock into optional `environment_target` text.
Unicode is preferred; ASCII ANSI is accepted only when Unicode is absent. The
value is never expanded or used for executable, argument, hash, or IOC signals.
Such shortcuts remain unsupported for command assessment and retain partial
coverage, even when a local LinkInfo path is also stored. The dashboard and case
snapshots expose this field explicitly as unresolved environment evidence.
Malformed or duplicate environment blocks produce a collection issue. Existing
tenant and role permissions, collection budgets, and migration requirements apply.

The network-evidence increment (2026-11-24) reads bounded local shortcut bytes
containing CommonNetworkRelativeLink. Optional `network_share`, `network_device`,
and `network_path_suffix` preserve the stored UNC prefix, mapped device name,
and LinkInfo suffix separately, with no constructed or resolved target path.
Unicode takes precedence; ANSI-only fields require unambiguous ASCII. Network
shortcuts remain unsupported for command/hash/IOC assessment, including mixed
local/network LinkInfo. The agent never queries a mapping, resolves a hostname,
connects to a share, or opens a target. Existing scan/case tenant boundaries and
Admin/Analyst/Viewer permissions apply; no additional migration is required.

Only parsed local LinkInfo targets supply executable/argument signals to the
existing assessment engine. The assessment returns the stored shortcut evidence
with provenance and status, so tenant-scoped findings and saved case snapshots
retain it. An encoded PowerShell signal describes configuration, not observed
execution. The dashboard presents the stored fields and limitations for all
three roles; write permissions remain unchanged. This increment needs no new
schema migration beyond `0019_startup_folder_sources`.
New-entry scoring compares only successfully collected matching folder scopes
(including SID for user folders); missing, failed, or incompatible scopes
remain unknown. A missing collector in a legacy report provides no Startup
Folder evidence. This extends partial T1547.001 coverage, not execution detection.

The dashboard validates raw coverage diagnostics before rendering, including
coverage retained from invalid collector reports. Malformed records/fields are
omitted with an explicit warning; valid errors and findings remain inspectable.

The existing tenant-scoped assessment, findings, case evidence, and custom-rule
flows handle this source. All roles can read their organization's evidence;
Admin and Analyst can attach findings, and only Admin can publish rules.
Migration `0019_startup_folder_sources` expands source constraints without
changing tenant foreign keys. Downgrade requires archiving and removing new-source
rules and case links first.

Windows scan requests select either full inventory or one collector (Registry,
Scheduled Tasks, or Services). The requested scope is stored in `scan_type`.
The gateway dispatches collector-specific jobs only to agents that advertise
targeted scan support on poll and accepts results for the stored scope. A
targeted job queued for an older agent can be canceled or run after upgrade.
Full scans use full scans as baselines. Targeted scans use the latest eligible
full scan or a scan of the same collector. Unrequested collectors are omitted
from the assessment.

Bago mo tawaging working MVP ang PersistGuard, dapat pumasa ito sa sumusunod:

- Isang administrator ang makakapag-enroll at makakapag-revoke ng endpoint.
- Makakapag-scan ng hindi bababa sa isang Windows machine nang walang arbitrary remote command execution.
- Maipapakita ang scan progress, failed collectors, at completed findings.
- May manual search sa collected artifacts at targeted live scan.
- Lahat ng suspicious findings ay may severity, explanation, at supporting evidence.
- Hindi makakakita ng ibang organization's data ang isang tenant.
- Secure ang communication gamit ang TLS at authenticated agent credentials.
- May automated tests para sa known benign at suspicious persistence examples.

### Windows endpoint acceptance evidence

| Check | Result on 2026-11-15 |
| --- | --- |
| Enrollment and identity | A Windows agent enrolled over TLS using a DPAPI-protected key. Admin approval, mTLS identity, and heartbeat succeeded against a local test stack. |
| Scan and assessment | The job progressed from queued to dispatched to partial. The assessment included 8 Registry, 198 Scheduled Task, and 310 Windows Service artifacts. Windows denied `SERVICE_QUERY_CONFIG` for one visible service under the test account. The collector retained its name and state and reported partial coverage. A local rerun reproduced the denial at `OpenService`. |
| Collector failure reporting | The PostgreSQL-backed gateway test stored a partial scan with a Scheduled Tasks collector error. |
| Authorization and isolation | The Viewer was denied enrollment-token issuance and scan creation. An Admin from a second tenant could not approve the test endpoint or read its scan or assessment. |
| Revocation | An Admin revoked the fixture through the dashboard. The open scan was canceled, the earlier assessment remained available, one audit event was recorded, and the gateway returned HTTP 403 for the revoked device. |

These results document inventory collection and access control on one Windows
host. The scan produced no scored detections. Technique-level detection
validation requires evidence from a matching artifact.

On 2026-11-16, the MAT Windows test VM ran `PersistGuardAgent` as
`NT AUTHORITY\LocalService` and uploaded scan `ebb2958a-2125-4b51-953e-cad8d3c85a38`
with status `completed`. All three collectors reported `collected`: 2 Registry
entries, 183 Scheduled Tasks, and 271 visible Windows Services. The Services
collector reported zero issues. Coverage reflects the services visible to
that account on MAT.

A manually triggered certificate renewal on MAT ran as `LocalService` while
`PersistGuardAgent` was running. The gateway accepted the replacement and
rejected the predecessor with HTTP 403. PostgreSQL recorded the renewal and
confirmation audit events, and the service completed follow-up scan
`124113a2-f224-4d51-b994-a6071b6b00bf`.

The normal service polling loop also renewed a same-key test certificate
already inside its renewal window, without advancing the guest clock or
calling the manual renewal command. The agent activated the replacement,
the gateway retired the test predecessor, and PostgreSQL recorded both
audit events. The service completed follow-up scan
`8049dd74-e65b-4b68-81d8-e40dde2892fb`, and the test script restored the original gateway. The
fixture started inside the window, so this check covered the renewal path
when due.

On 2026-11-16, a separate loopback Windows test exercised all three targeted
scopes with the rebuilt agent. Registry and Scheduled Tasks finished as
`completed`; Services finished as `partial`. Each upload and assessment
contained only the requested collector.

## **10. Recommended Starting Configuration**

On 2026-11-22, the operator-controlled MAT VM completed one full scan with
Registry (7 entries), Scheduled Tasks (221), Services (263), and Startup Folders
(0), plus all three existing targeted scopes. Uploads and server assessments
matched each requested scope. All collectors reported collected with zero
issues and zero scored findings. Enrollment, authenticated heartbeat, consumed
invitation replay rejection, and role/tenant access checks passed in a fresh
isolated test tenant. This used the signed-in Windows account, not a service
rollout. The operator then reinstalled the VM; its old test credential was
revoked, evidence preserved, and host test processes stopped. Guest-side
revocation rejection and manual dashboard confirmation were not completed.
See [the VM validation record](docs/testing/WINDOWS_VM_E2E_2026-11-22.md).

Initial Deployment Profile

| Deployment  | Single private server / VM |
| ----------- | -------------------------- |
| Dashboard   | Next.js                    |
| API         | FastAPI                    |
| Database    | PostgreSQL                 |
| Queue       | Redis + workers            |
| Agent       | Go, Windows-first          |
| Transport   | HTTPS / mTLS               |
| Remediation | Disabled; detection-only   |

**Ang irerekomenda kong unang functional milestone:** Makapag-enroll ng tatlong Windows endpoints, makapag-trigger ng scan mula sa dashboard, at makapag-display ng actual Registry, Scheduled Task, at Service persistence findings na may severity classification.

Kapag stable na iyon, saka idagdag ang Linux/macOS collectors, real-time monitoring, at advanced threat intelligence.

Sa ganitong architecture, ang PersistGuard ay hindi lang simpleng malware scanner. Magiging foundation ito ng isang **centralized endpoint persistence monitoring at threat hunting platform** na puwedeng palawakin sa enterprise environments.


### Alert suppression integration acceptance

Prior verified baseline: 76/76 backend tests at 8761859; migration 0024 and Alembic check passed. Operator logs on 2026-11-28 confirm 20/20 dedicated integration tests (2.433 s) and 96/96 full backend tests (6.872 s), with no skips or failures, on the dedicated regression database. Migration 0024 is at head, Alembic check and Python compilation passed. Two psycopg unclosed-connection warnings and a Starlette/httpx deprecation warning remain. Live VM validation is pending; the supplied run log does not independently identify the local Git SHA. See [regression setup and limitations](docs/testing/SUPPRESSION_REGRESSION.md). Production suppression behavior is unchanged.


## Database connection lifecycle hardening

Centralized process-local engine ownership and coordinated application shutdown implemented; 12 new lifecycle scenarios pending operator execution. Existing 96-test baseline remains verified; target 108/108 and zero psycopg unclosed-connection warnings. No schema or authorization changes. See [database lifecycle documentation](docs/operations/DATABASE_LIFECYCLE.md).


## Dependency compatibility hardening

Operator smoke test passed with HTTPX2 2.16.2 alongside production HTTPX 0.28.1. Observed Windows Python 3.12 dependency constraints and separate development requirements added; eight compatibility scenarios pending execution. Prior 108/108 backend run passed with no observed unclosed psycopg warnings; final Alembic acceptance remains pending. Target 116/116. No production code, schema or RBAC changes. See [dependency compatibility](docs/testing/DEPENDENCY_COMPATIBILITY.md).


### Final regression acceptance (2026-11-28)

Operator-verified Windows/Python 3.12 compatibility environment at `f2a9943`: dedicated dependency tests 8/8 in 1.200s; full backend regression 116/116 in 29.577s, exit code 0, no skips or failures, zero targeted ResourceWarning/StarletteDeprecationWarning or connection closure errors. Both database URLs verified as `persistguard_regression`, non-superuser role of the same name. pip check and compileall passed; Alembic current `0024_alert_suppression (head)` and check reported no new upgrade operations. DEP04 fixture correction allows sequential SQLite cross-thread closure; no production change. Database lifecycle and dependency compatibility regression acceptance complete for this environment; live production load and Windows endpoint validation remain separate. Phase 2 GUI is approved but not implemented.


### Alert Suppression Phase 2 GUI (2026-11-29)

Continues `d95c621` without rebuilding its tenant-wide or grouped per-alert
aggregation. Alerts now opens native suppression settings using the policy
response's `can_manage` (Admin only), integer 1–72 hours/default 24, and
revision-guarded PATCH. Analysts/Viewers read only. A 409 requires explicit
reload; background queue refresh preserves drafts; a synchronous guard prevents
duplicate submissions. Closing restores focus and aborts pending browser work.

Tenant historical totals remain independent of queue filters and retain receipts
after resolution/disabling suppression. The evidence dialog separates original
immutable findings from read-only suppressed observations, paged 25 at a time.
Each observation owns its source-scan and VirusTotal references and saved rule
versions. All displayed dates use Asia/Manila PST. Immutable session lifetimes,
request cancellation, and session-keyed workspace remounts isolate tenant changes
and logout. Existing backend tenant/RBAC enforcement and critical/changed-evidence
bypass are unchanged. No dependency, migration, or sidebar entry is introduced.

Dedicated browser acceptance: 16/16 in 29.9s. Full browser acceptance: 91/91 in
1.7 minutes, no failures/skips (75-test historical baseline reconfirmed).
TypeScript, production build via Playwright setup, compileall, and pip check
passed; HTTPX 0.28.1 and HTTPX2 2.16.2 are preserved. Operator acceptance supplied
on 2026-11-29 passed SUP21–SUP24 4/4 in 4.004s and full backend 120/120 in 32.629s,
no failures/skips or targeted warnings. Both database connections verified the
non-superuser persistguard_regression identity. Alembic current was 0024 at head
and check found no drift. Phase 2 regression acceptance is complete; operator
transcript evidence and its SHA attribution limit are in the [GUI guide](docs/features/ALERT_SUPPRESSION_GUI.md).

The owner authorized proceeding to Live Database and Windows VM Validation.
Reuse the existing isolated lab and enrollment, back up its database, apply
existing migration 0024, and restart current source with a dedicated non-superuser
runtime database login. Preserve CA/auth/provider state and tenant/RBAC controls;
add no platform grant. Temporary benign-inventory validation rules must be labeled
and disabled after verification, leaving immutable evidence/audits intact.
Production Resilience Hardening and Detection Coverage Expansion follow in
priority. See [the live validation decisions and results](docs/testing/ALERT_SUPPRESSION_LIVE_VALIDATION.md).


### Live suppression validation and runtime boundary (2026-11-29)

Reused the existing isolated November 28 VM lab without resetting enrollment,
trust, provider configuration, or inventory. After a verified backup, existing
migration 0024 and no-drift checks passed. The old lab superuser runtime was
replaced with a non-superuser, non-owner table-DML login; no platform grant or
tenant override was added. A current-source isolated dashboard serves loopback
3447, preserving the old 3446 instance. All runtime credentials/builds remain
ignored and local; use the new Phase 2 supervisors when resuming this host.

Ten real VM scans completed (nine service-only plus a full inventory). Two
unchanged observations were suppressed; resolved-anchor, disabled-policy,
changed-rule and identical-critical bypass paths generated new alerts. Four live
browser role/tenant sessions passed, using each observation's source scan and
cached hash context with no provider lookup. The test rule is disabled, original
enabled/24-hour policy restored, and six test-rule alerts resolved. Original
snapshots/history remain unchanged. A controlled graceful API/gateway restart
left zero runtime DB connections and recovered authenticated VM heartbeat without
re-enrollment, preserving policy, counters, provider metadata and trust.

The full follow-up found 64 informational new scheduled-task paths versus the
prior 165-task baseline (now 229); saved findings match the added paths exactly.
Its separate alert remains New for review. This is observed inventory change,
not a claim about task execution, maliciousness, or controlled attack coverage.
No production source behavior changed in this validation. Targeted live log
warnings/closure errors were zero; production load, backup restore, signed
service rollout and manual 200% zoom review remain unverified. See [sanitized
scan IDs, evidence, commands and limitations](docs/testing/ALERT_SUPPRESSION_LIVE_VALIDATION.md).
Production Resilience Hardening is next, then Detection Coverage Expansion.


## Cross-platform product scope and support policy (2026-12-01)

PersistGuard is a cross-platform endpoint security platform targeting Windows, macOS, Linux distributions (including Ubuntu), Android, iOS, and other commonly used operating systems selected through an explicit support matrix. The centralized API, gateway, event schema, enrollment, detection logic and policy model should remain platform-neutral; endpoint collection, persistence discovery, key storage, service lifecycle, packaging and update behavior must use OS-specific adapters.

A successful cross-compile is not a support claim. Each platform requires native runtime, security, lifecycle, packaging and recovery evidence. Android and iOS require a separate mobile capability profile because their sandboxing, background execution and privilege models do not permit assuming desktop-equivalent continuous monitoring or persistence inspection. The current Windows-specific Stage B launcher is a lab adapter, not the universal runtime design. See [Cross-Platform Support and Validation Matrix](docs/operations/CROSS_PLATFORM_SUPPORT_MATRIX.md) for current evidence, gaps and acceptance gates.


## Advanced XDR platform parity and product security baseline (2026-12-01)

PersistGuard is one centrally managed Advanced XDR product. Windows, macOS, Linux/Ubuntu, Android and iOS endpoint implementations must feed authenticated, normalized telemetry and capability/health status to the same control plane and Super Administrator Dashboard. The goal is equivalent security outcomes and detection coverage where each OS exposes the required signals—not identical low-level APIs or unsupported desktop privileges on mobile. Each OS has a dedicated implementation specification under `docs/platforms/`; all inherit the canonical [Product Security Features and Hardening Baseline](docs/security/SECURITY_FEATURES.md). Capability gaps must be explicit and must affect detection confidence/coverage rather than silently presenting empty data as complete visibility.


## MSSP Platform Super Admin dashboard priority (2026-12-03)

The next product increment is the MSSP Platform Super Admin Dashboard, before agent deployment validation and tenant onboarding. The canonical end-to-end flows, sequence diagrams, existing API inventory, proposed platform overview contract, information architecture, database target facts, and delivery gates are documented in [Platform Super Admin Sequence Diagrams and API/Data Flow](docs/architecture/PLATFORM_SUPER_ADMIN_SEQUENCE_AND_DATA_FLOW.md).

The dashboard must use server-derived identity and authorization. Platform authority remains `role='admin' AND platform_admin=true` with an active home organization. Tenant Admin remains tenant-scoped. A proposed `GET /api/platform/overview` is a design gap, not an existing endpoint. The UI must not fabricate platform KPIs from fixture data or N+1 cross-tenant requests.

The selected PostgreSQL target is `persistguard` at `127.0.0.1:5432`; read-only inspection on 2026-12-03 found Alembic revision `0018_scan_schedule_runs` and zero rows in `public.users`. The endpoint at `127.0.0.1:25489` was unreachable during this review. No schema migration, data seed, user creation, role change, password reset, or account promotion was performed. Verify target provenance, all table counts, a restorable backup, migration path, and authoritative owner identity before writes.


## Local dashboard instance build isolation

The local manual fixture dashboard on loopback port 3426 and Stage B Candidate dashboard on loopback port 3432 must use separate Next.js production build directories because API rewrites are compiled into `routes-manifest.json` at build time. Select the build directory through the allowlisted `PERSISTGUARD_DASHBOARD_INSTANCE` setting: `manual-fixture` maps to `.next-3426`, and `stageb-candidate` maps to `.next-3432`. The manual launcher builds and starts the fixture instance with `PERSISTGUARD_API_URL=http://127.0.0.1:3425`; the Candidate instance is built and started with `PERSISTGUARD_API_URL=http://127.0.0.1:18000`. Never share a build directory between these instances or infer API isolation from HTTP 401 responses alone. Verify each build's rewrite manifest and loopback runtime before declaring parity. The default `.next` directory remains for ordinary isolated Playwright runs.
