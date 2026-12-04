# Platform Super Admin Sequence Diagrams and API/Data Flow

Last reviewed: 2026-12-03
Status: Architecture baseline; proposed dashboard additions are explicitly marked.

This document describes the implemented PersistGuard control-plane flows and separates them from the proposed MSSP Platform Super Admin dashboard work. It is subordinate to `PROJECT_ARCHITECTURE.md`, `CONSTRAINTS.md`, and `docs/features/MULTITENANT_WORKSPACE.md`.

## 1. Product control-plane topology

```mermaid
flowchart TB
  subgraph Operators["Human control plane"]
    SA["MSSP Platform Super Admin"]
    TA["Tenant Admin"]
    Analyst["Analyst / Viewer"]
  end

  subgraph Web["Dashboard tier"]
    UI["Next.js dashboard"]
    AuthUI["Browser sign-in and session restore"]
  end

  subgraph API["PersistGuard control plane"]
    APIService["FastAPI management / workspace API"]
    AuthZ["Identity binding + role + tenant authorization"]
    Enroll["Enrollment API"]
    Queue["Scan queue / assessment services"]
  end

  subgraph Data["PostgreSQL"]
    Orgs[("organizations")]
    Users[("users")]
    Endpoints[("endpoints")]
    Alerts[("alerts / findings / assessments")]
    Audit[("audit_events")]
    Tokens[("enrollment_tokens")]
    Certs[("agent_credentials")]
    Jobs[("scan_jobs")]
  end

  subgraph Fleet["Managed endpoint fleet"]
    Agent["PersistGuard Agent"]
    Gateway["mTLS Gateway"]
  end

  SA --> UI
  TA --> UI
  Analyst --> UI
  UI --> AuthUI
  AuthUI --> APIService
  APIService --> AuthZ
  AuthZ --> Users
  AuthZ --> Orgs
  UI --> APIService
  APIService --> Orgs
  APIService --> Users
  APIService --> Endpoints
  APIService --> Alerts
  APIService --> Audit
  Enroll --> Tokens
  Enroll --> Endpoints
  Enroll --> Certs
  Queue --> Jobs
  Agent --> Enroll
  Agent <--> Gateway
  Gateway --> Certs
  Gateway --> Endpoints
  Gateway --> Orgs
  Gateway --> Jobs
  Queue --> Alerts
```

**Trust boundaries**
- Browser visibility is not authorization. The API resolves the account from the verified identity binding and database on every protected request.
- Platform authority is exactly `role='admin' AND platform_admin=true`, with an active home organization. A Tenant Admin is `role='admin' AND platform_admin=false`.
- Tenant-scoped data access uses the authenticated effective tenant. `X-PersistGuard-Tenant` is accepted for cross-tenant selection only for an active Platform Super Admin.
- The agent never authenticates as a human user. It uses an enrolled endpoint identity and mTLS client certificate at the gateway.
- Tenant archival suspends operational access while preserving evidence. Hard deletion is restricted to empty tenants and protected operator tenants.

## 2. Human browser authentication and session restoration

Implemented endpoints include `POST /api/auth/login`, `GET /api/auth/session`, `POST /api/auth/logout`, and `GET /api/session`.

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant Browser as Next.js Browser UI
  participant Auth as FastAPI Browser Auth
  participant Store as Protected Credential / Session Store
  participant DB as PostgreSQL

  User->>Browser: Submit username + password
  Browser->>Auth: POST /api/auth/login (same-origin)
  Auth->>Store: Load encrypted credential by normalized login
  Store-->>Auth: user UUID + issuer/subject + password verifier
  Auth->>Auth: Verify password and throttle state
  Auth->>DB: Resolve exact issuer + subject binding
  DB-->>Auth: User, role, platform_admin, tenant status
  Auth->>Store: Create opaque session bound to same identity
  Auth-->>Browser: HttpOnly session cookie + CSRF token
  Browser->>Auth: GET /api/auth/session
  Auth->>Store: Validate cookie/session record
  Store-->>Auth: Session identity + expiry
  Auth-->>Browser: Authenticated session state
  Browser->>Auth: GET /api/session
  Auth->>DB: Re-resolve user, home tenant, selected tenant, permissions
  DB-->>Auth: Authoritative profile and tenant scope
  Auth-->>Browser: Profile + platform_admin + visible tenants
  Browser->>Browser: Render only authorized navigation
```

**Important:** the browser session cookie is not a role token. The database role, active state, identity issuer/subject, and tenant status remain authoritative. Cookie-authenticated mutations require exact Origin validation and the session-bound CSRF token. Existing explicitly authenticated bearer clients remain supported.

## 3. Platform Super Admin request authorization

```mermaid
sequenceDiagram
  autonumber
  actor SA as Platform Super Admin
  participant UI as Super Admin Dashboard
  participant API as FastAPI
  participant Auth as linked_account / platform authorization
  participant DB as PostgreSQL

  SA->>UI: Open platform dashboard
  UI->>API: GET /api/session (session cookie)
  API->>Auth: Verify session identity
  Auth->>DB: Match issuer + subject + user UUID
  DB-->>Auth: role, platform_admin, active home organization
  Auth-->>API: AuthenticatedUser
  API->>DB: Evaluate platform_allowed
  DB-->>API: role=admin AND platform_admin=true AND active home tenant
  API-->>UI: Platform flag + visible tenants
  UI->>API: GET /api/tenants
  API->>DB: List authorized tenant inventory
  DB-->>API: Tenant rows + protected markers
  API-->>UI: Tenant inventory and management capability
  UI->>API: GET /api/managed-users
  API->>DB: List users across tenants (Platform Admin only)
  DB-->>API: Managed user inventory
  API-->>UI: Users + tenant names + role/status/revision
  UI->>API: Tenant-scoped operational request + X-PersistGuard-Tenant
  API->>Auth: Recheck platform authority and selected tenant
  Auth->>DB: Verify selected tenant and operational status
  DB-->>Auth: Authorized effective tenant
  API->>DB: Query data scoped to effective tenant
  DB-->>API: Tenant data
  API-->>UI: Scoped operational response
```

A forged tenant header, frontend-only role flag, username, email, account creation order, or JWT-supplied role cannot grant platform authority.

## 4. Tenant creation and Tenant Admin provisioning

Implemented management endpoints:
- `GET /api/tenants`
- `POST /api/tenants`
- `PATCH /api/tenants/{tenant_id}`
- `DELETE /api/tenants/{tenant_id}`
- `GET /api/managed-users`
- `POST /api/managed-users`
- `PATCH /api/managed-users/{user_id}`

```mermaid
sequenceDiagram
  autonumber
  actor SA as Platform Super Admin
  participant UI as Super Admin Dashboard
  participant API as Management API
  participant Auth as Platform Authorization
  participant DB as PostgreSQL
  participant Cred as Protected Credential Store

  SA->>UI: Create tenant/company
  UI->>API: POST /api/tenants
  API->>Auth: Require active Platform Super Admin
  Auth->>DB: Verify role + platform_admin + home tenant
  DB-->>Auth: Authorized
  API->>DB: Insert organization
  API->>DB: Write tenants.create audit event
  API-->>UI: 201 tenant record + revision
  SA->>UI: Provision Tenant Admin for new tenant
  UI->>API: POST /api/managed-users (tenant_id, username, email, role=admin)
  API->>Auth: Require platform authority and target tenant scope
  Auth->>DB: Verify target tenant is active
  DB-->>Auth: Active tenant
  API->>DB: Insert user with platform_admin=false and generated issuer/subject
  API->>Cred: Store encrypted browser credential bound to user UUID + issuer/subject
  API->>DB: Commit users.create audit event
  API-->>UI: 201 managed user record
  UI-->>SA: Tenant and Tenant Admin provisioned
```

The managed-user API cannot grant `platform_admin=true`. Tenant Admin provisioning is distinct from Platform Super Admin recovery/grant, which remains operator-controlled.

## 5. Agent enrollment and certificate approval

Implemented flow (agent deployment is a later project gate, not a prerequisite for the first dashboard UI):

```mermaid
sequenceDiagram
  autonumber
  actor Admin as Authorized Tenant Admin / Platform Admin
  participant UI as Dashboard
  participant API as FastAPI Enrollment API
  participant DB as PostgreSQL
  participant Agent as PersistGuard Agent
  participant CA as Agent Certificate Authority

  Admin->>UI: Request enrollment invitation
  UI->>API: POST /api/enrollment-tokens
  API->>DB: Create tenant-bound token digest + audit event
  DB-->>API: Token metadata
  API-->>UI: One-time token + organization ID + 15-minute lifetime
  Agent->>Agent: Generate/reuse protected device key and signed CSR
  Agent->>API: POST /api/agent/enroll (token + org ID + CSR)
  API->>DB: Validate digest, expiry, tenant, CSR key uniqueness
  API->>DB: Insert pending endpoint + consume token atomically
  DB-->>API: Pending endpoint ID
  API-->>Agent: 201 endpoint_id + pending status
  Admin->>UI: Review pending endpoint
  UI->>API: PUT /api/endpoints/{endpoint_id}/client-certificate
  API->>DB: Verify authorization and pending endpoint
  API->>CA: Issue certificate for registered device public key
  CA-->>API: Signed client certificate
  API->>DB: Store certificate + approve endpoint + audit event
  API-->>UI: Approved endpoint and certificate
  UI-->>Admin: Deliver certificate to agent through controlled deployment step
```

The enrollment token is short-lived and single-use. The CSR must be valid ECDSA P-256 and the public key must not already be registered in that organization. Certificate delivery is currently a separate/manual step in the documented flow.

## 6. Agent mTLS, heartbeat, job polling, and result ingestion

```mermaid
sequenceDiagram
  autonumber
  participant Agent as PersistGuard Agent
  participant GW as mTLS Gateway
  participant DB as PostgreSQL
  participant API as Management API
  participant UI as Dashboard

  Agent->>GW: TLS handshake + client certificate
  GW->>DB: Match exact certificate, expiry, revocation, endpoint, active tenant
  DB-->>GW: Approved endpoint identity
  Agent->>GW: GET /api/agent/identity
  GW-->>Agent: endpoint_id + organization_id
  loop Every 30 seconds in watch mode
    Agent->>GW: POST /api/agent/heartbeat
    GW->>DB: Update endpoint.last_seen (UTC)
    DB-->>GW: Stored timestamp
    GW-->>Agent: Heartbeat receipt
  end
  API->>DB: Queue scan job for authorized endpoint
  UI->>API: POST /api/endpoints/{endpoint_id}/scan-jobs
  API->>DB: Insert queued job + audit event
  DB-->>API: Job ID
  API-->>UI: Queued job
  Agent->>GW: Poll assigned job over mTLS
  GW->>DB: Select job for authenticated endpoint
  DB-->>GW: Assigned job or none
  GW-->>Agent: Job payload or null
  Agent->>Agent: Run fixed read-only collectors
  Agent->>GW: Submit result over mTLS
  GW->>DB: Store result and completion state
  DB-->>GW: Result receipt
  GW-->>Agent: Receipt
  UI->>API: GET /api/scan-jobs/{job_id}/result
  API->>DB: Verify human identity and tenant scope
  DB-->>API: Result
  API-->>UI: Scan result / assessment
```

Documented operational values: watch-mode heartbeat every 30 seconds; dashboard endpoint health refresh every 15 seconds; an approved endpoint is considered Connected when the last heartbeat is no older than two minutes; New Installed counts enrollments in the prior 24 hours. The gateway checks the exact registered client certificate on every request. Revocation rejects subsequent gateway access and cancels unfinished scans while preserving completed assessments.

## 7. Current API surface versus dashboard gaps

| Capability | Existing API | Current status for MSSP dashboard |
| --- | --- | --- |
| Browser login/session | `POST /api/auth/login`, `GET /api/auth/session`, `GET /api/session` | Implemented; role and tenant context are server-derived |
| Tenant inventory | `GET /api/tenants` | Implemented; Platform Admin sees all authorized tenants |
| Tenant CRUD | `POST/PATCH/DELETE /api/tenants` | Implemented with platform authorization, revision checks, audit |
| Managed user inventory | `GET /api/managed-users` | Implemented; Platform Admin receives cross-tenant inventory |
| Managed user provisioning | `POST/PATCH /api/managed-users` | Implemented; cannot grant Platform Super Admin |
| Tenant selection | `X-PersistGuard-Tenant` | Implemented; platform-only cross-tenant context |
| Operational workspace | `GET /api/workspace`, alerts, endpoints, findings, scan jobs | Existing tenant/effective-tenant APIs; verify platform-wide aggregation before using |
| Platform-wide KPI overview | `GET /api/platform/overview` | Implemented in current working tree; DB-backed regression verification pending |
| Platform-wide activity/audit view | Included as the latest 10 audit events in `GET /api/platform/overview` | Implemented with bounded result size; DB-backed regression verification pending |
| Agent enrollment | `POST /api/enrollment-tokens`, `POST /api/agent/enroll` | Implemented documented flow; later integration gate |
| Certificate approval/revocation | `PUT /api/endpoints/{id}/client-certificate`, `POST /api/endpoints/{id}/revoke` | Implemented documented flow |
| Agent runtime | mTLS gateway identity, heartbeat, job poll/result | Implemented documented flow; deployment validation is a later gate |

### Platform overview contract (implemented in current working tree)

`GET /api/platform/overview` is implemented as a single server-side aggregate endpoint protected by `authorize_platform` / `platform_allowed`. It returns bounded counts and at most 10 recent audit events rather than raw unbounded records:

- tenant counts by active/suspended state and category;
- endpoint counts by approved/pending/revoked and OS family;
- connected/offline counts using the documented heartbeat threshold;
- new installations for the documented 24-hour window;
- alert/finding counts by severity and status, with the exact source table and time window stated;
- recent platform audit events with actor, action, target, outcome, and timestamp;
- a generated-at timestamp and data freshness metadata;
- seven daily UTC trend buckets for tenant creation, endpoint enrollment, alert creation, and IOC additions.

All counts must be computed from the database in a bounded query plan. Tenant names must accompany cross-tenant endpoint rows. The endpoint must not accept a tenant ID to silently downgrade its platform-wide meaning; selected-tenant detail remains a separate tenant-scoped view. List data must be paginated, errors must follow existing API conventions, and reads must be `Cache-Control: no-store`.

Do not invent KPI values or label unavailable telemetry as zero. Distinguish `0` from `unknown/not yet reporting`.

## 8. MSSP Platform Super Admin dashboard information architecture

1. **Platform Overview** — Tenants, Endpoints, Newly Installed Endpoints, Alerts, IOCs; fleet health and trends; recent platform activity.
2. **Tenants / Companies** — all tenants, status/category, endpoint/user counts, create/edit/archive, protected-tenant handling.
3. **Endpoints / Fleet** — global endpoint inventory with tenant label, OS, status, last seen, enrollment date; filters by tenant/OS/status.
4. **Alerts & Findings** — platform-level counts and drill-down; selected-tenant operational detail must remain tenant-scoped.
5. **IOC / Threat Intelligence** — global visibility with tenant-scoped mutation rules and auditable actions.
6. **Users & Access** — tenant admin/analyst/viewer inventory; account status and revisions; no UI/API path to grant platform_admin.
7. **Agent Deployment** — later gate: enrollment tokens, pending approvals, certificate lifecycle, deployment status, heartbeat and version inventory.
8. **Audit & Operations** — security-sensitive actions, service readiness, data freshness, and operator diagnostics.
9. **Platform Settings** — platform-wide settings separated from tenant settings.

The KPI ordering above is intentional: **Tenants → Endpoints → Newly Installed Endpoints → Alerts → IOCs**.

## 9. Database target and migration safety

The PostgreSQL 18 server shown in the user's current pgAdmin screenshot lists these databases: `persistguard`, `persistguard_regression`, `persistguard_stageb_candidate`, `persistguard_test`, `postgres`, `threatlens_dev`, and `threatlens_test`.

Read-only inspection on 2026-12-03 verified that `persistguard` at `127.0.0.1:5432` is at Alembic revision `0018_scan_schedule_runs` and its `public.users` table contains zero rows. This is the selected target database but is not yet verified as a populated live MSSP dataset. The port `25489` legacy/VM database endpoint was unreachable during this review.

Before any migration or data write to `persistguard`:
1. Verify server, port, database, owner, role, schema revision, and table/row inventory.
2. Confirm whether it is the intended authoritative database or an empty development shell.
3. Create and verify a restorable custom-format backup using an authorized operator role.
4. Review the migration path from revision `0018_scan_schedule_runs` to current head and inspect all DDL/data migrations.
5. Establish the original Platform Super Admin identity from an authoritative issuer/subject binding or backup. Do not create a replacement or promote a fixture account.
6. Obtain explicit target-specific approval for the migration and any account recovery/grant operation.
7. Use a least-privileged application role; keep production, regression, Stage B, and Stage C resources separate.

No database migration, seed, user creation, role change, password reset, or account promotion is authorized by this design document.

## 10. Delivery gates and acceptance criteria

| Gate | Scope | Exit criteria |
| --- | --- | --- |
| PG-SA-01 | Architecture and docs | COMPLETE — Sequence diagrams, API inventory, role boundaries, target DB facts, and gaps reviewed |
| PG-SA-02 | Dashboard shell | COMPLETE — Existing shell extended with guarded Platform Overview navigation and responsive page; all 119 Playwright tests pass |
| PG-SA-03 | Overview API | VERIFIED — Platform-only aggregate endpoint, bounded audit feed, seven-day UTC trend aggregation, and PostgreSQL-backed management tests; user rerun displayed 9/9 passing progress markers |
| PG-SA-04 | Platform overview UI | COMPLETE — KPI order, fleet health, severity, seven-day trends, audit feed, responsive loading/error/empty states, and existing-section drill-downs implemented; 119 Playwright tests pass |
| PG-SA-05 | Tenant and user administration | PARTIAL — Tenant CRUD and managed-user flows pass browser/unit coverage; PostgreSQL-backed audit/revision integration tests remain pending a configured test database |
| PG-SA-06 | Security and browser acceptance | PARTIAL — 134 Playwright tests pass, including role-scoped navigation and direct-hash denial; PostgreSQL-backed direct API authorization tests remain pending |
| PG-AG-01 | Agent deployment testing | PARTIAL — Gateway unit tests cover certificate identity, heartbeat, queued-job dispatch, result ingestion, and revocation; Go agent/gateway tests pass. PostgreSQL enrollment/rotation and live mTLS/real-agent acceptance remain pending |
| PG-TN-01 | Tenant onboarding | Provision a real tenant and Tenant Admin only after database and owner identity gates pass |

## 11. Non-negotiable implementation constraints

- GitHub `main` remains the only source of truth. Do not create feature branches, PRs, or force-push.
- Preserve existing worktree modifications; do not reset, clean, or overwrite unrelated work.
- Read canonical Markdown baselines and every affected feature/security/testing/operations/UI document before each implementation checkpoint.
- Use test-first implementation for behavior changes.
- Do not grant `platform_admin=true` through customer APIs or frontend state.
- Do not promote synthetic candidate accounts or infer the original owner from a username.
- Do not run agent deployment against a populated/production environment until the deployment test gate and explicit target authorization are satisfied.

## 12. Additional target-database inventory (2026-12-03)

A second read-only inspection authenticated to `persistguard` as PostgreSQL role `postgres` and confirmed:
- server address `127.0.0.1`, port `5432`, database `persistguard`;
- Alembic revision `0018_scan_schedule_runs`;
- 16 public base tables: `agent_credentials`, `alembic_version`, `audit_events`, `case_findings`, `cases`, `coverage_validations`, `detection_rules`, `endpoints`, `enrollment_tokens`, `indicators`, `organizations`, `published_detection_rules`, `scan_jobs`, `scan_schedule_runs`, `scan_schedules`, and `users`;
- exact row counts: `users=0`, `organizations=0`, `endpoints=0`, and `scan_jobs=0`;
- the query for `public.alerts` failed because that relation does not exist at this revision. The current application model's `detection_alerts` table is introduced by migration `0022_automatic_alerts_iocs`, so it is not available in this target database yet.

The database contains the core schema but is currently an empty pre-feature baseline for the MSSP dashboard. Do not display the absence of records as a healthy live fleet. Dashboard cards must distinguish empty/uninitialized data from telemetry freshness and API unavailability. A migration to the current application head is a separate, backup-first, explicitly approved operation.
