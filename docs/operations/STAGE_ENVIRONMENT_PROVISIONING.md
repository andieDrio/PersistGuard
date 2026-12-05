# Isolated Stage B / Stage C environment provisioning

**Date:** 2026-12-01
**Decision:** Separate PostgreSQL clusters, Stage B artifacts, Stage C synthetic restore, Windows virtual service identities, and per-environment ACLs provisioned and verified. Stage B candidate API startup/readiness and synthetic Nginx mTLS integration are verified. On 2026-12-05, the real Windows Agent enrolled, used its DPAPI-protected key and issued client certificate for mTLS identity verification, heartbeat, and one empty job poll. Job execution/result ingestion, Windows Service lifecycle, representative recovery, and operational/rollback acceptance remain gated.
**Operational drills:** Isolated synthetic Nginx mTLS acceptance was authorized and performed on 2026-12-05. Controlled deployment, production, and rollback drills remain unauthorized and unperformed.

## Target identities

| Purpose | Environment ID | Local root | Database / loopback port | Windows service identity | Current state |
|---|---|---|---|---|---|
| Stage B candidate | `stage-b-20261201-0922` | `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922` | `persistguard_stageb_20261201` / `55432` | `NT SERVICE\PersistGuardStageB` | DB 0029; API health/readiness verified; synthetic Nginx mTLS 17/17; real Windows Agent enrollment, mTLS identity, heartbeat and empty poll verified; job lifecycle and operational acceptance pending |
| Stage C restore | `stage-c-20261201-0922` | `%LOCALAPPDATA%\PersistGuard\StageC-Restore-20261201-0922` | `persistguard_stagec_20261201` / `55433` | `NT SERVICE\PersistGuardStageC` | Synthetic restore verified; service running; representative recovery pending |

The two PostgreSQL 18.6 clusters use separate data directories and databases. The existing `postgresql-x64-18` service continues to use `C:\Program Files\PostgreSQL\18\data` on TCP 5432; it was not connected to or modified. Stage B and Stage C bind only to `127.0.0.1:55432` and `127.0.0.1:55433`, respectively. Each is managed by a distinct Windows virtual service account with service SID type UNRESTRICTED and per-environment filesystem ACLs. The two services are demand-start/manual; they are currently running, but automatic startup was not configured.

## Initial work completed (read-only discovery + filesystem scaffolding; historical snapshot)

- Created new empty Stage B and Stage C directory trees under `%LOCALAPPDATA%\PersistGuard`.
- Confirmed both target roots were absent before creation.
- Kept the legacy `%LOCALAPPDATA%\PersistGuard\StageB-Candidate` untouched; it remains sensitive and unverified.
- Confirmed PostgreSQL 18 client/server binaries are installed under `C:\Program Files\PostgreSQL\18\bin`.
- Confirmed the existing PostgreSQL Windows service is running, automatic, and uses `C:\Program Files\PostgreSQL\18\data`; TCP 5432 has a listener. No existing database inventory was queried and no connection was made.
- No database, role, cluster, credentials, candidate binary, backup, or restore artifact was created. No service was started/stopped/reconfigured.

## Initial provisioning sequence (historical; completed by the execution results below)

1. Verify the existing PostgreSQL service process/listener ownership and confirm no port collision for two new loopback-only clusters.
2. Initialize independent Stage B and Stage C PostgreSQL clusters under their respective `database/` directories, on distinct loopback-only ports; use SCRAM authentication and secrets stored outside the repository with restrictive ACLs.
3. Create one least-privileged, environment-specific database role and database in each cluster. Do not grant superuser, CREATEDB, CREATEROLE, replication, or cross-environment access.
4. Verify both clusters with `pg_isready` and authenticated identity checks (`current_database`, `current_user`, server address/port, and data directory) before any migration or restore.
5. Stage B: record source commit, produce a clean build, hash all candidate artifacts, apply canonical migrations, and validate candidate API/listener isolation.
6. Stage C: obtain explicit approval for a representative backup source, preserve it read-only, verify hashes, restore only to Stage C, and run integrity/cross-store checks.
7. Write and test non-destructive rollback procedures. A rollback test must target only the matching environment ID and must never clean up the legacy candidate, source backup, or other environment.
8. Only after separate approval may an operational Stage B or Stage C drill be scheduled.

## Rollback model

- **Stage B rollback:** stop only the Stage B candidate process (once separately approved), preserve logs/evidence, then discard/recreate only the Stage B cluster and candidate tree by exact environment ID. Never touch the Stage C target or legacy candidate.
- **Stage C rollback:** preserve source backup read-only; discard/recreate only the Stage C restore cluster and restored-data tree by exact environment ID. Never modify the source backup or Stage B database.
- Before any destructive rollback, verify the exact canonical path, cluster data directory, port, database name, and environment marker. If any identity check fails, abort.

## Acceptance criteria

- **Verified:** two distinct PostgreSQL clusters, ports, data directories, databases, and non-superuser app roles; both bind only to loopback and cross-cluster app-role authentication is rejected.
- **Verified (2026-12-01):** distinct Windows virtual service accounts `NT SERVICE\PersistGuardStageB` and `NT SERVICE\PersistGuardStageC`, unrestricted service SIDs, and per-environment filesystem ACLs. Each PostgreSQL postmaster process owner matches its dedicated service account. Each account has modify access only to its own cluster/log directories and read/execute access to its own environment path; neither service account is granted access to the other environment or either private credential directory.
- **Verified:** Stage B source commit and SHA-256 artifact manifest; migrations current with no drift.
- **Partial:** Stage C synthetic-only backup hash, restore report, and all public-table row counts match. Representative non-synthetic backup and cross-store consistency remain pending.
- **Documented:** target-specific rollback procedures; destructive rollback rehearsal remains pending.
- No operational drill is run before all criteria pass and the owner separately authorizes it.

## Initial blockers before provisioning (historical; superseded by execution results below)

- Existing PostgreSQL cluster ownership/port binding must be verified before selecting new ports.
- Stage C representative backup source and approval are missing.
- Candidate build artifact and candidate API/listener identity have not been produced.
- Dedicated cluster/database provisioning and role isolation have not yet been executed.


## 2026-12-01 provisioning execution results

- Stage B PostgreSQL 18.6 cluster: `127.0.0.1:55432`, data directory under `StageB-Candidate-20261201-0922/database/cluster`, database `persistguard_stageb_20261201`, app role `persistguard_stageb_app`.
- Stage C PostgreSQL 18.6 cluster: `127.0.0.1:55433`, data directory under `StageC-Restore-20261201-0922/database/cluster`, database `persistguard_stagec_20261201`, app role `persistguard_stagec_app`.
- Both use SCRAM-SHA-256, separate bootstrap/app roles, and loopback-only listeners. App roles have no superuser, CREATEDB, CREATEROLE, or replication privileges. Cross-cluster role authentication was rejected.
- Stage B database is currently verified at `0029_alert_assignment_evidence`; the cluster manifest was reconciled on 2026-12-05 after read-only identity/schema verification. Existing candidate source archive, agent/gateway binaries, and dashboard build retain their own recorded source commits and SHA-256 manifest; this mTLS acceptance did not rebuild or replace those artifacts.
- Stage C restored a Stage B synthetic-only custom-format backup. All 21 public table row counts match; Alembic head/check pass. Backup SHA-256 and restore evidence are in the Stage C target.
- Both clusters run as separate Windows virtual service accounts with verified process ownership and per-environment ACLs. Services are demand-start/manual; no automatic startup was configured.
- Stage B candidate API is running on `127.0.0.1:18000`; `/healthz` and `/readyz` return HTTP 200. Synthetic Nginx 1.30.8 to FastAPI mTLS/API acceptance passed 17/17 against the Stage B 0029 schema, with fixtures removed and baseline counts restored. A representative approved non-synthetic backup, real Windows agent acceptance, and controlled operational/rollback acceptance remain pending. No production-data restore or deployment drill was performed.



## Current blockers and next actions

1. **Stage B runtime (STARTUP VERIFIED; INTEGRATION PARTIAL):** the historical launcher/database/port mismatch is resolved for the Windows candidate. Read-only verification confirms database `persistguard_stageb_20261201`, role `persistguard_stageb_app` (non-superuser), PostgreSQL `127.0.0.1:55432`, and Alembic `0029_alert_assignment_evidence`. Candidate API `/healthz` and `/readyz` return HTTP 200 on `127.0.0.1:18000`; isolated Nginx 1.30.8 to FastAPI synthetic mTLS/API acceptance passed 17/17. Remaining: real Windows agent enrollment/DPAPI/mTLS, live agent job lifecycle, application Windows service lifecycle, and operational/rollback acceptance. The platform-neutral configuration contract remains open for non-Windows support.
2. **Stage C representative source:** obtain separate approval for a representative non-synthetic backup set and its provenance. The current synthetic backup proves schema/data restore mechanics only.
3. **Recovery/rollback acceptance:** verify cross-store consistency for an approved representative backup and conduct a separately authorized non-destructive rollback rehearsal. The 2026-12-05 mTLS preflight was not a deployment or rollback drill.
