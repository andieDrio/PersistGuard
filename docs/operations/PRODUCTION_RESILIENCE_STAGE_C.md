# Stage C synthetic restore — preliminary evidence

The owner authorized continuing the recommended work. On 2026-11-29, a
single-use local experiment created two fresh, temporary PostgreSQL 18 clusters
bound to loopback on distinct ports 61177 and 61178. Both connections were
verified as database/user `persistguard_regression` and non-superuser before
fixture data was written. Neither cluster was the existing lab database. They
were stopped and their temporary files removed after the experiment.

The source contained synthetic organizations, Admin users, endpoints, completed
scans, generated and suppressed alert decisions, evidence and audits. A
custom-format `pg_dump` was restored with `pg_restore --no-owner --exit-on-error`
to the freshly created target. Seven full-table JSON snapshots (organizations,
users, endpoints, scan jobs, alert evaluations, detection alerts and audit events)
matched between source before backup, source after restore and restored target.
This comparison included the synthetic suppression policy and saved evidence.
The experiment also copied a synthetic encrypted credential/session store and
its synthetic key: the restored store loaded the original session and validated
the synthetic password, while a wrong or missing key failed closed.

Observed database restore command time was **0.187 seconds**, with snapshot age
**0.438 seconds** at completion of the checks. These are measurements for a
small local synthetic fixture, not deployment RTO or RPO. The source was not
modified between the pre-backup snapshot and the comparison; fixture cleanup
occurred afterward. No production keys, live database, or existing VM was used.

An additional independent synthetic drill created new loopback clusters on ports
59775 and 59776 and verified both non-superuser database identities. It backed up
four synthetic browser accounts and a valid session, then restored the database,
encrypted authentication store and key to the fresh target. API tests using the
restored data passed: the existing session resumed; Super Admin, Analyst, Viewer
and another tenant's Admin could sign in with their original roles; a Viewer was
denied another tenant and a policy write; and logout invalidated session replay.
The source and target were stopped and the temporary data removed afterward.
These were in-process API tests, not a browser or networked deployment drill.

An additional local experiment verified a PostgreSQL exported snapshot while a
separate transaction committed a synthetic parent/child pair. A custom-format
dump using that snapshot restored the pre-commit pair of tables consistently;
the source retained the subsequently committed pair. Source and fresh target
were isolated loopback clusters on ports 58365 and 58366, both verified as the
dedicated non-superuser regression identity. A synthetic backup directory had
inheritance disabled and explicit FullControl entries for the current operator
and SYSTEM; the backup file's ACL was checked to contain no other principals.
The first attempt failed because Windows PowerShell could not load its security
module; the PowerShell 7 rerun passed. The temporary clusters and files were
removed. The ACL check inspected rules; it did not impersonate another account.

This is preliminary, not full Stage C acceptance. The concurrent snapshot test
used two synthetic tables; it did not prove consistency between PostgreSQL and
the separately stored authentication files, or verify a production backup or
operator recovery on a separate host. The ACL test did not prove access denial
for every other principal or validate production ACLs. Restoration of a
representative dataset and a production recovery procedure remain unverified.


## 2026-12-01 local restore-target discovery (read-only; pre-provisioning baseline superseded by later execution results)

A read-only inventory of `%LOCALAPPDATA%\PersistGuard` found no files with database/archive extensions (`.dump`, `.backup`, `.sql`, `.pgdump`, `.tar`, `.zip`, `.7z`, or `.bak`) in the inspected PersistGuard data tree. The `backups` directory contains named source-code snapshots and should not be treated as a representative database backup. No `%LOCALAPPDATA%\PersistGuard\StageC-Restore` directory exists.

The previous Stage C experiments documented above used disposable loopback PostgreSQL clusters and synthetic fixtures; those clusters and temporary files were removed after each experiment. Their historical port numbers are not current restore targets. No current restore destination, representative backup set, integrity manifest, cross-store consistency package, or separate-host recovery owner was identified.

**Historical disposition at discovery time:** Stage C had no restore target or representative backup. A new Stage C target and synthetic-only restore were provisioned later; production/representative recovery remains PRELIMINARY / NOT ACCEPTED. See the later provisioning section below.


## 2026-12-01 isolated restore-target provisioning

A new empty filesystem scaffold is created at `%LOCALAPPDATA%\PersistGuard\StageC-Restore-20261201-0922`. No representative backup, database cluster, restore, or integrity evidence exists yet. See [Stage environment provisioning](STAGE_ENVIRONMENT_PROVISIONING.md) and the target's `ENVIRONMENT.md`. Stage C remains PRELIMINARY / NOT ACCEPTED; no restore drill was run.


## 2026-12-01 isolated cluster and candidate preparation

PostgreSQL 18.6 clusters are running on loopback-only ports 55432 (Stage B) and 55433 (Stage C). Each has its own data directory, database, bootstrap role, and non-superuser application role. SCRAM-SHA-256 is configured for host/local authentication and password encryption. Application identities, data directories (via bootstrap role), ports, listen addresses, and role privilege flags were verified; cross-cluster app-role authentication was rejected. Credential passfiles are protected under each target's `database/private/` directory and are not in the repository.

Stage B was migrated to `0024_alert_suppression (head)` with no Alembic drift. It contains only synthetic fixtures: one organization, user, endpoint, case, and completed scan job. Candidate artifacts include a committed source archive, Windows agent/gateway binaries, and dashboard production build; SHA-256 values are in `artifacts/build-manifest.json`. Build source commit: `ab3ee70647eb7c3c363db05a8e5f5c9b3b1eea3d`. Dashboard API rewrite target is the isolated placeholder `http://127.0.0.1:18000`; no application runtime was started.

Stage C's input backup was generated from the Stage B synthetic database, not from production. The custom-format archive's SHA-256 is in `backup-input/backup-manifest.json` and the archive is marked read-only. Restore completed into the Stage C database. Row counts match across all 21 public tables, including the five seeded fixture rows; Stage C Alembic current is `0024_alert_suppression (head)` and Alembic check reports no drift. See `evidence/restore-validation.json`.

**Historical isolation note (superseded 2026-12-01):** at initial provisioning both PostgreSQL processes used the interactive Windows account. Separate virtual service identities and per-environment ACLs were subsequently provisioned and verified below. Stage C representative non-synthetic backup and production recovery acceptance remain pending.


## 2026-12-01 Windows service identity and restore-target ACL verification

Stage C PostgreSQL runs as the distinct virtual account `NT SERVICE\PersistGuardStageC` through demand-start service `PersistGuardStageC` (service SID type UNRESTRICTED). The postmaster process owner was verified from Windows; listener is loopback-only on port 55433. Stage B independently runs as `NT SERVICE\PersistGuardStageB` through its own service. Stage C's service account has Modify access only to its own cluster data and logs and read/execute on its own environment path. It has no ACE on Stage B's root or either private credential directory. Stage B's service account likewise has no ACE on Stage C's root. Both app roles authenticated only to their own cluster. Alembic head/check and the Stage C synthetic-only restore row-count verification remain passing. Service startup type is demand-start/manual; automatic startup/reboot persistence is not yet configured or tested. This remains synthetic restore evidence only, not production recovery acceptance.
