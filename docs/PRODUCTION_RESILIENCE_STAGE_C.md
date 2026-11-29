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
