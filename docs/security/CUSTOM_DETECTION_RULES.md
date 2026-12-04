# Custom Detection Rule Security Controls

## Authorization and tenant isolation

- Only authenticated administrators may create, preview, edit, test, publish, disable, import, export, roll back, or delete custom rules.
- Rule mutation queries include both the rule identifier and the authenticated organization identifier. A rule from another tenant is treated as not found.
- Revision checks prevent stale edit, activation, rollback, and delete operations from silently overwriting a newer state.
- Analysts and Viewers retain read-only access to the rule list and published version history; the dashboard does not render mutation controls for them.

## Test-before-enable

- The unsaved preview endpoint requires an administrator and a bounded sample list (1–20).
- Preview does not persist the unsaved rule. The save endpoint repeats sample matching server-side and sets `tested` only when a sample matches.
- Activation rejects a rule whose current draft is not tested. A changed definition clears the prior tested state unless the submitted samples produce a new match.

## Destructive deletion

- An enabled rule cannot be deleted. It must first be disabled through the explicit confirmation flow.
- Delete requires the current revision and a second confirmation in the dashboard. The confirmation states that the rule and published-version history are permanently removed.
- The rule and its published-version rows are deleted in one database transaction. A `detection_rules.delete` audit event is recorded with the tenant, actor, target, and result. Existing scan/evidence records are not rewritten by this operation.

## Notifications

- The dashboard reuses the global toast notification system for success, information, and error feedback. It does not add a third-party alert dependency or create a parallel notification store.

## Verification boundary

The local browser and pure backend matcher tests do not replace the PostgreSQL-backed tenant-isolation, audit, cascade, and revision integration test. That test requires an explicitly configured disposable `PERSISTGUARD_TEST_DATABASE_URL`; it was not run when that variable was absent. No live database or running service was accessed for this change.
