# Endpoint OS Inventory and Tenant Groups

## Endpoint OS inventory

```http
GET /api/workspace?section=endpoints
```

The response includes `os_counts`, calculated from the same tenant/Platform Admin endpoint scope used by the endpoint inventory query. Counts are mutually exclusive:

- `windows`, `macos`, `linux`: workstation OS-family values
- `server`: explicitly reported `server`, `windows_server`, `linux_server`, or `macos_server` values
- `android` and `ios`: mobile OS-family values

A server endpoint is not inferred from its hostname. Server records are counted in the Server card rather than also being counted as Windows/Linux/macOS. Counts include enrolled inventory records in the selected scope, independent of current heartbeat state.

The mobile cards report records present in inventory; they do not imply that the mobile endpoint agents are functionally supported. See the [cross-platform support matrix](../operations/CROSS_PLATFORM_SUPPORT_MATRIX.md).

## Tenant creation

```http
POST /api/tenants
Content-Type: application/json

{"name":"Example Organization","category":"public"}
```

`category` accepts `public` or `private` (defaults to `private` for existing API clients). The API generates the UUID tenant ID and creation timestamp. The dashboard displays both as read-only values after the server confirms creation. Client-supplied IDs are rejected.

## Tenant groups

Groups are owned by one organization and have case-insensitive unique names within that tenant (1–100 characters).

```http
GET    /api/tenants/{tenant_id}/groups
POST   /api/tenants/{tenant_id}/groups
POST   /api/tenants/{tenant_id}/groups/{group_id}/endpoints
DELETE /api/tenants/{tenant_id}/groups/{group_id}
```

Group reads are tenant-scoped. Group creation, endpoint assignment, and deletion require tenant-admin authorization (or authorized Platform Admin access). Every mutation records an audit event. Endpoint assignment validates that every endpoint belongs to the requested tenant. A composite database foreign key on `(group_id, organization_id)` independently enforces that invariant. Deleting a group clears endpoint membership but retains endpoints and their evidence.

Endpoint inventory includes the group name. The automatic alerts API also returns `group_name` when the alert's endpoint currently belongs to a group, making the grouping visible during incident triage. Historical alerts without a current endpoint/group association return `null`.

## Migration and verification

- Alembic revision: `0025_tenant_groups_categories`
- Migration chain parent: `0024_alert_suppression`
- Offline SQL generation can validate migration compilation without connecting to a database.
- Apply the migration only to a dedicated, isolated test database before any deployment.
- Never treat successful compilation or offline SQL generation as evidence of a successful live migration.