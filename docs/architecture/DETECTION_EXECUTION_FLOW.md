# Detection Execution Flow Architecture

## Sequence

```mermaid
flowchart LR
  A[Scan queue API] --> B[Agent Gateway dispatch]
  B --> C[Endpoint persistence collectors]
  C --> D[Agent result upload]
  D --> E[Backend assessment and scoring]
  E --> F[Built-in and enabled custom detection rules]
  F --> G[Alert and case evidence]
```

The case Executions tab renders this logical scan-to-detection path. It groups case-finding snapshots by their existing `scan_job_id` and enriches each unique job with the existing tenant-scoped `GET /api/scan-jobs/{job_id}` response. The dashboard uses the persisted scan status, scan type, and job creation timestamp to show lifecycle state. It does not retrieve raw inventory to draw the flow.

## Status mapping

| Persisted scan status | Flow presentation |
|---|---|
| `queued` | Scan queue active; later stages pending |
| `dispatched`, `acknowledged`, `running` | Queue and dispatch complete; endpoint collection active |
| `uploading` | Collection complete; result upload active |
| `analyzing` | Upload complete; backend assessment active |
| `completed` | All stages complete |
| `partial` | Endpoint collection partial; assessment, rule evaluation, and linked case evidence complete |
| `failed` | Collection failed; downstream stages pending |
| `canceled` | Dispatch canceled; downstream stages pending |
| unavailable/unknown | Reference-stage labels; status unavailable |

## Trust and scope

- Case findings are already scoped by the case's authenticated organization.
- `GET /api/scan-jobs/{job_id}` independently scopes the job to the authenticated organization; a cross-tenant job is not disclosed.
- The client does not use a tenant ID supplied by the browser to broaden access.
- The flow is a workflow visualization, not process telemetry. Current persistence collectors inventory Registry, Scheduled Tasks, Services, and Startup Folders; they do not capture a Windows process parent/child tree for this screen.
- No database migration or new backend route is required. The UI uses existing API contracts.

## Motion contract

The connector gradient and small particle animate continuously to show direction. Reduced-motion preference disables both animations. Narrow viewports use a labelled horizontal scroll container rather than compressing stage labels.
