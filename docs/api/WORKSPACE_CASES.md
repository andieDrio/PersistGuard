# Workspace Cases and Scan Execution API

## Case evidence

`GET /api/workspace/cases/{case_id}/findings` returns the tenant-scoped evidence snapshots linked to the authenticated user's case. Each item includes:

- `id`, `scan_job_id`, `source`, and `artifact_index` identifying the immutable finding link.
- `evidence` containing the saved finding snapshot.
- `attached_at` identifying when the evidence snapshot was linked to the case.

The response does not include raw scan inventory or a process tree.

## Scan-job metadata

`GET /api/scan-jobs/{job_id}` returns the existing `ScanJobSummary` fields: `id`, `organization_id`, `endpoint_id`, `scan_type`, `status`, `created_at`, and `schedule_id`. The route filters by both `job_id` and the authenticated user's `organization_id`; a scan from another tenant returns 404.

The case Executions UI uses only `scan_type`, `status`, and `created_at` from this response. It does not display organization or endpoint identifiers in the process diagram, and it does not request `/result` or `/assessment` to construct the flow.

No API schema change or database migration is introduced for the process-flow visualization.
