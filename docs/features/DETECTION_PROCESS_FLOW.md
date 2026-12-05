# Case Detection Process Flow

## Purpose

The case **Executions** tab visualizes the PersistGuard scan-to-detection lifecycle for each distinct scan job referenced by the case's immutable evidence snapshots.

## Displayed stages

1. **Scan queue** — the API accepted the scan job.
2. **Agent dispatch** — the Agent Gateway dispatched the queued job to its enrolled endpoint.
3. **Endpoint collection** — the endpoint agent collected the requested persistence inventory sources.
4. **Result upload** — the agent submitted its collector report to the gateway.
5. **Backend assessment** — the backend normalized and scored the collector evidence.
6. **Detection rules** — built-in and enabled tenant detection rules evaluated the assessment.
7. **Case evidence** — the scored finding snapshot was linked to the case.

## Runtime status and evidence

- The case findings response supplies the tenant-scoped scan-job ID. The dashboard requests the existing `GET /api/scan-jobs/{job_id}` endpoint for its persisted `status`, `scan_type`, and `created_at` metadata.
- The scan-job endpoint scopes the lookup to the authenticated user's organization. The UI does not send or select an organization ID and does not read raw scan inventory for this diagram.
- The UI groups multiple artifact findings from the same scan job into one execution flow.
- `queued`, `dispatched`, `running`, `uploading`, `analyzing`, `completed`, `partial`, `failed`, and `canceled` statuses map to explicit stage states. If scan metadata is unavailable, the diagram remains a reference flow and displays **Status unavailable** rather than inventing a result.
- Evidence-linked time comes from the saved case-finding snapshot's `attached_at` value; it is not represented as the scan finish time.

## Animation and accessibility

- Connector lines animate in the direction of travel and include a small moving particle and arrowhead between stages.
- The diagram is horizontally scrollable on narrow viewports and exposes a labelled region and ordered process list to assistive technology.
- `prefers-reduced-motion: reduce` disables both the moving line and particle animations.
- The diagram describes the scan-to-detection workflow. It is **not** an endpoint process tree and does not claim parent/child process telemetry, process IDs, or live process events that the current collector does not capture.

## Related contracts and verification

- Architecture: `../architecture/DETECTION_EXECUTION_FLOW.md`.
- API: `../api/WORKSPACE_CASES.md`.
- Regression: `../testing/DETECTION_PROCESS_FLOW_REGRESSION.md`.
