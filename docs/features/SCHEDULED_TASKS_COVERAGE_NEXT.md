# Scheduled Tasks coverage — next verification

The capability catalog distinguishes Windows Scheduled Task persistence
(`D-T1053.005`, Partial) from Scheduled Task execution (`C-T1053.005`, Planned).
Existing inventory and baseline comparisons support persistence investigation;
they do not prove that a task executed or was malicious.

The owner authorized continued improvement and testing. Before expanding
coverage, use an independently identified non-production Windows endpoint and
define its permitted synthetic task, test tenant, time window and cleanup owner.
Do not change the existing live VM or create persistence on it. Preserve the
agent's existing read-only collection and tenant/device authentication boundary.

## Evidence and negative controls

1. Capture a baseline inventory and collector status. A successful collection
   must identify the task path and stored action attributable to the certified
   endpoint, and preserve the scan ID and collection status. A task missing from
   incomplete coverage is not evidence of absence.
2. On the approved disposable endpoint only, create a clearly named benign task
   using an approved harmless action. Collect again and match task identity,
   action, endpoint and scan time. Verify a new-entry signal only where the
   comparison inputs and collector completeness permit it. Repeat an unchanged
   scan as a negative control; it should not be labeled new.
3. Disable or remove the synthetic task and collect again; record what inventory
   actually shows and any unsupported deletion inference. Clean up the test task
   and verify the endpoint's original state. Include an unrelated task and a
   separate tenant as negative controls; neither should gain the test finding.
4. For execution coverage, first specify a trusted event source, event identity,
   collection permissions, timestamp and endpoint attribution, bounded handling
   of missing/delayed events, and a benign execution/never-executed control.
   Current inventory is insufficient to mark execution covered. Do not add a
   score or upgrade coverage based solely on task registration or inventory.

Record raw sensitive material only in protected local test evidence, and publish
sanitized outcome, collector status, timestamps, technique/use-case ID and
reproducible reference in the capability matrix. Any implementation must follow
the documented agent/gateway trust boundary, existing role and tenant checks,
and Windows integration/rollout runbooks. Product fixture evidence and actual
endpoint validation remain separate. No new telemetry, detection or coverage
classification is claimed by this plan.
