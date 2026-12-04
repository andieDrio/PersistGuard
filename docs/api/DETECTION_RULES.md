# Detection Rules API Contract

All routes are under `/api/detection-rules`. Mutating and testing operations require an authenticated administrator and are scoped to the administrator's organization. Rule mutations use the `revision` field for optimistic concurrency.

| Method and path | Purpose | Request / response notes |
|---|---|---|
| `GET /` | List tenant rules | Returns `can_manage` and the tenant's rule summaries. |
| `POST /test` | Preview an unsaved definition | Accepts the rule definition plus 1–20 samples; returns `matched_indices`. Does not persist a rule. Records `detection_rules.test_draft`. |
| `POST /` | Create a draft | Accepts a rule definition and optional 1–20 samples. When samples are supplied, the server re-evaluates them and sets `tested` only when at least one matches. Returns 201. |
| `PUT /{rule_id}` | Edit a draft | Requires `revision`; optional samples are re-evaluated against the updated definition. Definition changes increment the draft version and revision. |
| `POST /{rule_id}/test` | Test a saved revision | Requires `revision` and samples; returns the updated rule summary and `matched_indices`. |
| `PUT /{rule_id}/activation` | Enable/publish or disable | Requires `revision` and `enabled`. Enabling requires `tested=true`; a pending draft is copied to a published version. |
| `DELETE /{rule_id}?revision=N` | Permanently delete a disabled rule | Requires the current revision. Enabled rules return 409. Success returns a JSON body with `deleted=true` and records `detection_rules.delete`. Published-version rows cascade with the rule. |

## Error behavior

- `403`: caller is not an administrator.
- `404`: rule does not exist in the caller's organization.
- `409`: stale revision, enabled-rule deletion, or attempt to enable an untested rule.
- `422`: invalid definition, sample count, sample data, or revision query.

## Request shape for draft preview/save

```json
{
  "name": "Fixture service persistence",
  "source": "services",
  "field": "command",
  "pattern": "fixture-agent.exe",
  "score": 40,
  "samples": [
    { "path": "FixtureAgent", "command": "C:\\Fixtures\\fixture-agent.exe" },
    { "path": "Ordinary", "command": "C:\\Windows\\ordinary.exe" }
  ]
}
```

The preview endpoint requires `samples`; create/update allow the field to be omitted for API and YAML-import compatibility. The dashboard requires a preview before it enables Save draft, then sends the same samples for server-side re-evaluation.
