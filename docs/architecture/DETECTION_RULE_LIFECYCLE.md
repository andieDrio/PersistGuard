# Custom Detection Rule Lifecycle

This document supplements the root architecture baseline with the lifecycle for tenant-scoped custom persistence rules.

```mermaid
flowchart TD
  A[Admin opens New or Edit modal] --> B[Define rule and sample inventory]
  B --> C[Test Rule preview]
  C --> D{Any sample matched?}
  D -->|No| E[Show no-match result]
  E --> F[Save as untested draft only]
  D -->|Yes| G[Save draft with server-side re-evaluation]
  G --> H[Draft marked tested]
  H --> I{Enable requested?}
  I -->|Yes| J[Confirm and publish draft version]
  I -->|No| K[Keep draft disabled]
  J --> L[Future scan assessments use published version]
  L --> M[Disable before Delete]
  M --> N[Confirm permanent deletion]
  N --> O[Delete rule and cascade published versions; retain audit]
```

## Persistence boundaries

- The draft preview endpoint evaluates the submitted definition and samples without creating a `DetectionRule` row. It records a `detection_rules.test_draft` audit event.
- Create/update accepts the tested sample set and repeats the same matcher server-side. A matching sample is required for the persisted `tested` flag used by activation.
- Publishing snapshots the current draft into `PublishedDetectionRule`; existing published versions remain versioned until a confirmed rollback or permanent rule deletion.
- Delete is allowed only for disabled rules. The database foreign key cascades published-version rows. The deletion audit event is written in the same transaction; previous scan/evidence records are not rewritten.
- No schema migration is introduced. The existing `published_detection_rules.rule_id` foreign key already declares `ON DELETE CASCADE`.
