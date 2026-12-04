# Custom Detection Rule Management

Status: Implemented in the dashboard source; active Stage B Candidate deployment not changed by this source-only pass.

## User workflow

- **New rule** and **Edit** open the shared modal dialog. The inline editor is no longer used.
- The operator must run **Test Rule** before **Save draft** becomes available. The preview reports the matched sample count and identifies each matching/non-matching sample.
- A rule with no matching sample may be saved as a draft, but it remains untested and cannot be enabled. The server repeats the sample evaluation during create/update; only a positive match sets `tested=true`.
- Editing a saved, unchanged rule runs the persisted-rule test endpoint so the tested state is recorded against its current revision. Editing the definition previews the modified rule and submits the same samples with the save request.
- **Enable** and **Disable** require an explicit confirmation dialog. Enabling publishes the tested draft version when it differs from the published version.
- **Delete** is available only after the rule is disabled. Confirmation warns that the rule and its published version history will be permanently removed. Existing scan/evidence records are not rewritten by this action.
- Version history, YAML import/export, and rollback remain available. Rollback uses the same confirmation dialog.

## Notifications and visual behavior

- Success, informational, and error feedback use the existing global toast notification system. No separate SweetAlert package or parallel notification stack is introduced.
- Confirmation and editor surfaces use the shared native dialog foundation and shared modal styles.
- The four Investigations summary ClassCards remain exactly 48px high with 16px horizontal container inset and a 10px inter-card gap. The outer Investigations panel has a 700px minimum height; the alert pagination is pushed to the lower edge so the panel bottom border sits lower in the workspace.

## Access and data behavior

- Rule create, preview, edit, enable, disable, import, export, rollback, and delete are administrator-only.
- Every rule lookup/mutation is constrained to the authenticated organization. Mutations require the current optimistic-lock revision.
- Deletion is rejected while the rule is enabled. Deleting a disabled rule cascades its published-version rows; the audit event remains recorded.
- No database schema migration is required for this feature.

## Verification references

- API contract: `../api/DETECTION_RULES.md`.
- Security boundary: `../security/CUSTOM_DETECTION_RULES.md`.
- Lifecycle flow: `../architecture/DETECTION_RULE_LIFECYCLE.md`.
- Regression procedure: `../testing/DETECTION_RULES_REGRESSION.md` and `../testing/MANUAL_GUI_TESTING.md`.
