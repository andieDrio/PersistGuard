# Custom Detection Rules Regression

## Dashboard checks

Run from `dashboard`:

```powershell
npm run typecheck
npm run test:e2e -- --grep 'Rules|rule|Alert Detection keeps alert fields inside Investigations' --workers=1
npm run build
```

The browser regression covers Test Rule before Save draft, matching-sample feedback, modal create/edit entry, enable/disable confirmation, deletion confirmation, the disable-before-delete guard, analyst/viewer read-only behavior, version rollback confirmation, 48px ClassCards, 16px horizontal inset, and the 700px Investigations panel minimum height.

## Backend checks

Run from `backend`:

```powershell
$env:PYTHONPATH = (Get-Location).Path
.\.venv\Scripts\python.exe -m pytest tests\test_rule_draft_preview.py tests\test_rule_yaml.py tests\test_detection.py -q
.\.venv\Scripts\python.exe -m pytest tests\test_detection_rules.py -q
ruff check persistguard\api.py tests\test_detection_rules.py tests\test_rule_draft_preview.py tests\test_tenant_lifecycle.py
ruff format --check tests\test_rule_draft_preview.py
```

`test_detection_rules.py` contains PostgreSQL-backed tenant isolation, administrator authorization, revision conflict, delete guard, audit, and published-version cascade coverage. It is intentionally skipped unless `PERSISTGUARD_TEST_DATABASE_URL` identifies a migrated, disposable PostgreSQL regression database. Verify the exact database name, host, role, and privileges before setting that variable. Never point it at the Stage B Candidate or a live database.

## Acceptance

- Save draft remains disabled until Test Rule has completed for the current definition and samples.
- Server-side save repeats sample matching; only a positive match permits Enable.
- Every mutation is administrator-only, tenant-scoped, and revision-checked.
- Delete is blocked for enabled rules and permanently removes the rule plus its published-version history only after confirmation.
- Notifications use the global toast system; no new alert dependency is added.
- No database migration is expected for this change.


## Verification evidence — 2026-12-05

- Dashboard: TypeScript PASS; production build PASS; full Playwright 146/146 PASS; focused rule/card regression 11/11 PASS.
- Backend: full suite 162 passed, 99 skipped, 92 subtests passed. Tenant lifecycle regression 12/12 passed after aligning test fixtures with the production UTC-date policy.
- PostgreSQL-backed rule lifecycle tests are present but were skipped because `PERSISTGUARD_TEST_DATABASE_URL` is not configured. Tenant-scoped deletion, revision conflict, audit persistence, and published-version cascade are therefore not yet database-verified in this local run.
- One non-failing notification proxy `ECONNRESET` appeared in the full browser run; isolated GUI19 rerun passed without it.
