# Detection Process Flow Regression

## Dashboard checks

Run from `dashboard`:

```powershell
npm run typecheck
npm run test:e2e -- --grep 'Investigations ClassCards match|Alert Detection table has horizontal inset|case Executions displays an animated detection pipeline|mobile Investigations cards match Dashboard sizing' --workers=1
npm run build
```

The Playwright coverage verifies:

- Four Investigations ClassCards match the Dashboard `.stat` card height (118px), icon size, and `14px 16px 15px` padding.
- The ClassCards group retains 16px left/right inset and responsive two-column layout.
- The embedded Alert Detection table has 16px left/right margin from the Investigations panel border.
- Case Executions groups evidence by unique scan job, retrieves its tenant-scoped scan metadata through the existing scan-job API, and renders all seven lifecycle stages.
- Partial scan status is represented as a partial collection stage; the scan type and queued timestamp come from persisted job metadata; evidence-linked time comes from `attached_at`.
- Connector lines and particles animate with small arrowheads, while `prefers-reduced-motion` disables both animations.
- The explanatory note distinguishes the scan workflow from endpoint parent/child process telemetry.

## Manual acceptance

1. Open Dashboard and measure a standard `.stat` card; open Alert Detection and confirm all four Investigations cards match its dimensions and typography.
2. Verify the Alert Detection table's scroll region has 16px left and right margins inside the panel.
3. Open a case with linked evidence and select Executions. Confirm one flow is shown per distinct scan job.
4. Verify the displayed scan type, status, and created timestamp agree with `GET /api/scan-jobs/{job_id}`. The evidence-linked timestamp must not be labelled as scan completion.
5. Confirm animated connector lines, moving particles, and arrowheads. Emulate reduced motion and verify the animations stop.
6. Open a case with no linked executions. Confirm the standard reference flow and the explicit no-linked-execution message are both visible.
7. Verify the diagram at 390px and 1440px widths. It may scroll horizontally but must not create document-level horizontal overflow.
8. Confirm no endpoint process-tree/parent-child telemetry is claimed or fabricated.

No backend restart, database change, or schema migration is required. The UI uses existing tenant-scoped endpoints.


## Local verification evidence — 2026-12-05

- `npm run typecheck`: PASS.
- `npm run build`: PASS (Next.js 16.4.6, production build compiled successfully).
- Full Playwright suite: 149/149 PASS.
- Focused Investigations/process-flow suite: 6/6 PASS.
- Isolated GUI19 shared-toast regression: 1/1 PASS.
- `git diff --check`: PASS.
- Candidate API, PostgreSQL, and Candidate Supervisor were not restarted or modified during implementation.


## Stage B Candidate UI deployment evidence — 2026-12-05

- Source commit: `56f0f539d1a389847d67c1fd3cc3cacf7a651bd4`.
- Candidate UI: `http://127.0.0.1:3432`, active Next.js build ID `Kyl_XA367NoDYddPJbmaH`, HTTP 200.
- API proxy target: `http://127.0.0.1:18000`. Unauthenticated `/pg-api/session` and `/pg-api/scan-jobs` return the expected HTTP 401 from the API, confirming the proxy reaches the Candidate API rather than the Playwright fixture port.
- Candidate API `/healthz` and `/readyz`: HTTP 200. `PersistGuardStageB` service PID remained `23900` before and after the UI deployment.
- CSS bundle: HTTP 200; contains the detection-flow animation, Dashboard-matched ClassCard, and table-inset styles. Candidate UI source hash matches the committed dashboard source.
- Stage B PostgreSQL port `55432` remained reachable. No database migration, PostgreSQL restart, API restart, or Candidate Supervisor restart occurred.
- The first staged build was rejected during proxy preflight because its Next.js rewrite manifest pointed to the Playwright fixture port `3415`. It was retained as a failed-build archive, rebuilt with explicit `PERSISTGUARD_API_URL=http://127.0.0.1:18000`, and replaced before final acceptance.
- Deployment record: `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922\artifacts\dashboard-ui-deployment-56f0f53.json`.
- GitHub Actions run #97: all six jobs succeeded; dashboard typecheck and 149/149 Playwright tests passed, with backend, gateway, supervisor, and Windows/Linux agent jobs also successful.


## Investigations fixed viewport and table-only scrolling — 2026-12-05

- Desktop-only viewport lock is applied at 681px and above. `.app-scroll` becomes non-scrollable only while the `.cases-shell` route is active; other workspace routes retain their existing scroll behavior.
- The Cases shell, workspace, and Investigations panel use a bounded flex layout. The alert table viewport receives the remaining height and uses `overflow: auto` with contained overscroll; its header remains sticky.
- Alert pagination and scan evaluation notes remain outside the table viewport and stay visible. The table retains its 16px horizontal inset and its existing wide-table horizontal scrolling.
- Mobile widths (680px and below) keep the existing page scrolling and sizing behavior.
- Regression: `tests/cases-workspace.spec.ts` creates 40 alert rows and verifies the page viewport has no scroll range, the table has a scroll range, table scrolling changes only the table's `scrollTop`, and pagination remains visible.

Verification:

```powershell
npm run typecheck
npm run test:e2e -- --grep 'Investigations locks the workspace viewport and scrolls only inside the alert table' --workers=1
npm run test:e2e -- --workers=1
$env:PERSISTGUARD_API_URL='http://127.0.0.1:18000'
npm run build
```

Latest result: typecheck PASS, Playwright 150/150 PASS, production build PASS.


## Stage B Candidate deployment — 2026-12-05

- Active Candidate UI: `http://127.0.0.1:3432`, production build ID `bENKkfVjBsl-qwQGAbi2O`, HTTP 200.
- Production CSS bundle returned HTTP 200 and contains the desktop-only Cases viewport lock and contained table scrolling rules.
- Candidate API proxy still targets `http://127.0.0.1:18000`; unauthenticated session probe returned expected HTTP 401.
- `PersistGuardStageB` API service PID remained `23900`; `/healthz` and `/readyz` both returned HTTP 200.
- Stage B PostgreSQL port `55432` remained reachable. No database migration, PostgreSQL restart, API restart, or Candidate Supervisor restart occurred.
- Previous UI production build retained at `%LOCALAPPDATA%\PersistGuard\StageB-Candidate-20261201-0922\application\dashboard-ui\.next.rollback-scroll-lock` for rollback.
- Verification: TypeScript PASS; Playwright 150/150 PASS; production build PASS; deployment HTTP/CSS/API/database preflight PASS.
