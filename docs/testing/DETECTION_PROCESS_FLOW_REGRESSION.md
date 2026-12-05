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
