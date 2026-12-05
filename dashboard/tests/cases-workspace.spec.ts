import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("linked case evidence opens a structured immutable snapshot detail", async ({ page }) => {
  const finding = {
    id: "finding-structured-01",
    scan_job_id: "scan-job-1234567890",
    source: "services",
    artifact_index: 2,
    attached_at: "2026-12-02T07:30:00Z",
    evidence: {
      attack_technique: "T1543.003",
      service_name: "Updater",
      command: "powershell.exe -EncodedCommand FIXTURE",
      missing_value: null,
      nested: { state: "stopped" },
    },
  };
  await page.route("**/pg-api/workspace/cases/*/findings", async route => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([finding]) });
  });
  await connect(page, "analyst", "/#alerts");
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  await page.getByRole("button", { name: "Create case", exact: true }).click();
  const create = page.getByRole("dialog");
  await create.getByLabel("Case Name").fill("Evidence detail rendering fixture");
  await create.getByRole("button", { name: "Create case", exact: true }).click();
  await page.getByRole("button", { name: "Open Case", exact: true }).click();
  const detail = page.getByRole("dialog", { name: /Evidence detail rendering fixture/ });
  await detail.getByRole("button", { name: /Issues & Insights/ }).click();
  await detail.getByRole("button", { name: /services.*Artifact #2/ }).click();
  const panel = detail.getByRole("region", { name: "Evidence snapshot details" });
  await expect(panel.getByText("Evidence source", { exact: true })).toBeVisible();
  await expect(panel.getByText("services", { exact: true })).toBeVisible();
  await expect(panel.getByText("Artifact index", { exact: true })).toBeVisible();
  await expect(panel.getByText("scan-job-1234567890", { exact: true })).toBeVisible();
  await expect(panel.getByText("Dec 2, 2026", { exact: false })).toBeVisible();
  await expect(panel.getByText("T1543.003", { exact: true })).toBeVisible();
  await expect(panel.getByText("Missing in original snapshot", { exact: true })).toBeVisible();
  await expect(panel.getByText(/Raw JSON|\{/)).toHaveCount(0);
});

test("analyst can create a case, open its details, and navigate Issues and Executions", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Alert Detection", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Create case", exact: true }).click();
  const create = page.getByRole("dialog");
  await create.getByLabel("Case Name").fill("IOC investigation 185.199.108.153");
  await create.getByRole("button", { name: "Create case", exact: true }).click();
  await expect(page.locator("table")).toHaveCount(1);
  await expect(page.locator("table tbody tr[data-record-type=\"case\"]")).toHaveCount(1);
  await expect(page.locator("table tbody tr[data-record-type=\"case\"] td")).toHaveCount(12);
  const caseRow = page.locator('table tbody tr[data-record-type="case"]');
  const caseDescription = caseRow.locator("td").nth(2);
  await expect(page.getByRole("columnheader", { name: "MITRE ATT&CK", exact: true })).toBeVisible();
  await expect(caseDescription.locator("a, button, small")).toHaveCount(0);
  const caseStatus = caseRow.getByLabel("Case status for IOC investigation 185.199.108.153");
  await expect(caseStatus).toBeVisible();
  await expect(caseStatus).toHaveClass(/case-status-select/);
  await expect(caseStatus.locator("option")).toHaveText(["New", "In Progress", "Resolved"]);
  const statusResponses: number[] = [];
  page.on("response", response => { if (response.url().includes("/workspace/cases/") && response.request().method() === "PATCH") statusResponses.push(response.status()); });
  await caseStatus.selectOption("in_progress");
  await expect.poll(() => statusResponses.length).toBe(1);
  expect(statusResponses).toEqual([200]);
  await expect(caseStatus).toHaveValue("in_progress");
  await expect(caseRow.getByRole("button", { name: "Open Case", exact: true })).toBeVisible();
  await expect(caseRow.getByRole("button", { name: /Evidence/i })).toHaveCount(0);
  await page.getByRole("button", { name: "Open Case", exact: true }).click();
  const detail = page.getByRole("dialog", { name: /IOC investigation 185\.199\.108\.153/ });
  await expect(detail.getByText("Case Description", { exact: true })).toBeVisible();
  await expect(detail.getByText("Creation Date", { exact: true })).toBeVisible();
  await expect(detail.getByText("Case Domain", { exact: true })).toHaveCount(0);
  await detail.getByRole("button", { name: /Issues & Insights/ }).click();
  await expect(detail.getByRole("heading", { name: "Issues & linked evidence" })).toBeVisible();
  await detail.getByRole("button", { name: /Executions/ }).click();
  await expect(detail.getByRole("heading", { name: "Executions", exact: true })).toBeVisible();
  await expect(detail.getByText("No scan executions are linked through case evidence.", { exact: true })).toBeVisible();
  await expect(detail.getByRole("list", { name: "Detection process flow reference" })).toBeVisible();
  await expect(detail.getByText("Reference flow · no linked scan", { exact: true })).toBeVisible();
});

test("Alert Detection keeps alert fields inside Investigations and removes the separate alert summary", async ({ page }) => {
  await connect(page, "analyst", "/#cases");
  await expect(page.getByRole("heading", { name: "Alert Detection", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Alerts", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Alert Detection", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Automatic alerts", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Back to Alert Detection", exact: true })).toHaveCount(0);
  const investigations = page.getByRole("region", { name: "Investigation cases" });
  await expect(investigations.getByRole("heading", { name: "Investigations", exact: true })).toBeVisible();
  await expect(investigations.getByRole("button", { name: "Create case", exact: true })).toBeVisible();
  await expect(investigations).toHaveCSS("margin-left", "0px");
  await expect(investigations).toHaveCSS("margin-right", "0px");
  const metricsContainer = investigations.locator(".cases-metrics");
  const metrics = investigations.locator(".cases-metric");
  await expect(metrics).toHaveCount(4);
  await expect(metrics.locator("svg")).toHaveCount(4);
  await expect(metrics.first().locator(".stat-icon")).toHaveCSS("width", "31px");
  await expect(metricsContainer).toHaveCSS("padding-left", "16px");
  await expect(metricsContainer).toHaveCSS("padding-right", "16px");
  await expect(metrics.first()).toHaveCSS("height", "118px");
  await expect(investigations).toHaveCSS("min-height", "0px");
  await expect(investigations).toHaveCSS("flex-grow", "1");
  await expect(investigations.locator(".cases-workspace")).toHaveCount(0);
  await expect(page.locator("#cases")).toHaveCSS("max-width", "none");
  await expect(investigations.getByRole("button", { name: "Suppression settings", exact: true })).toHaveCount(0);
  await expect(investigations.getByRole("button", { name: "Refresh alerts", exact: true })).toHaveCount(0);
  await expect(investigations.getByLabel("Search cases")).toHaveCount(0);
  await expect(investigations.getByText(/\d+ investigations/, { exact: true })).toHaveCount(0);
  const severityFilter = investigations.getByLabel("Alert severity");
  await expect(severityFilter).toHaveCSS("font-size", "15px");
  await expect(severityFilter).toHaveCSS("background-position", "calc(100% - 8px) 50%");
  const unifiedTable = investigations.locator("table");
  await expect(unifiedTable).toHaveCount(1);
  const expectedColumns = ["Alert ID", "HostName", "Alert Description", "MITRE ATT&CK", "Alert Status", "Detected (PST)", "Creation Date / Time", "Assignee", "Alert Severity", "Severity", "Resolution SLA", "Actions"];
  await expect(unifiedTable.locator("tbody tr[data-record-type='alert'] td")).toHaveCount(12);
  await expect(unifiedTable.locator("thead th")).toHaveText(expectedColumns);
  await expect(unifiedTable.getByRole("row").filter({ hasText: "Persistence detection" })).toBeVisible();
  await expect(unifiedTable.getByRole("button", { name: "View evidence", exact: true })).toBeVisible();
  await expect(investigations.getByRole("contentinfo", { name: "Alert pagination" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Alert detections" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Tenant-wide historical suppression total" })).toHaveCount(0);
  await expect(page.locator(".alerts-embedded > .stats")).toHaveCount(0);
  await expect(page.locator(".alerts-embedded")).toHaveAttribute("data-refresh-interval", "900000");
});

test("automatic alert refresh runs every 15 minutes rather than every few seconds", async ({ page }) => {
  await page.clock.install();
  let alertReads = 0;
  await page.route("**/pg-api/alerts?*", async route => {
    alertReads += 1;
    await route.continue();
  });
  await connect(page, "analyst", "/#cases");
  await expect.poll(() => alertReads).toBe(1);
  await expect(page.locator(".alerts-embedded")).toHaveAttribute("data-refresh-interval", "900000");
  await page.clock.fastForward(899_999);
  expect(alertReads).toBe(1);
  await page.clock.fastForward(1);
  await expect.poll(() => alertReads).toBe(2);
});

test("mobile Investigations cards match Dashboard sizing and remain inset from the panel border", async ({ page }) => {
  await connect(page, "analyst", "/#cases");
  await page.setViewportSize({ width: 390, height: 844 });
  const investigations = page.getByRole("region", { name: "Investigation cases" });
  const metrics = investigations.locator(".cases-metric");
  await expect(metrics).toHaveCount(4);
  for (const card of await metrics.all()) await expect(card).toHaveCSS("min-height", "118px");
  await expect(investigations.locator(".cases-metrics")).toHaveCSS("padding-left", "16px");
  await expect(investigations.locator(".alerts-embedded .alert-queue-panel .table-scroll")).toHaveCSS("margin-left", "16px");
  await expect(investigations.locator(".alerts-embedded .alert-queue-panel .table-scroll")).toHaveCSS("margin-right", "16px");
  await expect(investigations).toHaveCSS("min-height", "700px");
});

test("Investigations ClassCards match the Dashboard card dimensions", async ({ page }) => {
  await connect(page, "analyst", "/#dashboard");
  const dashboardCard = page.locator(".stats .stat").nth(1);
  await expect(dashboardCard).toBeVisible();
  const dashboardHeight = await dashboardCard.evaluate(element => element.getBoundingClientRect().height);

  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  const investigations = page.getByRole("region", { name: "Investigation cases" });
  const cards = investigations.locator(".cases-metric");
  await expect(cards).toHaveCount(4);
  const investigationHeight = await cards.first().evaluate(element => element.getBoundingClientRect().height);
  expect(investigationHeight).toBe(dashboardHeight);
  await expect(cards.first()).toHaveCSS("padding", "14px 16px 15px");
});

test("Alert Detection table has horizontal inset from the Investigations panel border", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  const tableViewport = page.locator(".alerts-embedded .alert-queue-panel .table-scroll");
  await expect(tableViewport).toBeVisible();
  await expect(tableViewport).toHaveCSS("margin-left", "16px");
  await expect(tableViewport).toHaveCSS("margin-right", "16px");
});
test("Investigations locks the workspace viewport and scrolls only inside the alert table", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const alerts = Array.from({ length: 40 }, (_, index) => ({
    id: `alert-scroll-${index}`,
    alert_id: `AID-${String(index + 100).padStart(4, "0")}`,
    hostname: `endpoint-${index}.persistguard.test`,
    attack_techniques: [],
    status: "new",
    detected_at: "2026-12-05T00:00:00Z",
    created_at: "2026-12-05T00:00:00Z",
    assignee_name: null,
    severity: "medium",
    revision: 1,
  }));
  await page.route("**/pg-api/alerts?*", async route => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ alerts, total: alerts.length, page_size: 50, offset: 0, counts: { new: alerts.length, in_progress: 0, resolved: 0 }, suppressed_total: 0, last_evaluated_at: null, can_manage: false }) });
  });
  await connect(page, "analyst", "/#cases");
  const investigations = page.getByRole("region", { name: "Investigation cases" });
  const tableViewport = investigations.locator(".alerts-embedded .alert-queue-panel .table-scroll");
  await expect(tableViewport.locator("tbody tr[data-record-type='alert']")).toHaveCount(40);
  await expect(investigations.getByRole("contentinfo", { name: "Alert pagination" })).toBeVisible();
  await expect(page.locator(".app-scroll")).toHaveCSS("overflow", "hidden");
  await expect(tableViewport).toHaveCSS("overflow-y", "auto");
  const dimensions = await page.evaluate(() => {
    const viewport = document.querySelector(".app-scroll") as HTMLElement;
    const table = document.querySelector(".alerts-embedded .table-scroll") as HTMLElement;
    return { pageClientHeight: viewport.clientHeight, pageScrollHeight: viewport.scrollHeight, tableClientHeight: table.clientHeight, tableScrollHeight: table.scrollHeight, initialPageScrollTop: viewport.scrollTop };
  });
  expect(dimensions.pageScrollHeight).toBeLessThanOrEqual(dimensions.pageClientHeight + 1);
  expect(dimensions.tableScrollHeight).toBeGreaterThan(dimensions.tableClientHeight);
  expect(dimensions.initialPageScrollTop).toBe(0);
  await tableViewport.evaluate(element => { element.scrollTop = 240; });
  await expect.poll(() => tableViewport.evaluate(element => element.scrollTop)).toBeGreaterThan(0);
  expect(await page.locator(".app-scroll").evaluate(element => element.scrollTop)).toBe(0);
});

test("case Executions displays an animated detection pipeline using linked scan status", async ({ page }) => {
  const finding = {
    id: "finding-flow-01", scan_job_id: "scan-job-flow-001", source: "services", artifact_index: 0,
    attached_at: "2026-12-05T00:00:12Z",
    evidence: { path: "Updater", score: 25, severity: "low", reasons: ["New service persistence entry"] },
  };
  const findings = [finding, { ...finding, id: "finding-flow-02", artifact_index: 1 }];
  let scanMetadataReads = 0;
  await page.route("**/pg-api/workspace/cases/*/findings", async route => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(findings) });
  });
  await page.route("**/pg-api/scan-jobs/scan-job-flow-001", async route => {
    scanMetadataReads += 1;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ id: "scan-job-flow-001", scan_type: "persistence_services_scan", status: "partial", created_at: "2026-12-05T00:00:00Z", schedule_id: null }) });
  });
  await connect(page, "analyst", "/#alerts");
  await page.getByRole("button", { name: "Create case", exact: true }).click();
  const create = page.getByRole("dialog");
  await create.getByLabel("Case Name").fill("Detection process flow fixture");
  await create.getByRole("button", { name: "Create case", exact: true }).click();
  await page.getByRole("button", { name: "Open Case", exact: true }).click();
  const detail = page.getByRole("dialog", { name: /Detection process flow fixture/ });
  await detail.getByRole("button", { name: /Executions/ }).click();

  await expect.poll(() => scanMetadataReads).toBe(1);
  await expect(detail.locator(".detection-process-panel")).toHaveCount(1);
  const flow = detail.getByRole("list", { name: /Detection process flow for scan-job-flow-001/ });
  await expect(flow).toBeVisible();
  await expect(flow.getByText("Agent dispatch", { exact: true })).toBeVisible();
  await expect(flow.getByText("Endpoint collection", { exact: true })).toBeVisible();
  await expect(flow.getByText("Partial", { exact: true })).toBeVisible();
  await expect(flow.getByText("Detection rules", { exact: true })).toBeVisible();
  await expect(flow.getByText("Case evidence", { exact: true })).toBeVisible();
  await expect(detail.getByText("Windows Services scan", { exact: true })).toBeVisible();
  await expect(detail.getByText(/does not represent endpoint parent\/child process telemetry/i)).toBeVisible();
  const connector = flow.locator(".detection-flow-connector").first();
  const particle = connector.locator(".detection-flow-particle");
  await expect(particle).toBeVisible();
  expect(await particle.evaluate(element => getComputedStyle(element).animationName)).toBe("detection-flow-travel");
  expect(await connector.evaluate(element => getComputedStyle(element, "::before").animationName)).toBe("detection-flow-line");
  await page.emulateMedia({ reducedMotion: "reduce" });
  expect(await particle.evaluate(element => getComputedStyle(element).animationName)).toBe("none");
  expect(await connector.evaluate(element => getComputedStyle(element, "::before").animationName)).toBe("none");
});
