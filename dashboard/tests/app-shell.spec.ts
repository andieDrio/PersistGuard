import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("desktop application shell stays fixed while the active workspace owns vertical scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 600 });
  await page.route("**/pg-api/scan-jobs?*", route => route.fulfill({ json: Array.from({ length: 30 }, (_, index) => ({
    id: index === 0 ? "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95" : `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
    endpoint_id: "bca1da67-0a54-48e8-b857-f037a467cf41", status: "partial", scan_type: "persistence_full_scan", created_at: "2026-01-01T00:00:00Z",
  })) }));
  await connect(page, "admin");
  await page.getByRole("link", { name: "Scan history", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Scan history", exact: true })).toBeVisible();
  const metrics = await page.evaluate(() => {
    const shell = document.querySelector(".app-scroll");
    const workspace = document.querySelector(".workspace > main");
    return {
      shellOverflowY: shell ? getComputedStyle(shell).overflowY : "missing",
      workspaceOverflowY: workspace ? getComputedStyle(workspace).overflowY : "missing",
      shellClientHeight: shell?.clientHeight ?? 0,
      shellScrollHeight: shell?.scrollHeight ?? 0,
    };
  });
  expect(metrics.shellOverflowY).toBe("hidden");
  expect(metrics.workspaceOverflowY).toBe("auto");
  expect(metrics.shellScrollHeight).toBeLessThanOrEqual(metrics.shellClientHeight + 1);
  const scrollState = await page.evaluate(() => {
    const shell = document.querySelector(".app-scroll");
    const workspace = document.querySelector(".workspace > main");
    if (!shell || !workspace) return null;
    workspace.scrollTop = Math.min(240, workspace.scrollHeight - workspace.clientHeight);
    return { shellTop: shell.scrollTop, workspaceTop: workspace.scrollTop };
  });
  expect(scrollState).not.toBeNull();
  expect(scrollState!.shellTop).toBe(0);
  expect(scrollState!.workspaceTop).toBeGreaterThan(0);
});

test("mobile keeps natural page scrolling without horizontal viewport overflow", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await connect(page, "admin", "/#dashboard");
  const layout = await page.evaluate(() => ({
    shellOverflowY: getComputedStyle(document.querySelector(".app-scroll")!).overflowY,
    documentWidth: document.documentElement.scrollWidth,
    viewportWidth: window.innerWidth,
  }));
  expect(layout.shellOverflowY).toBe("auto");
  expect(layout.documentWidth).toBeLessThanOrEqual(layout.viewportWidth);
});

test("Endpoint Management groups Endpoints and authorized Endpoint onboarding", async ({ page }) => {
  await connect(page, "admin", "/#endpoints");
  const group = page.getByRole("button", { name: /Endpoint Management/ });
  await expect(group).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("link", { name: "Endpoints", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Endpoint onboarding", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Endpoint onboarding", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Endpoint onboarding", exact: true })).toBeVisible();
});

test("DLP and Audit Logs navigation open honest feature readiness states", async ({ page }) => {
  await connect(page, "admin");
  await page.getByRole("link", { name: "DLP", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Data Loss Prevention", exact: true })).toBeVisible();
  await expect(page.getByText("DLP policy and endpoint telemetry are not enabled yet.", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Audit Logs", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Audit Logs", exact: true })).toBeVisible();
  await expect(page.getByText("Audit events are recorded, but a searchable audit log API is not available yet.", { exact: true })).toBeVisible();
});

test("Platform Overview no longer renders Recent platform activity", async ({ page }) => {
  await connect(page, "platform", "/#platform-overview");
  await expect(page.getByRole("heading", { name: "Platform overview", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recent platform activity", exact: true })).toHaveCount(0);
});

test("320px mobile layout keeps navigation and content within the viewport", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await connect(page, "admin", "/#dashboard");
  const dimensions = await page.evaluate(() => ({
    documentWidth: document.documentElement.scrollWidth,
    viewportWidth: window.innerWidth,
    workspaceWidth: document.querySelector(".workspace")?.getBoundingClientRect().width ?? 0,
  }));
  expect(dimensions.documentWidth).toBeLessThanOrEqual(dimensions.viewportWidth);
  expect(dimensions.workspaceWidth).toBeLessThanOrEqual(dimensions.viewportWidth);
});

for (const role of ["analyst", "viewer"] as const) {
  test(`${role} cannot access pending DLP or Audit Logs modules`, async ({ page }) => {
    await connect(page, role, "/#audit-logs");
    await expect(page.getByRole("link", { name: "DLP", exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Audit Logs", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
  });
}

test("Platform Overview and Alert Detection share the same full-width responsive workspace", async ({ page }) => {
  await connect(page, "platform", "/#platform-overview");
  const widths = [1915, 1365, 1024, 960, 768, 390, 320];
  for (const width of widths) {
    await page.setViewportSize({ width, height: 910 });
    const overview = await page.evaluate(() => {
      const workspace = document.querySelector(".workspace")!.getBoundingClientRect();
      const main = document.querySelector(".workspace > main")!.getBoundingClientRect();
      return { workspaceLeft: workspace.left, workspaceWidth: workspace.width, mainLeft: main.left, mainWidth: main.width, documentWidth: document.documentElement.scrollWidth };
    });
    expect(overview.mainLeft).toBeCloseTo(overview.workspaceLeft, 0);
    expect(overview.mainWidth).toBeCloseTo(overview.workspaceWidth, 0);
    expect(overview.documentWidth).toBeLessThanOrEqual(width);
    await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
    const alerts = await page.evaluate(() => {
      const workspace = document.querySelector(".workspace")!.getBoundingClientRect();
      const main = document.querySelector(".workspace > main")!.getBoundingClientRect();
      return { workspaceLeft: workspace.left, workspaceWidth: workspace.width, mainLeft: main.left, mainWidth: main.width, documentWidth: document.documentElement.scrollWidth };
    });
    expect(alerts.mainLeft).toBeCloseTo(alerts.workspaceLeft, 0);
    expect(alerts.mainWidth).toBeCloseTo(alerts.workspaceWidth, 0);
    expect(alerts.documentWidth).toBeLessThanOrEqual(width);
    await page.getByRole("link", { name: "Platform overview", exact: true }).click();
  }
});

test("Endpoint Management closes after another navigation and Audit Logs is the last workspace link", async ({ page }) => {
  await connect(page, "platform");
  const navigation = page.getByRole("navigation", { name: "Workspace" });
  await expect(navigation.getByRole("link").last()).toHaveText("Audit Logs");
  const endpointManagement = navigation.getByRole("button", { name: /Endpoint Management/ });
  await expect(endpointManagement).toHaveAttribute("aria-expanded", "true");
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  await expect(endpointManagement).toHaveAttribute("aria-expanded", "false");
  await expect(page.locator("#endpoint-management-links")).toHaveCount(0);
});