import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";
import { homeTenant, secondTenant } from "./fixtures/management.mjs";

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} stays in its company, uses permitted Blocklist actions, and manages its own session`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#tenant");
    await expect(page.getByLabel("Current tenant")).toBeDisabled();
    await expect(page.getByRole("button", { name: "Create tenant", exact: true })).toHaveCount(0);
    expect((await page.request.get("/pg-api/workspace?section=endpoints", { headers: { Authorization: `Bearer ${token}`, "X-PersistGuard-Tenant": secondTenant } })).status()).toBe(403);
    const adminHeaders = { Authorization: `Bearer ${token.replace(`-${role}-`, "-admin-")}` };
    if (role === "viewer") expect((await page.request.post("/pg-api/blocklist", { headers: adminHeaders, data: { kind: "domain", value: "blocked.example.test" } })).ok()).toBe(true);
    await page.getByRole("link", { name: "Blocklist", exact: true }).click();
    if (role !== "viewer") {
      await page.getByRole("button", { name: "Add Blocklist entry", exact: true }).click();
      await page.getByLabel("Entity", { exact: true }).fill("BLOCKED.EXAMPLE.TEST");
      await page.getByRole("button", { name: "Add to Blocklist", exact: true }).click();
    }
    await expect(page.getByRole("cell", { name: "blocked.example.test", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Add Blocklist entry", exact: true })).toHaveCount(role === "viewer" ? 0 : 1);
    await page.screenshot({ path: test.info().outputPath(`blocklist-${role}.png`), fullPage: true });
    if (role !== "viewer") {
      await page.getByRole("button", { name: "Remove from Blocklist", exact: true }).click();
      await page.getByRole("button", { name: "Confirm removal", exact: true }).click();
      await expect(page.getByText("Removed from Blocklist; IOC record retained.", { exact: true })).toBeVisible();
    }
    await page.getByRole("button", { name: "User menu", exact: true }).click();
    await page.getByRole("link", { name: "Settings", exact: true }).click();
    const displayName = `${role} review name`;
    await page.getByLabel("Display name", { exact: true }).fill(displayName);
    await expect(page.getByLabel("Activity timezone", { exact: true })).toHaveValue("Philippine Standard Time (PST, UTC+08:00)");
    await page.getByLabel("Show notification badges").uncheck();
    await page.getByRole("button", { name: "Save profile and settings", exact: true }).click();
    await expect(page.getByText("Profile and preferences saved.", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Notifications", exact: true }).press("Enter");
    const notifications = page.getByRole("region", { name: "Notifications panel", exact: true });
    await expect(notifications.getByText("Notification badges are paused in Settings.", { exact: true })).toBeVisible();
    await notifications.getByRole("button", { name: "Mark recent activity read", exact: true }).click();
    await expect(notifications.getByText("Notifications marked read.", { exact: true })).toBeVisible();
    await page.screenshot({ path: test.info().outputPath(`notifications-${role}.png`), fullPage: true });
    await page.keyboard.press("Escape");
    await expect(page.getByRole("button", { name: "Notifications", exact: true })).toBeFocused();
    await page.getByRole("button", { name: "User menu", exact: true }).click();
    await expect(page.getByRole("region", { name: "User profile menu" }).getByText(displayName, { exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    await page.getByRole("button", { name: "Log out", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Sign in to PersistGuard", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "User menu", exact: true })).toHaveCount(0);
    await expect(page.getByText(displayName, { exact: true })).toHaveCount(0);
    expect(await page.evaluate(value => JSON.stringify([localStorage, sessionStorage]).includes(value), token)).toBe(false);
  });
}

test("Platform Admin performs tenant CRUD with archive protection and real overview scope", async ({ page }) => {
  await connect(page, "platform", "/#tenant");
  await page.getByLabel("Company / organization name").fill("Example Customer");
  await page.getByRole("button", { name: "Create tenant", exact: true }).click();
  let row = page.getByRole("row").filter({ hasText: "Example Customer" });
  await expect(row).toBeVisible();
  await expect(page.getByLabel("Current tenant").getByRole("option", { name: "Example Customer", exact: true })).toHaveCount(1);
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByRole("form", { name: "Edit tenant" }).getByLabel("Tenant name").fill("Updated Customer");
  await page.getByRole("button", { name: "Save tenant", exact: true }).click();
  row = page.getByRole("row").filter({ hasText: "Updated Customer" });
  await expect(row).toBeVisible();
  page.once("dialog", dialog => dialog.accept());
  await row.getByRole("button", { name: "Archive", exact: true }).click();
  await expect(row.getByRole("cell", { name: "Archived", exact: true })).toBeVisible();
  page.once("dialog", dialog => dialog.accept());
  await row.getByRole("button", { name: "Restore", exact: true }).click();
  await expect(row.getByRole("cell", { name: "Active", exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("platform-tenants.png"), fullPage: true });
  const protectedRow = page.getByRole("row").filter({ hasText: "Regression tenant" });
  await expect(protectedRow.getByRole("button", { name: "Delete empty tenant", exact: true })).toBeDisabled();
  page.once("dialog", dialog => dialog.accept());
  await page.getByRole("row").filter({ hasText: "Second company" }).getByRole("button", { name: "Delete empty tenant", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Tenant contains records");
  await page.getByLabel("Current tenant").selectOption({ label: "Updated Customer" });
  await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Tenant", exact: true }).click();
  page.once("dialog", dialog => dialog.accept());
  await row.getByRole("button", { name: "Delete empty tenant", exact: true }).click();
  await expect(page.getByLabel("Current tenant")).toHaveValue(homeTenant);
  await page.getByRole("link", { name: "Tenant", exact: true }).click();
  await expect(row).toHaveCount(0);
  await page.getByRole("link", { name: "Dashboard", exact: true }).click();
  await expect(page.getByText("Platform overview · All authorized companies", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recent activity", exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("platform-dashboard.png"), fullPage: true });
});

test("platform endpoint filters and tenant switching show company provenance", async ({ page }) => {
  await connect(page, "platform", "/#endpoints");
  await page.getByLabel("Filter endpoints by tenant", { exact: true }).selectOption("all");
  const table = page.getByRole("region", { name: "Enrolled endpoints" });
  await expect(table.getByText("Regression fixture", { exact: true })).toBeVisible();
  await expect(table.getByText("Second company device", { exact: true })).toBeVisible();
  await page.getByLabel("Filter endpoints by tenant", { exact: true }).selectOption(secondTenant);
  await expect(table.getByText("Regression fixture", { exact: true })).toHaveCount(0);
  await expect(table.getByText("Second company device", { exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("platform-endpoint-filter.png"), fullPage: true });
  await page.getByLabel("Current tenant").selectOption(secondTenant);
  await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Endpoints", exact: true }).click();
  await expect(page.getByLabel("Filter endpoints by tenant", { exact: true })).toHaveValue("current");
  await expect(table.getByText("Second company device", { exact: true })).toBeVisible();
  await expect(table.getByText("Regression fixture", { exact: true })).toHaveCount(0);
  await page.getByLabel("Current tenant").selectOption(homeTenant);
  await page.getByRole("link", { name: "Endpoints", exact: true }).click();
  await expect(table.getByText("Regression fixture", { exact: true })).toBeVisible();
});

test("switching tenants aborts an old in-flight alert response before it can populate the new workspace", async ({ page }) => {
  await connect(page, "platform");
  let started!: () => void;
  const waiting = new Promise<void>(resolve => { started = resolve; });
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  let done!: () => void;
  const completed = new Promise<void>(resolve => { done = resolve; });
  await page.route("**/pg-api/alerts?*", async route => {
    if (!route.request().headers()["x-persistguard-tenant"]) {
      started(); await gate;
      await route.fulfill({ json: { tenant: { name: "Regression tenant", count: 1 }, can_manage: true,
        counts: { new: 1, in_progress: 0, resolved: 0 }, alerts: [{ id: "9dbf510c-76db-4e80-8189-c7242338c22a", hostname: "Late home tenant data", status: "new" }] } }).catch(() => {});
      done();
    } else await route.continue();
  });
  await page.getByRole("link", { name: "Alerts", exact: true }).click();
  await waiting;
  const aborted = page.waitForEvent("requestfailed", request => request.url().includes("alerts?") && !request.headers()["x-persistguard-tenant"]);
  try {
    await page.getByLabel("Current tenant").selectOption(secondTenant);
    await aborted;
    await page.getByRole("link", { name: "Alerts", exact: true }).click();
    await expect(page.getByText("No detection alerts yet.", { exact: false })).toBeVisible();
  } finally { release(); }
  await completed;
  await expect(page.getByText("Late home tenant data", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Current tenant")).toHaveValue(secondTenant);
});

test("Admin custom platform keys are write-only and supported VirusTotal names use the real adapter form", async ({ page }) => {
  await connect(page, "admin", "/#api-integration");
  const custom = page.getByRole("region", { name: "Custom API integrations", exact: true });
  await custom.getByLabel("Platform name", { exact: true }).fill("Example Platform");
  await custom.getByLabel("Platform API key", { exact: true }).fill("fixture-custom-api-key");
  await custom.getByRole("button", { name: "Add API integration", exact: true }).click();
  await expect(custom.getByLabel("Platform API key", { exact: true })).toHaveValue("");
  let card = custom.getByRole("article").filter({ hasText: "Example Platform" });
  await expect(card.getByText("Credentials saved · Adapter unavailable", { exact: true })).toBeVisible();
  await expect(card.getByRole("button", { name: "Test connection", exact: true })).toHaveCount(0);
  await card.getByRole("button", { name: "Edit API platform", exact: true }).click();
  await custom.getByLabel("Platform name", { exact: true }).fill("Renamed Platform");
  await custom.getByRole("button", { name: "Save API platform", exact: true }).click();
  card = custom.getByRole("article").filter({ hasText: "Renamed Platform" });
  await expect(card).toBeVisible();
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain("fixture-custom-api-key");
  await custom.getByLabel("Platform name", { exact: true }).fill("VirusTotal");
  await custom.getByLabel("Platform API key", { exact: true }).fill("fixture-virustotal-key");
  await custom.getByRole("button", { name: "Add API integration", exact: true }).click();
  await expect(custom.getByText("VirusTotal key saved.", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Test connection", exact: true })).toBeEnabled();
  await page.screenshot({ path: test.info().outputPath("custom-api-platforms.png"), fullPage: true });
  page.once("dialog", dialog => dialog.accept());
  await card.getByRole("button", { name: "Remove API platform", exact: true }).click();
  await expect(card).toHaveCount(0);
});

for (const role of ["analyst", "viewer"] as const) {
  test(`${role} can see platform metadata but cannot configure custom API keys`, async ({ page }) => {
    const token = await connect(page, role, "/#api-integration");
    const headers = { Authorization: `Bearer ${token.replace(`-${role}-`, "-admin-")}` };
    await page.request.post("/pg-api/integrations/custom", { headers, data: { platform_name: "Read only platform", api_key: "fixture-custom-api-key" } });
    await page.getByRole("button", { name: "Refresh API platforms", exact: true }).click();
    await expect(page.getByText("Read only platform", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Add API integration", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Edit API platform", exact: true })).toHaveCount(0);
  });
}

test("tenant list and custom key forms recover from service errors without displaying secrets", async ({ page }) => {
  await page.route("**/pg-api/tenants", route => route.fulfill({ status: 503, json: { detail: "Tenant service unavailable. Retry." } }));
  await connect(page, "platform", "/#tenant");
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Tenant service unavailable");
  await page.unroute("**/pg-api/tenants");
  await page.getByRole("button", { name: "Retry tenants", exact: true }).click();
  await expect(page.getByRole("button", { name: "Create tenant", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "API Integration", exact: true }).click();
  const custom = page.getByRole("region", { name: "Custom API integrations", exact: true });
  await custom.getByLabel("Platform name", { exact: true }).fill("Example");
  await custom.getByLabel("Platform API key", { exact: true }).fill("invalid-fixture-key");
  await custom.getByRole("button", { name: "Add API integration", exact: true }).click();
  await expect(custom.getByRole("alert")).toContainText("fixture-custom-api-key");
  await expect(custom.getByRole("alert")).not.toContainText("invalid-fixture-key");
  await expect(custom.getByLabel("Platform API key", { exact: true })).toHaveValue("");
});
