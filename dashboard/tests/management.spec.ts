import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";
import { homeTenant, secondTenant } from "./fixtures/management.mjs";

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} stays in its company, uses permitted Blocklist actions, and manages its own session`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#tenant");
    await expect(page.getByLabel("Current tenant")).toBeDisabled();
    await expect(page.getByRole("button", { name: "Create tenant", exact: true })).toHaveCount(0);
    if (role === "admin") {
      await expect(page.getByRole("link", { name: "Users", exact: true })).toBeVisible();
      await page.getByRole("link", { name: "Tenant", exact: true }).click();
      await expect(page.getByRole("columnheader", { name: "Tenant ID", exact: true })).toBeVisible();
      await expect(page.getByRole("columnheader", { name: "Date Creation", exact: true })).toBeVisible();
      await expect(page.getByRole("row").filter({ hasText: "Regression tenant" })).toContainText("PG-000001");
      await expect(page.getByRole("row").filter({ hasText: "Regression tenant" })).toContainText("Jan 1, 2026");
      await page.getByRole("button", { name: "View tenant Regression tenant (PG-000001)", exact: true }).click();
      await expect(page.getByRole("dialog", { name: "Tenant details" })).toContainText("PG-000001");
      await expect(page.getByRole("dialog", { name: "Tenant details" })).toContainText("Date Creation");
      await page.getByRole("button", { name: "Close", exact: true }).click();
      await page.getByRole("link", { name: "Users", exact: true }).click();
      await expect(page.getByRole("link", { name: "Users", exact: true })).toHaveAttribute("aria-current", "page");
      await expect(page.getByRole("heading", { name: "User accounts", exact: true })).toBeVisible();
      await expect(page.getByRole("row").filter({ hasText: "analyst-a@example.test" })).toBeVisible();
      await expect(page.getByRole("row").filter({ hasText: "viewer-a@example.test" })).toBeVisible();
      await expect(page.getByRole("row").filter({ hasText: "admin-b@example.test" })).toHaveCount(0);
      await expect(page.getByRole("row").filter({ hasText: "platform@example.test" })).toHaveCount(0);
      await page.getByLabel("Role for analyst-a@example.test").selectOption("viewer");
      await expect(page.getByLabel("Role for analyst-a@example.test")).toHaveValue("viewer");
      page.once("dialog", dialog => dialog.accept());
      await page.getByLabel("Account status for analyst-a@example.test").selectOption("deactivated");
      await expect(page.getByLabel("Account status for analyst-a@example.test")).toHaveValue("deactivated");
      await expect(page.getByRole("row").filter({ hasText: "analyst-a@example.test" })).toContainText("Deactivated");
      await page.getByLabel("Account status for analyst-a@example.test").selectOption("active");
      await expect(page.getByLabel("Account status for analyst-a@example.test")).toHaveValue("active");
    } else {
      await expect(page.getByRole("link", { name: "Users", exact: true })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "User accounts", exact: true })).toHaveCount(0);
    }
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
    await expect(page.getByRole("status").filter({ hasText: "Notifications marked read." })).toBeVisible();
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
  await page.clock.install();
  await page.getByRole("button", { name: "Create tenant", exact: true }).click();
  await page.getByLabel("Tenant Name", { exact: true }).fill("Example Customer");
  await page.getByRole("combobox", { name: "Category", exact: true }).selectOption("public");
  await page.getByLabel("Agent Capacity", { exact: true }).fill("250");
  await page.getByLabel("Expiration Date", { exact: true }).fill("2027-12-31");
  await expect(page.getByLabel("Tenant ID")).toHaveAttribute("readonly", "");
  await expect(page.getByLabel("Date Creation")).toHaveAttribute("readonly", "");
  await page.getByRole("dialog", { name: "Create tenant" }).getByRole("button", { name: "Create tenant", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Create tenant" })).toHaveCount(0);
  const createdToast = page.getByRole("status").filter({ hasText: "Tenant Example Customer created successfully." });
  await expect(createdToast).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Tenant details", exact: true })).toContainText("PG-000003");
  await page.getByRole("dialog", { name: "Tenant details", exact: true }).getByRole("button", { name: "Close", exact: true }).click();
  await page.clock.fastForward(5000);
  await expect(createdToast).toHaveCount(0);
  await page.getByRole("link", { name: "Users", exact: true }).click();
  await page.getByLabel("Tenant for user management").selectOption(secondTenant);
  await page.getByLabel("Username", { exact: true }).fill("tenant-b-admin");
  await page.getByLabel("Email", { exact: true }).fill("tenant-b-admin@example.test");
  await page.getByLabel("Display name", { exact: true }).fill("Tenant B Admin");
  await page.locator('form[aria-label="Create tenant user"] select[name="role"]').selectOption("admin");
  await page.getByLabel("Initial password", { exact: true }).fill("Fixture-Tenant-Admin-2026!");
  await page.getByRole("button", { name: "Create account", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "User account created." })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "tenant-b-admin@example.test" })).toBeVisible();
  await page.getByRole("link", { name: "Tenant", exact: true }).click();
  let row = page.getByRole("row").filter({ hasText: "Example Customer" });
  await expect(row.getByRole("cell", { name: "Public", exact: true })).toBeVisible();
  await expect(row.getByRole("cell", { name: "250", exact: true })).toBeVisible();
  await expect(row.getByRole("cell", { name: "2027-12-31", exact: true })).toBeVisible();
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
  await expect(page.getByRole("heading", { name: "Recent activity", exact: true })).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath("platform-dashboard.png"), fullPage: true });
});

test("platform endpoint filters and tenant switching show company provenance", async ({ page }) => {
  await connect(page, "platform", "/#endpoints");
  const osFilters = page.getByRole("group", { name: "Filter endpoints by operating system" });
  for (const platform of ["Windows", "macOS", "Linux", "Server", "Android", "iOS"]) {
    await expect(osFilters.getByRole("button", { name: new RegExp(platform) })).toBeVisible();
  }
  await expect(osFilters.getByRole("button", { name: /Windows/ })).toContainText("1");
  await page.getByLabel("Filter endpoints by tenant", { exact: true }).selectOption("all");
  await expect(osFilters.getByRole("button", { name: /Windows/ })).toContainText("2");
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
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();

  await waiting;
  const aborted = page.waitForEvent("requestfailed", request => request.url().includes("alerts?") && !request.headers()["x-persistguard-tenant"]);
  try {
    await page.getByLabel("Current tenant").selectOption(secondTenant);
    await aborted;
    await page.getByRole("link", { name: "Alert Detection", exact: true }).click();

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
  await expect(page.getByRole("status").filter({ hasText: "VirusTotal key saved." })).toBeVisible();
  await expect(page.getByRole("button", { name: "Test connection", exact: true })).toBeEnabled();
  await page.screenshot({ path: test.info().outputPath("custom-api-platforms.png"), fullPage: true });
  page.once("dialog", dialog => dialog.accept());
  await card.getByRole("button", { name: "Remove API platform", exact: true }).click();
  await expect(card).toHaveCount(0);
});

for (const role of ["analyst", "viewer"] as const) {
  test(`${role} cannot open the API Integrations settings page but may read authorized metadata`, async ({ page }) => {
    const token = await connect(page, role, "/#api-integration");
    const headers = { Authorization: `Bearer ${token.replace(`-${role}-`, "-admin-")}` };
    await page.request.post("/pg-api/integrations/custom", { headers, data: { platform_name: "Read only platform", api_key: "fixture-custom-api-key" } });
    await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Access denied", exact: true })).toBeVisible();
    const metadata = await page.request.get("/pg-api/integrations/custom", { headers: { Authorization: `Bearer ${token}` } });
    expect(metadata.status()).toBe(200);
    expect((await metadata.json()).integrations.some((item: { platform_name: string }) => item.platform_name === "Read only platform")).toBe(true);
    await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toHaveCount(0);
  });
}

test("tenant list and custom key forms recover from service errors without displaying secrets", async ({ page }) => {
  await page.route("**/pg-api/tenants", route => route.fulfill({ status: 503, json: { detail: "Tenant service unavailable. Retry." } }));
  await connect(page, "platform", "/#tenant");
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Tenant service unavailable");
  await page.unroute("**/pg-api/tenants");
  await page.getByRole("button", { name: "Retry tenants", exact: true }).click();
  await expect(page.getByRole("button", { name: "Create tenant", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "API Integrations", exact: true }).click();
  const custom = page.getByRole("region", { name: "Custom API integrations", exact: true });
  await custom.getByLabel("Platform name", { exact: true }).fill("Example");
  await custom.getByLabel("Platform API key", { exact: true }).fill("invalid-fixture-key");
  await custom.getByRole("button", { name: "Add API integration", exact: true }).click();
  await expect(custom.getByRole("alert")).toContainText("fixture-custom-api-key");
  await expect(custom.getByRole("alert")).not.toContainText("invalid-fixture-key");
  await expect(custom.getByLabel("Platform API key", { exact: true })).toHaveValue("");
});




test("tenant admin creates a group and assigns only endpoints returned for that tenant", async ({ page }) => {
  const groups: { id: string; organization_id: string; name: string; created_at: string; endpoint_count: number }[] = [];
  const tenantId = secondTenant;
  await page.route("**/pg-api/tenants/*/groups**", async route => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    if (request.method() === "GET") return route.fulfill({ json: { groups } });
    if (request.method() === "POST" && pathname.endsWith("/endpoints")) {
      groups[0].endpoint_count = request.postDataJSON().endpoint_ids.length;
      return route.fulfill({ json: { group_id: groups[0].id, assigned_endpoint_count: groups[0].endpoint_count } });
    }
    if (request.method() === "POST") {
      const group = { id: "4d0e5601-fef9-44ab-92af-b914e0ea3cd0", organization_id: tenantId,
        name: request.postDataJSON().name, created_at: "2026-12-01T00:00:00Z", endpoint_count: 0 };
      groups.push(group);
      return route.fulfill({ status: 201, json: group });
    }
    return route.fulfill({ json: { deleted: true } });
  });
  await page.route(/\/pg-api\/workspace\?section=endpoints&tenant_id=/, route => route.fulfill({ json: {
    endpoints: [{ id: "a905caee-0d0a-4224-8f67-2c4112f194c4", hostname: "Second company device", os_family: "windows", group_id: null }],
  } }));
  await connect(page, "platform", "/#tenant");
  await page.getByRole("row").filter({ hasText: "Second company" }).getByRole("button", { name: "Groups", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Tenant groups" });
  await dialog.getByLabel("New group name").fill("Incident Response");
  await dialog.getByRole("button", { name: "Create group", exact: true }).click();
  await expect(dialog.getByRole("row").filter({ hasText: "Incident Response" })).toBeVisible();
  await dialog.locator('select[name="endpoint_ids"]').selectOption("a905caee-0d0a-4224-8f67-2c4112f194c4");
  await dialog.getByRole("button", { name: "Assign selected endpoints", exact: true }).click();
  await expect(dialog.getByRole("row").filter({ hasText: "Incident Response" }).getByRole("cell", { name: "1", exact: true })).toBeVisible();
});


test("workspace layout keeps cards and sections visually separated at desktop and mobile widths", async ({ page }) => {
  await connect(page, "platform", "/#endpoints");
  const stats = page.locator(".stats").first();
  await expect(stats).toBeVisible();
  const desktopSpacing = await stats.evaluate(element => Number.parseFloat(getComputedStyle(element).columnGap));
  expect(desktopSpacing).toBeGreaterThanOrEqual(12);
  expect(desktopSpacing).toBeLessThanOrEqual(16);

  await page.setViewportSize({ width: 390, height: 844 });
  const mobileLayout = await page.locator(".workspace").evaluate(element => ({
    viewportWidth: document.documentElement.clientWidth,
    contentWidth: element.scrollWidth,
  }));
  expect(mobileLayout.contentWidth).toBeLessThanOrEqual(mobileLayout.viewportWidth);
  const mobileSpacing = await stats.evaluate(element => Number.parseFloat(getComputedStyle(element).rowGap));
  expect(mobileSpacing).toBeGreaterThanOrEqual(12);
  expect(mobileSpacing).toBeLessThanOrEqual(16);
});

test("endpoint inventory exposes one compact accessible OS filter and applies it without changing tenant scope", async ({ page }) => {
  await page.route("**/pg-api/workspace?section=endpoints**", async route => route.fulfill({ json: {
    tenant: { name: "Regression tenant", count: 1 }, can_manage: true,
    endpoint_counts: { total: 3, new_installed: 1, connected: 2, disconnected: 1 },
    os_counts: { windows: 1, macos: 0, linux: 1, server: 1, android: 0, ios: 0 },
    endpoint_scoped_counts: { total: 3, new_installed: 1, connected: 2, disconnected: 1 },
    endpoints: [
      { id: "11111111-1111-4111-8111-111111111111", hostname: "WIN-OPS", os_family: "windows", tenant_name: "Regression tenant", group_name: null, ip_addresses: [], mac_addresses: [], last_seen: null, created_at: "2026-12-01T00:00:00Z", status: "approved", connected: true },
      { id: "22222222-2222-4222-8222-222222222222", hostname: "LINUX-OPS", os_family: "linux", tenant_name: "Regression tenant", group_name: null, ip_addresses: [], mac_addresses: [], last_seen: null, created_at: "2026-12-01T00:00:00Z", status: "approved", connected: true },
      { id: "33333333-3333-4333-8333-333333333333", hostname: "DB-SRV", os_family: "server", tenant_name: "Regression tenant", group_name: null, ip_addresses: [], mac_addresses: [], last_seen: null, created_at: "2026-12-01T00:00:00Z", status: "approved", connected: false },
    ],
  } }));
  await connect(page, "platform", "/#endpoints");
  const osFilter = page.getByRole("group", { name: "Filter endpoints by operating system" });
  await expect(osFilter).toBeVisible();
  await expect(osFilter.getByRole("button")).toHaveCount(7);
  await expect(page.getByRole("heading", { name: "Windows", exact: true })).toHaveCount(0);
  await osFilter.getByRole("button", { name: /Linux/ }).click();
  await expect(osFilter.getByRole("button", { name: /Linux/ })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("row").filter({ hasText: "LINUX-OPS" })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "WIN-OPS" })).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: "DB-SRV" })).toHaveCount(0);
  await osFilter.getByRole("button", { name: /All operating systems/ }).click();
  await expect(page.getByRole("row").filter({ hasText: "WIN-OPS" })).toBeVisible();
});

test("alerts omit the removed aggregate summary and preserve readable responsive controls", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await connect(page, "viewer", "/#alerts");
  await expect(page.locator(".suppression-summary")).toHaveCount(0);
  await expect(page.getByRole("columnheader", { name: "Suppressed observations", exact: true })).toHaveCount(0);
  await expect(page.locator("tbody tr").first().locator("td")).toHaveCount(12);
  const filters = page.getByRole("group", { name: "Alert filters" });
  await expect(filters).toBeVisible();
  await expect(filters.getByLabel("Search alerts by Alert ID or endpoint")).toBeVisible();
  await expect(filters.getByLabel("Alert severity")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  const gap = await filters.evaluate(element => Number.parseFloat(getComputedStyle(element).rowGap));
  expect(gap).toBeGreaterThanOrEqual(8);
});


test("tenant rows expose dedicated tenant identity columns and open a complete tenant detail view", async ({ page }) => {
  await connect(page, "platform", "/#tenant");
  const table = page.getByRole("table");
  await expect(table.getByRole("columnheader", { name: "Tenant ID", exact: true })).toBeVisible();
  await expect(table.getByRole("columnheader", { name: "Date Creation", exact: true })).toBeVisible();
  const tenantRow = page.getByRole("row").filter({ hasText: "Regression tenant" });
  await expect(tenantRow.getByText("PG-000001", { exact: true })).toBeVisible();
  await expect(tenantRow).toContainText("Jan 1, 2026");
  const viewTenant = tenantRow.getByRole("button", { name: "View tenant Regression tenant (PG-000001)", exact: true });
  await viewTenant.click();
  const details = page.getByRole("dialog", { name: "Tenant details" });
  await expect(details).toBeVisible();
  await expect(details.getByText("PG-000001", { exact: true })).toBeVisible();
  await expect(details.getByText("Regression tenant", { exact: true })).toBeVisible();
  await expect(details.getByText("Private", { exact: true })).toBeVisible();
  await expect(details.getByText("100", { exact: true })).toBeVisible();
  await expect(details.getByText("No expiry", { exact: true })).toBeVisible();
  await expect(details.getByText("Jan 1, 2026", { exact: false })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(details).toHaveCount(0);
  await expect(viewTenant).toBeFocused();
});

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} receives only the authorized API Integration experience`, async ({ page }) => {
    const token = await connect(page, role, "/#api-integration");
    if (role === "admin") {
      await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "API Integrations", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "VirusTotal", exact: true })).toBeVisible();
      await expect(page.getByRole("button", { name: "Add API integration", exact: true })).toBeVisible();
    } else {
      await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "Access denied", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toHaveCount(0);
      const metadata = await page.request.get("/pg-api/integrations/custom", { headers: { Authorization: `Bearer ${token}` } });
      expect(metadata.status()).toBe(200);
    }
  });
}

for (const role of ["platform", "admin"] as const) {
  test(`${role} has a dedicated Users sidebar destination`, async ({ page }) => {
    await connect(page, role, "/#users");
    await expect(page.getByRole("link", { name: "Users", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "User accounts", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Tenant", exact: true })).toHaveCount(0);
  });
}

for (const role of ["analyst", "viewer"] as const) {
  test(`${role} cannot open the Users administration view`, async ({ page }) => {
    await connect(page, role, "/#users");
    await expect(page.getByRole("link", { name: "Users", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "User accounts", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
  });
}



test("creating a tenant opens its server-issued ID and creation date in the tenant details view", async ({ page }) => {
  await connect(page, "platform", "/#tenant");
  await page.getByRole("button", { name: "Create tenant", exact: true }).click();
  await page.getByLabel("Tenant Name", { exact: true }).fill("Created tenant details check");
  await page.getByRole("combobox", { name: "Category", exact: true }).selectOption("private");
  await page.getByLabel("Agent Capacity", { exact: true }).fill("100");
  await page.getByLabel("Expiration Date", { exact: true }).fill("2027-12-31");
  await page.getByRole("dialog", { name: "Create tenant" }).getByRole("button", { name: "Create tenant", exact: true }).click();

  const details = page.getByRole("dialog", { name: "Tenant details", exact: true });
  await expect(details).toBeVisible();
  await expect(details).toContainText("Created tenant details check");
  await expect(details).toContainText("PG-000003");
  await expect(details.locator(".tenant-details-grid")).toContainText(/\w{3} \d{1,2}, 2026/);
});


test("user account creation is positioned above filters and the account table", async ({ page }) => {
  await connect(page, "platform", "/#users");
  const section = page.getByRole("region", { name: "User accounts" });
  const createForm = section.getByRole("form", { name: "Create tenant user" });
  await expect(createForm).toBeVisible();
  await expect(createForm).toHaveCount(1);
  const formPrecedesFilters = await createForm.evaluate(element => {
    const filters = element.parentElement?.querySelector(".user-filters");
    return Boolean(filters && (element.compareDocumentPosition(filters) & Node.DOCUMENT_POSITION_FOLLOWING));
  });
  expect(formPrecedesFilters).toBe(true);
});

test("tenant search is compact and aligned beside Refresh tenants", async ({ page }) => {
  await connect(page, "platform", "/#tenant");
  const search = page.getByLabel("Search tenants", { exact: true });
  const refresh = page.getByRole("button", { name: "Refresh tenants", exact: true });
  await expect(search).toBeVisible();
  const searchBox = await search.boundingBox();
  const refreshBox = await refresh.boundingBox();
  expect(searchBox).not.toBeNull();
  expect(refreshBox).not.toBeNull();
  expect(searchBox!.width).toBeLessThanOrEqual(360);
  expect(searchBox!.x + searchBox!.width).toBeLessThanOrEqual(refreshBox!.x + 8);
});

test("Alert Detection replaces the Cases destination and presents the case investigation fields", async ({ page }) => {
  await connect(page, "analyst", "/#cases");
  await expect(page.getByRole("link", { name: "Alert Detection", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Cases", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Investigations", exact: true })).toBeVisible();
  const table = page.locator("table");
  await expect(table).toHaveCount(1);
  await expect(table.locator("thead th")).toHaveText(["Alert ID", "HostName", "Alert Description", "MITRE ATT&CK", "Alert Status", "Detected (PST)", "Creation Date / Time", "Assignee", "Alert Severity", "Severity", "Resolution SLA", "Actions"]);
  await expect(page.getByRole("button", { name: "Suppression settings", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Refresh alerts", exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Search cases")).toHaveCount(0);
});


test("Users toolbar is compact and right aligned with tenant filtering and paginated account access", async ({ page }) => {
  await connect(page, "platform", "/#users");
  const section = page.getByRole("region", { name: "User accounts" });
  await expect(section.getByText("Create and manage tenant administrators, analysts, and viewers across customer tenants.", { exact: true })).toBeVisible();
  const search = section.getByLabel("Search users", { exact: true });
  const tenant = section.getByLabel("Tenant for user management", { exact: true });
  const refresh = section.getByRole("button", { name: "Refresh users", exact: true });
  await expect(search).toBeVisible();
  await expect(tenant).toBeVisible();
  await expect(refresh).toBeVisible();
  const searchBox = await search.boundingBox();
  const tenantBox = await tenant.boundingBox();
  const refreshBox = await refresh.boundingBox();
  expect(searchBox).not.toBeNull();
  expect(tenantBox).not.toBeNull();
  expect(refreshBox).not.toBeNull();
  expect(searchBox!.width).toBeLessThanOrEqual(340);
  expect(searchBox!.x).toBeGreaterThan(tenantBox!.x - 500);
  await expect(section.getByRole("contentinfo", { name: "User pagination" })).toContainText("1–5 of 7");
  await section.getByRole("button", { name: "Next users" }).click();
  await expect(section.getByRole("row").filter({ hasText: "viewer-b@example.test" })).toBeVisible();
  await expect(section.getByRole("contentinfo", { name: "User pagination" })).toContainText("6–7 of 7");
  await section.getByRole("button", { name: "Previous users" }).click();
  await expect(section.getByRole("row").filter({ hasText: "admin-a@example.test" })).toBeVisible();
  const roleControl = section.getByLabel("Role for admin-a@example.test");
  const statusControl = section.getByLabel("Account status for admin-a@example.test");
  const roleBox = await roleControl.boundingBox();
  const statusBox = await statusControl.boundingBox();
  expect(roleBox).not.toBeNull();
  expect(statusBox).not.toBeNull();
  expect(statusBox!.x - (roleBox!.x + roleBox!.width)).toBeGreaterThanOrEqual(8);
  await search.fill("no-matching-account");
  await expect(section.getByText("No users match these filters.", { exact: true })).toBeVisible();
  await expect(section.getByRole("contentinfo", { name: "User pagination" })).toContainText("0–0 of 0");
});

for (const role of ["admin", "analyst"] as const) {
  test(`${role} can open a preselected scan dialog from an eligible endpoint row`, async ({ page }) => {
    await connect(page, role, "/#endpoints");
    const table = page.getByRole("region", { name: "Enrolled endpoints" });
    const row = table.getByRole("row").filter({ hasText: "Regression fixture" });
    const runScan = row.getByRole("button", { name: "Run scan on Regression fixture", exact: true });
    await expect(runScan).toBeVisible();
    await runScan.click();
    const dialog = page.getByRole("dialog", { name: "Queue Windows scan" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByLabel("Endpoint", { exact: true })).toHaveValue("bca1da67-0a54-48e8-b857-f037a467cf41");
    await dialog.getByLabel("Close", { exact: true }).click();
  });
}

test("viewer cannot see endpoint scan actions", async ({ page }) => {
  await connect(page, "viewer", "/#endpoints");
  const table = page.getByRole("region", { name: "Enrolled endpoints" });
  await expect(table.getByRole("button", { name: /Run scan on/ })).toHaveCount(0);
});
