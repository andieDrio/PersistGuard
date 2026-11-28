import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("the dashboard keeps connection controls off the top bar and opens API Integration from the sidebar", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator(".topbar-label")).toHaveText("Operations");
  await expect(page.locator(".topbar").getByRole("button", { name: "Notifications", exact: true })).toBeDisabled();
  await expect(page.locator(".topbar").getByRole("button", { name: "User menu", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Connect API", exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Access token", { exact: true })).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath("dashboard-navigation.png"), fullPage: true });
  await page.getByRole("link", { name: "API Integration", exact: true }).press("Enter");
  await expect(page.getByRole("heading", { name: "API Integration", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "API Integration", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByLabel("Access token", { exact: true })).toHaveAttribute("type", "password");
  await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toBeVisible();
  await expect(page.getByText("Connect the PersistGuard API to manage your organization's encrypted API integrations.", { exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("api-integration-disconnected.png"), fullPage: true });
});

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} connects and disconnects from API Integration without persisting the token`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#api-integration");
    await expect(page.getByText("Connected to PersistGuard API.", { exact: true })).toBeVisible();
    await expect(page.getByLabel("Access token", { exact: true })).toHaveCount(0);
    expect(await page.evaluate(value => [...Object.values(localStorage), ...Object.values(sessionStorage)].includes(value), token)).toBe(false);
    await page.getByRole("link", { name: "Cases", exact: true }).click();
    await expect(page.getByRole("button", { name: "Create case", exact: true })).toHaveCount(role === "viewer" ? 0 : 1);
    await page.getByRole("link", { name: "API Integration", exact: true }).click();
    await expect(page.getByRole("heading", { name: "API Integration", exact: true })).toBeVisible();
    await expect(page.getByText("Connected to PersistGuard API.", { exact: true })).toBeVisible();
    await page.screenshot({ path: test.info().outputPath(`api-integration-connected-${role}.png`), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    await page.reload();
    await expect(page.getByLabel("Access token", { exact: true })).toHaveValue("");
    await expect(page.getByText("Disconnected", { exact: true })).toBeVisible();
    await page.getByLabel("Access token", { exact: true }).fill(token);
    await page.getByRole("button", { name: "Connect API", exact: true }).click();
    await expect(page.getByText("Connected to PersistGuard API.", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Disconnect", exact: true }).click();
    await expect(page.getByLabel("Access token", { exact: true })).toHaveValue("");
    await page.getByRole("link", { name: "Cases", exact: true }).click();
    await expect(page.getByText("Connect the API to see your tenant’s live data.", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Create case", exact: true })).toHaveCount(0);
  });
}

test("API Integration shows connection errors and cancels a pending connection", async ({ page }) => {
  await page.goto("/#api-integration");
  await page.getByLabel("Access token", { exact: true }).fill("invalid-fixture-token");
  await page.getByRole("button", { name: "Connect API", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Access denied");
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/pg-api/scan-jobs?*", async route => {
    await pending;
    await route.fulfill({ json: [] }).catch(() => {});
  });
  await page.getByLabel("Access token", { exact: true }).fill("dashboard-viewer-deadbeef");
  await page.getByRole("button", { name: "Connect API", exact: true }).click();
  await expect(page.getByText("Connecting to PersistGuard API...", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Cancel connection", exact: true }).click();
  release();
  await expect(page.getByRole("button", { name: "Connect API", exact: true })).toBeEnabled();
  await expect(page.getByText("Disconnected", { exact: true })).toBeVisible();
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
});

test("leaving API Integration cancels a pending connection without connecting in the background", async ({ page }) => {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  let completed!: () => void;
  const handled = new Promise<void>(resolve => { completed = resolve; });
  let notifyStarted!: () => void;
  const started = new Promise<void>(resolve => { notifyStarted = resolve; });
  await page.route("**/pg-api/scan-jobs?*", async route => {
    notifyStarted();
    await pending;
    await route.fulfill({ json: [] }).catch(() => {});
    completed();
  });
  await page.goto("/#api-integration");
  await page.getByLabel("Access token", { exact: true }).fill("dashboard-viewer-deadbeef");
  await page.getByRole("button", { name: "Connect API", exact: true }).click();
  await started;
  await expect(page.getByText("Connecting to PersistGuard API...", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Dashboard", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
  release();
  await handled;
  await page.getByRole("link", { name: "API Integration", exact: true }).click();
  await expect(page.getByText("Disconnected", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Access token", { exact: true })).toHaveValue("");
});
