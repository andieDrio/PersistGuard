import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("Platform Super Admin lands on MSSP overview and tenant users cannot access it", async ({ page }) => {
  const token = await connect(page, "platform", "/#platform-overview");
  await expect(page.getByRole("heading", { name: "Platform overview", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Platform overview", exact: true })).toBeVisible();
  await expect(page.getByText("All authorized tenants", { exact: true })).toBeVisible();
  const metrics = page.getByLabel("Platform metrics");
  for (const label of ["Tenants", "Endpoints", "New installs", "Alerts", "IOCs"]) {
    await expect(metrics.getByText(label, { exact: true })).toBeVisible();
  }
  await expect(page.getByRole("heading", { name: "Endpoint fleet health", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recent platform activity", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "7-day platform trends", exact: true })).toBeVisible();
  for (const label of ["New tenants", "Endpoint enrollments", "Alerts created", "IOCs added"]) {
    await expect(page.getByRole("img", { name: label + " over the last seven days" })).toBeVisible();
  }
  await page.getByRole("button", { name: "View fleet" }).click();
  await expect(page.getByRole("region", { name: "Enrolled endpoints" })).toBeVisible();
  expect((await page.request.get("/pg-api/platform/overview", { headers: { Authorization: "Bearer " + token.replace("-platform-", "-admin-") } })).status()).toBe(403);
  await page.screenshot({ path: test.info().outputPath("platform-overview.png"), fullPage: true });
});

test("Tenant Admin cannot see or open the Platform Overview", async ({ page }) => {
  const token = await connect(page, "admin", "/#platform-overview");
  await expect(page.getByRole("link", { name: "Platform overview", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Platform overview", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
  expect((await page.request.get("/pg-api/platform/overview", { headers: { Authorization: "Bearer " + token } })).status()).toBe(403);
});