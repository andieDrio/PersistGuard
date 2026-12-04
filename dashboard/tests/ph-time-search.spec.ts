import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("endpoint search matches hostname, IP, and normalized MAC while preserving tenant filters", async ({ page }) => {
  await connect(page, "platform", "/#endpoints");
  const search = page.getByLabel("Search endpoints", { exact: true });
  for (const value of ["Regression", "192.168.134.148", "00-50-56-AA-BB-CC"]) {
    await search.fill(value);
    await expect(page.getByRole("region", { name: "Enrolled endpoints" }).getByText("Regression fixture", { exact: true })).toBeVisible();
  }
  await search.fill("10.20.30.40");
  await expect(page.getByText("No endpoints in this view.", { exact: true })).toBeVisible();
  await page.getByLabel("Filter endpoints by tenant", { exact: true }).selectOption("all");
  await expect(page.getByText("Second company device", { exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath("endpoint-network-search.png"), fullPage: true });
});

test("Philippine timestamps and locked type fields stay consistent in a foreign browser timezone", async ({ browser }) => {
  const context = await browser.newContext({ timezoneId: "America/Los_Angeles", viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  try {
    await connect(page, "admin", "/#alerts");
    await expect(page.getByRole("cell", { name: /Dec 1, 2025, 8:00 AM PST/i }).first()).toBeVisible();
    await expect(page.getByText(/SGT|PHT/)).toHaveCount(0);
    await page.getByRole("link", { name: "Blocklist", exact: true }).click();
    await page.getByRole("button", { name: "Add Blocklist entry", exact: true }).click();
    const modal = page.getByRole("dialog", { name: "Add Blocklist entry", exact: true });
    await expect(modal.getByLabel("Include in Blocklist")).toHaveCount(0);
    const type = modal.getByLabel("Detected type", { exact: true });
    await expect(type).toHaveAttribute("readonly", "");
    await modal.getByLabel("Entity", { exact: true }).fill("blocked.example.test");
    await expect(type).toHaveValue("Domain");
    await modal.getByRole("button", { name: "Add to Blocklist", exact: true }).click();
    await page.getByRole("button", { name: "View", exact: true }).click();
    await page.screenshot({ path: test.info().outputPath("ioc-details-mobile-pst.png"), fullPage: true });
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Remove from Blocklist", exact: true }).click();
    await page.screenshot({ path: test.info().outputPath("ioc-delete-mobile-pst.png"), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  } finally { await context.close(); }
});
