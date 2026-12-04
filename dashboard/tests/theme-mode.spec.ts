import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("original light theme is enforced globally and theme switching is unavailable", async ({ page }) => {
  await page.addInitScript(() => window.localStorage.setItem("persistguard.theme", "dark"));
  await connect(page, "analyst", "/#dashboard");

  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: /mode/i })).toHaveCount(0);
  const lightSidebar = await page.locator(".sidebar").evaluate(element => getComputedStyle(element).backgroundColor);

  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Alert Detection", exact: true })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: /mode/i })).toHaveCount(0);

  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();

  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: /mode/i })).toHaveCount(0);

  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: /mode/i })).toHaveCount(0);
  expect(await page.locator(".sidebar").evaluate(element => getComputedStyle(element).backgroundColor)).toBe(lightSidebar);
  expect(await page.evaluate(() => localStorage.getItem("persistguard.theme"))).toBeNull();
});
