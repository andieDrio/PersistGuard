import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("theme preference applies globally and persists across workspace navigation and reload", async ({ page }) => {
  await connect(page, "analyst", "/#dashboard");

  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  const lightSidebar = await page.locator(".sidebar").evaluate(element => getComputedStyle(element).backgroundColor);

  await page.getByRole("button", { name: "Switch to dark mode" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  const darkSidebar = await page.locator(".sidebar").evaluate(element => getComputedStyle(element).backgroundColor);
  expect(darkSidebar).not.toBe(lightSidebar);

  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Cases", exact: true })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.getByRole("link", { name: "Alerts", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await page.getByRole("button", { name: "Switch to light mode" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
});
