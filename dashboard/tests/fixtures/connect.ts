import { randomUUID } from "node:crypto";
import { expect, type Page } from "@playwright/test";

export async function connect(page: Page, role: "platform" | "admin" | "analyst" | "viewer", path = "/") {
  const token = `dashboard-${role}-${randomUUID()}`;
  await page.goto(path);
  const returnHash = new URL(page.url()).hash || "#dashboard";
  await page.getByRole("link", { name: "API Integration", exact: true }).click();
  await page.getByLabel("Access token", { exact: true }).fill(token);
  await page.getByRole("button", { name: "Connect API", exact: true }).click();
  await expect(page.getByText("Connected to PersistGuard API.", { exact: true })).toBeVisible();
  await page.evaluate(hash => { window.location.hash = hash; }, returnHash);
  return token;
}
