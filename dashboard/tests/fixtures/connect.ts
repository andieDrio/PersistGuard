import { randomUUID } from "node:crypto";
import { expect, type Page } from "@playwright/test";

export async function connect(page: Page, role: "platform" | "admin" | "analyst" | "viewer", path = "/") {
  const token = `dashboard-${role}-${randomUUID()}`;
  await page.goto(path);
  await page.getByLabel("Username", { exact: true }).fill(token.replace("dashboard-", ""));
  await page.getByLabel("Password", { exact: true }).fill("Fixture-signin-only-2026!");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Signed-in workspace", { exact: true })).toBeVisible();
  return token;
}
