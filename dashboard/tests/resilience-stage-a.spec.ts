import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

const temporary = "Database temporarily unavailable. Retry the request.";

test("RESA_GUI01 transient queue failure preserves login and recovers on explicit refresh", async ({ page }) => {
  await connect(page, "viewer", "/#alerts");
  await page.route("**/pg-api/alerts?*", route => route.fulfill({ status: 503,
    headers: { "Retry-After": "5", "Cache-Control": "no-store" }, json: { detail: temporary } }), { times: 1 });
  await page.getByRole("button", { name: "Refresh alerts", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toHaveText(temporary);
  await expect(page.getByText("Signed-in workspace", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Current tenant")).toBeDisabled();
  await page.getByRole("button", { name: "Refresh alerts", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
  await page.getByRole("button", { name: "View evidence", exact: true }).click();
  await page.getByText("Suppressed evidence history", { exact: true }).click();
  await expect(page.getByRole("region", { name: "Suppressed observations", exact: true })).toContainText("of 26 observations");
  await expect(page.getByRole("button", { name: "View evidence", exact: true })).toBeVisible();
});

test("RESA_GUI02 failed policy mutation retains draft and requires explicit resubmission", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  await page.getByRole("button", { name: "Suppression settings", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Suppression settings", exact: true });
  await dialog.getByLabel("Cooldown (hours)").fill("12");
  let patches = 0;
  page.on("request", request => { if (request.url().endsWith("/pg-api/alerts/suppression-settings") && request.method() === "PATCH") patches++; });
  await page.route("**/pg-api/alerts/suppression-settings", async route => {
    if (route.request().method() === "PATCH") await route.fulfill({ status: 503, json: { detail: temporary } });
    else await route.continue();
  });
  await dialog.getByRole("button", { name: "Save suppression settings", exact: true }).click();
  await expect(dialog.getByRole("alert")).toHaveText(temporary);
  await expect(dialog.getByLabel("Cooldown (hours)")).toHaveValue("12");
  await expect(dialog.getByRole("button", { name: "Save suppression settings", exact: true })).toBeEnabled();
  expect(patches).toBe(1);
  await page.unroute("**/pg-api/alerts/suppression-settings");
  await dialog.getByRole("button", { name: "Save suppression settings", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Suppression settings saved." })).toBeVisible();
  expect(patches).toBe(2);
});
