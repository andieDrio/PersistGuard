import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";
import { alertID } from "./fixtures/detection-workspace.mjs";

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} receives automatic alerts with grouped evidence and appropriate triage controls`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#alerts");
    await expect(page.getByRole("link", { name: "Cases", exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Findings", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create case", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "View evidence", exact: true })).toHaveCount(1);
    await page.getByRole("button", { name: "View evidence", exact: true }).press("Enter");
    const dialog = page.getByRole("dialog", { name: "Alert evidence", exact: true });
    await expect(dialog.getByRole("article")).toHaveCount(3);
    await expect(dialog.getByText("Fixture service finding", { exact: true })).toBeVisible();
    await expect(dialog.getByRole("region", { name: "Stored shortcut evidence" })).toBeVisible();
    await expect(dialog.getByText("Partial scan:", { exact: false })).toBeVisible();
    await dialog.getByText("Detection rule versions at evaluation", { exact: true }).click();
    await expect(dialog.getByText("Fixture published rule · version 2")).toBeVisible();
    await page.screenshot({ path: test.info().outputPath(`alert-evidence-${role}.png`), fullPage: true });
    await page.keyboard.press("Escape");
    await expect(page.getByRole("button", { name: "View evidence", exact: true })).toBeFocused();
    const control = page.getByLabel("Alert status for Regression fixture", { exact: true });
    await expect(control).toHaveCount(role === "viewer" ? 0 : 1);
    if (role !== "viewer") {
      await control.selectOption("resolved");
      await expect(page.getByText("Alert status updated.", { exact: true })).toBeVisible();
      await expect(control).toHaveValue("resolved");
      expect((await page.request.patch(`/pg-api/alerts/${alertID}`, { headers: { Authorization: `Bearer ${token}` }, data: { revision: 1, status: "new" } })).status()).toBe(409);
    } else expect((await page.request.patch(`/pg-api/alerts/${alertID}`, { headers: { Authorization: `Bearer ${token}` }, data: { revision: 1, status: "resolved" } })).status()).toBe(403);
    await page.getByLabel("Alert severity").selectOption("critical");
    await expect(page.getByText("No alerts match these filters.", { exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
  });

  test(`${role} uses modal IOC and Blocklist views with automatic entity types and shared metadata`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#iocs");
    const comment = "Review café <img src=https://never-contact.invalid/pixel>";
    if (role === "viewer") {
      const admin = token.replace("dashboard-viewer-", "dashboard-admin-");
      expect((await page.request.post("/pg-api/iocs", { headers: { Authorization: `Bearer ${admin}` }, data: { value: "ab".repeat(32), comment, severity: "high", is_blocklisted: true } })).status()).toBe(201);
      await page.getByRole("button", { name: "Refresh IOCs", exact: true }).click();
      await expect(page.getByRole("button", { name: "Add IOC", exact: true })).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Edit", exact: true })).toHaveCount(0);
    } else {
      await page.getByRole("button", { name: "Add IOC", exact: true }).press("Enter");
      const modal = page.getByRole("dialog", { name: "Add IOC", exact: true });
      await expect(modal.getByLabel("Entity", { exact: true })).toBeFocused();
      await modal.getByLabel("Entity", { exact: true }).fill("AB".repeat(32));
      await expect(modal.getByLabel("Detected type", { exact: true })).toHaveValue("SHA-256");
      await modal.getByLabel("Comment", { exact: true }).fill(comment);
      await modal.getByLabel("Severity", { exact: true }).selectOption("high");
      await modal.getByLabel("Include in Blocklist", { exact: true }).check();
      await page.screenshot({ path: test.info().outputPath(`ioc-modal-${role}.png`), fullPage: true });
      await modal.getByRole("button", { name: "Save IOC", exact: true }).click();
      await expect(modal).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Add IOC", exact: true })).toBeFocused();
    }
    await expect(page.getByRole("cell", { name: "SHA-256", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "View", exact: true }).click();
    const view = page.getByRole("dialog", { name: "IOC details", exact: true });
    await expect(view.getByText(comment, { exact: true })).toBeVisible();
    await expect(view.locator("img")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await page.getByRole("link", { name: "Blocklist", exact: true }).click();
    await expect(page.getByRole("cell", { name: comment, exact: true })).toBeVisible();
    if (role !== "viewer") {
      await page.getByRole("button", { name: "Edit", exact: true }).click();
      const edit = page.getByRole("dialog", { name: "Edit Blocklist entry", exact: true });
      await edit.getByLabel("Comment", { exact: true }).fill("Updated investigation context");
      await edit.getByLabel("Severity", { exact: true }).selectOption("low");
      await edit.getByRole("button", { name: "Save changes", exact: true }).click();
      await expect(page.getByRole("cell", { name: "Updated investigation context", exact: true })).toBeVisible();
      await page.getByRole("button", { name: "Remove from Blocklist", exact: true }).click();
      const removal = page.getByRole("dialog", { name: "Remove from Blocklist", exact: true });
      await expect(removal.getByText("Remove this membership? The IOC remains in your catalog.", { exact: true })).toBeVisible();
      await removal.getByRole("button", { name: "Confirm removal", exact: true }).click();
      await expect(page.getByText("No blocklisted IOCs in this view.", { exact: true })).toBeVisible();
      await page.getByRole("link", { name: "IOCs", exact: true }).click();
      await expect(page.getByRole("cell", { name: "Updated investigation context", exact: true })).toBeVisible();
      await page.getByRole("button", { name: "Delete IOC", exact: true }).click();
      await page.getByRole("dialog", { name: "Delete IOC", exact: true }).getByRole("button", { name: "Confirm delete", exact: true }).click();
      await expect(page.getByText("No IOCs in this view.", { exact: true })).toBeVisible();
    } else {
      await expect(page.getByRole("button", { name: "Add Blocklist entry", exact: true })).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Remove from Blocklist", exact: true })).toHaveCount(0);
    }
  });
}

test("invalid IOC detection, duplicate and revision errors keep the modal recoverable", async ({ page }) => {
  await connect(page, "admin", "/#iocs");
  await page.getByRole("button", { name: "Add IOC", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add IOC", exact: true });
  await dialog.getByLabel("Entity", { exact: true }).fill("999.999.999.999");
  await expect(dialog.getByLabel("Detected type", { exact: true })).toHaveValue("Invalid or unsupported");
  await expect(dialog.getByRole("button", { name: "Save IOC", exact: true })).toBeDisabled();
  await dialog.getByLabel("Entity", { exact: true }).fill("blocked.example.test");
  await dialog.getByRole("button", { name: "Save IOC", exact: true }).click();
  await page.getByRole("button", { name: "Add IOC", exact: true }).click();
  await dialog.getByLabel("Entity", { exact: true }).fill("blocked.example.test");
  await dialog.getByRole("button", { name: "Save IOC", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText("already exists");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.route("**/pg-api/iocs/*", async route => { if (route.request().method() === "PATCH") return route.fulfill({ status: 409, json: { detail: "IOC changed. Close the modal and refresh before editing again." } }); await route.continue(); });
  const edit = page.getByRole("dialog", { name: "Edit IOC", exact: true });
  await edit.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(edit.getByRole("alert")).toContainText("IOC changed");
  await page.keyboard.press("Escape");
  await page.getByLabel("Search indicators", { exact: true }).fill("nothing-matches");
  await expect(page.getByText("No indicators match this search.", { exact: true })).toBeVisible();
});
