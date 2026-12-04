import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";
import { alertID } from "./fixtures/detection-workspace.mjs";

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} receives automatic alerts with grouped evidence and appropriate triage controls`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#alerts");
    await expect(page.getByRole("link", { name: "Alert Detection", exact: true })).toHaveCount(1);
    await expect(page.getByRole("heading", { name: "Alert Detection", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Automatic alerts", exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Back to Alert Detection", exact: true })).toHaveCount(0);

    await expect(page.getByRole("link", { name: "Findings", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create case", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "View evidence", exact: true })).toHaveCount(1);
    await page.getByRole("button", { name: "View evidence", exact: true }).press("Enter");
    const dialog = page.getByRole("dialog", { name: "Alert evidence", exact: true });
    await dialog.getByRole("tab", { name: /Issues & Insights/ }).click();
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
      const resolution = page.getByRole("dialog", { name: "Resolve alert" });
      await resolution.getByLabel("Resolution comment").fill("Analyst verified remediation.");
      await resolution.getByRole("button", { name: "Confirm resolution" }).click();
      await expect(resolution).toHaveCount(0);
      await expect(page.getByRole("status").filter({ hasText: "Alert resolved. Resolution comment and analyst recorded." }).first()).toBeVisible();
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


test("alert endpoint autocomplete returns hostname, IP, and MAC matches", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  const queries: string[] = [];
  await page.route("**/pg-api/alerts/endpoints*", async route => {
    const url = new URL(route.request().url());
    queries.push(url.searchParams.get("query") ?? "");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ endpoints: [{
        id: "fixture-endpoint",
        hostname: "Regression fixture",
        ip_addresses: ["192.0.2.44"],
        mac_addresses: ["AA:BB:CC:DD:EE:FF"],
        os_family: "Windows",
      }] }),
    });
  });

  const search = page.getByRole("searchbox", { name: "Search alerts by Alert ID or endpoint" });
  const suggestion = page.getByRole("option", { name: /Regression fixture/ });
  for (const term of ["Regression", "192.0.2.44", "AA:BB:CC"]) {
    await search.fill(term);
    await expect(suggestion).toBeVisible();
    await expect(suggestion).toContainText("192.0.2.44");
    await expect(suggestion).toContainText("AA:BB:CC:DD:EE:FF");
    await expect.poll(() => queries).toContain(term);
  }
});

test("Alert ID search filters by AID and stays compact beside All severities", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  const requestedIds: string[] = [];
  await page.route("**/pg-api/alerts?*", async route => {
    const url = new URL(route.request().url());
    const alertId = url.searchParams.get("alert_id");
    if (alertId) requestedIds.push(alertId);
    await route.continue();
  });

  const search = page.getByRole("searchbox", { name: "Search alerts by Alert ID or endpoint" });
  await expect(search).toBeVisible();
  await search.fill("AID-01");
  await expect.poll(() => requestedIds).toContain("AID-01");
  await expect(page.getByText("AID-01", { exact: true })).toBeVisible();

  const searchBox = await search.boundingBox();
  const severityBox = await page.getByLabel("Alert severity").boundingBox();
  expect(searchBox).not.toBeNull();
  expect(severityBox).not.toBeNull();
  expect(searchBox!.width).toBeLessThan(400);
  expect(severityBox!.x).toBeGreaterThan(searchBox!.x + searchBox!.width - 2);
  expect(Math.abs(severityBox!.y - searchBox!.y)).toBeLessThan(6);
});

test("assignee directory failures are visible and retryable", async ({ page }) => {
  let requests = 0;
  await page.route("**/pg-api/alerts/assignees", async route => {
    requests += 1;
    if (requests === 1) {
      await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ detail: "Assignee directory temporarily unavailable." }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ current_user_id: "fixture-admin", can_manage: true, users: [{ id: "fixture-admin", display_name: "Admin Operator", email: "admin@example.test", role: "admin" }] }) });
  });
  await connect(page, "admin", "/#alerts");
  const assignee = page.getByLabel("Assignee for Regression fixture");
  await expect(page.getByRole("alert").filter({ hasText: "Assignee directory temporarily unavailable." })).toBeVisible();
  await expect(assignee).toBeDisabled();
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(assignee.locator("option", { hasText: "Admin Operator" })).toHaveCount(1);
  await expect(assignee).toBeEnabled();
  expect(requests).toBe(2);
});

test("Alert table shows MITRE ATT&CK, supports Assign to Me, and exposes full evidence sections", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  await expect(page.getByRole("columnheader", { name: "MITRE ATT&CK" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Alert Detections" })).toHaveCount(0);
  await expect(page.getByText("T1547.001", { exact: true }).first()).toBeVisible();
  const alertDescription = page.locator('tr[data-record-type="alert"]').first().locator("td").nth(2);
  await expect(alertDescription.locator("a, button")).toHaveCount(0);

  const assignee = page.getByLabel("Assignee for Regression fixture");
  await expect(assignee).toBeVisible();
  await expect(assignee.locator("option", { hasText: "Admin Operator" })).toHaveCount(1);
  await expect(assignee.locator("option", { hasText: "Assign to Me" })).toHaveCount(1);
  const assignmentResponses: number[] = [];
  page.on("response", response => { if (response.url().includes("/assignee")) assignmentResponses.push(response.status()); });
  await assignee.selectOption("__me");
  await expect.poll(() => assignmentResponses.length).toBe(1);
  expect(assignmentResponses).toEqual([200]);
  await expect(assignee).toHaveValue("fixture-admin");

  await page.getByRole("button", { name: "View evidence" }).click();
  const dialog = page.getByRole("dialog", { name: "Alert evidence" });
  await expect(dialog.getByRole("tab", { name: "Overview" })).toBeVisible();
  await expect(dialog.getByRole("tab", { name: /Issues & Insights/ })).toBeVisible();
  await expect(dialog.getByRole("tab", { name: /Executions/ })).toBeVisible();
  await expect(dialog.getByRole("tab", { name: /Artifacts/ })).toBeVisible();
  await expect(dialog.getByRole("tab", { name: /Timeline/ })).toBeVisible();
  await dialog.getByRole("tab", { name: /Executions/ }).click();
  await expect(dialog.getByText("Scan execution", { exact: true })).toBeVisible();
  await dialog.getByRole("tab", { name: /Artifacts/ }).click();
  await expect(dialog.getByRole("heading", { name: "Artifact #1", exact: true })).toHaveCount(3);
  await dialog.getByRole("tab", { name: /Timeline/ }).click();
  await expect(dialog.getByText("Alert generated", { exact: true })).toBeVisible();
  await expect(dialog.getByText(/Unassigned → Admin Operator/)).toBeVisible();
});
