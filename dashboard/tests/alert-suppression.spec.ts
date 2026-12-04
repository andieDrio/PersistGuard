import { expect, test, type Page } from "@playwright/test";
import { connect } from "./fixtures/connect";
import { alertID, suppressedScanID } from "./fixtures/detection-workspace.mjs";
import { homeTenant, secondTenant } from "./fixtures/management.mjs";

const settingsPath = "/pg-api/alerts/suppression-settings";
const historyPath = `/pg-api/alerts/${alertID}/suppressed`;
const modal = (page: Page) => page.getByRole("dialog", { name: "Suppression settings", exact: true });
async function openSettings(page: Page) {
  await page.getByRole("button", { name: "Suppression settings", exact: true }).click();
  await expect(modal(page).getByLabel("Cooldown (hours)")).toBeVisible();
}
async function openHistory(page: Page) {
  await page.getByRole("button", { name: "View evidence", exact: true }).click();
  await page.getByRole("dialog", { name: "Alert evidence" }).getByRole("tab", { name: /Issues & Insights/ }).click();
  await page.getByText("Suppressed evidence history", { exact: true }).click();
  return page.getByRole("region", { name: "Suppressed observations", exact: true });
}
function gate() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

test("GUI01 settings loading, error and retry states", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  const pending = gate();
  await page.route(`**${settingsPath}`, async route => { await pending.promise; await route.fulfill({ status: 503, json: { detail: "Settings temporarily unavailable" } }); }, { times: 1 });
  await page.getByRole("button", { name: "Suppression settings", exact: true }).click();
  await expect(modal(page).getByText("Loading suppression settings…")).toBeVisible();
  await expect(modal(page).getByRole("button", { name: "Save suppression settings" })).toHaveCount(0);
  pending.release();
  await expect(modal(page).getByRole("alert")).toHaveText("Settings temporarily unavailable");
  await modal(page).getByRole("button", { name: "Retry suppression settings" }).click();
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("24");
  await expect(modal(page).getByLabel("Enable suppression")).toBeChecked();
});

test("GUI02 admin enables and disables suppression with revision guards", async ({ page }) => {
  const token = await connect(page, "admin", "/#alerts");
  await openSettings(page);
  for (const [enabled, revision] of [[false, 1], [true, 2]] as const) {
    await modal(page).getByLabel("Enable suppression").setChecked(enabled);
    const request = page.waitForRequest(request => request.url().endsWith(settingsPath) && request.method() === "PATCH");
    await modal(page).getByRole("button", { name: "Save suppression settings" }).click();
    expect((await request).postDataJSON()).toEqual({ enabled, cooldown_hours: 24, revision });
    await expect(page.getByRole("status").filter({ hasText: "Suppression settings saved." }).last()).toBeVisible();
    const saved = await page.request.get(settingsPath, { headers: { Authorization: `Bearer ${token}` } });
    expect(await saved.json()).toMatchObject({ enabled, revision: revision + 1 });
  }
});

test("GUI03 cooldown accepts both boundaries and persists on reopen", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  await openSettings(page);
  for (const hours of ["1", "72"]) {
    await modal(page).getByLabel("Cooldown (hours)").fill(hours);
    await modal(page).getByRole("button", { name: "Save suppression settings" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Suppression settings saved." }).last()).toBeVisible();
    await page.keyboard.press("Escape");
    await openSettings(page);
    await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue(hours);
  }
});

test("GUI04 invalid cooldowns show validation and send no PATCH", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  let patches = 0;
  page.on("request", request => { if (request.url().endsWith(settingsPath) && request.method() === "PATCH") patches++; });
  await openSettings(page);
  for (const invalid of ["", "0", "73", "1.5", "-1"]) {
    await modal(page).getByLabel("Cooldown (hours)").fill(invalid);
    await modal(page).getByRole("button", { name: "Save suppression settings" }).click();
    await expect(modal(page).getByRole("alert")).toHaveText("Enter a whole number from 1 to 72 hours.");
  }
  expect(patches).toBe(0);
});

for (const [id, role] of [["GUI05", "analyst"], ["GUI06", "viewer"]] as const) {
  test(`${id} ${role} has read-only policy independent of triage permission`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, "/#alerts");
    await expect(page.getByLabel("Alert status for Regression fixture", { exact: true })).toHaveCount(role === "analyst" ? 1 : 0);
    await openSettings(page);
    await expect(modal(page).getByLabel("Enable suppression")).toBeDisabled();
    await expect(modal(page).getByLabel("Cooldown (hours)")).toBeDisabled();
    await expect(modal(page).getByRole("button", { name: "Save suppression settings" })).toHaveCount(0);
    expect((await page.request.patch(settingsPath, { headers: { Authorization: `Bearer ${token}` }, data: { enabled: false, cooldown_hours: 12, revision: 1 } })).status()).toBe(403);
    await page.screenshot({ path: test.info().outputPath(`settings-${role}.png`), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
  });
}

test("GUI07 revision conflict retains draft until explicit reload; 15-minute polling preserves edits", async ({ page }) => {
  await page.clock.install();
  const token = await connect(page, "admin", "/#alerts");
  await openSettings(page);
  await modal(page).getByLabel("Cooldown (hours)").fill("12");
  // Advance the browser clock to the configured 15-minute alert refresh.
  const poll = page.waitForResponse(response => /\/pg-api\/alerts\?/.test(response.url()));
  await page.clock.fastForward(15 * 60 * 1000);
  await poll;
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("12");
  expect((await page.request.patch(settingsPath, { headers: { Authorization: `Bearer ${token}` }, data: { enabled: false, cooldown_hours: 48, revision: 1 } })).ok()).toBe(true);
  await modal(page).getByRole("button", { name: "Save suppression settings" }).click();
  await expect(modal(page).getByRole("alert")).toContainText("Settings changed");
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("12");
  await expect(modal(page).getByRole("button", { name: "Save suppression settings" })).toBeDisabled();
  await modal(page).getByRole("button", { name: "Reload settings" }).click();
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("48");
  await expect(modal(page).getByLabel("Enable suppression")).not.toBeChecked();
  await modal(page).getByLabel("Cooldown (hours)").fill("36");
  await modal(page).getByRole("button", { name: "Save suppression settings" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Suppression settings saved." }).last()).toBeVisible();
});

test("GUI08 repeated submissions produce one pending PATCH", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  await openSettings(page);
  const pending = gate(); let patches = 0;
  await page.route(`**${settingsPath}`, async route => {
    if (route.request().method() !== "PATCH") return route.continue();
    patches++; await pending.promise; await route.continue();
  });
  await modal(page).locator("form").evaluate(form => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  await expect(modal(page).getByRole("button", { name: "Saving…" })).toBeDisabled();
  await expect.poll(() => patches).toBe(1);
  pending.release();
  await expect(page.getByRole("status").filter({ hasText: "Suppression settings saved." }).last()).toBeVisible();
  expect(patches).toBe(1);
});

test("GUI09 alert filters and disabled suppression policy preserve per-alert history", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  await page.getByLabel("Alert severity").selectOption("critical");
  await expect(page.getByText("No alerts match these filters.", { exact: true })).toBeVisible();
  await page.getByLabel("Search alerts by Alert ID or endpoint").fill("no match");
  await openSettings(page);
  await modal(page).getByLabel("Enable suppression").uncheck();
  await modal(page).getByRole("button", { name: "Save suppression settings" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Suppression settings saved." }).last()).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Refresh alerts", exact: true }).click();
  await page.getByLabel("Alert severity").selectOption("");
  await page.getByLabel("Search alerts by Alert ID or endpoint").fill("");
  const history = await openHistory(page);
  await expect(history).toContainText("of 26 observations");
});

test("GUI10 per-alert historical counts survive resolution", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  let history = await openHistory(page);
  await expect(history).toContainText("of 26 observations");
  await page.getByRole("button", { name: "Close alert evidence", exact: true }).click();
  await page.getByLabel("Alert status for Regression fixture", { exact: true }).selectOption("resolved");
  const resolution = page.getByRole("dialog", { name: "Resolve alert" });
  await resolution.getByLabel("Resolution comment").fill("Resolved after analyst verification.");
  await resolution.getByRole("button", { name: "Confirm resolution" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Alert resolved. Resolution comment and analyst recorded." })).toBeVisible();
  history = await openHistory(page);
  await expect(history).toContainText("of 26 observations");
});

test("GUI11 history expands separate evidence with loading, error, retry and empty states", async ({ page }) => {
  await connect(page, "viewer", "/#alerts");
  const pending = gate();
  await page.route(`**${historyPath}?*`, async route => { await pending.promise; await route.fulfill({ status: 503, json: { detail: "History temporarily unavailable" } }); }, { times: 1 });
  const history = await openHistory(page);
  await expect(history.getByText("Loading suppressed observations…")).toBeVisible();
  pending.release();
  await expect(history.getByRole("alert")).toHaveText("History temporarily unavailable");
  await history.getByRole("button", { name: "Retry suppressed history" }).click();
  await expect(history.locator("details.suppressed-observation")).toHaveCount(25);
  const observation = history.locator("details.suppressed-observation").first();
  await observation.locator("summary").first().click();
  await expect(observation.getByRole("article")).toHaveCount(3);
  await observation.getByText("Detection rule versions at evaluation", { exact: true }).click();
  await expect(observation.getByText("Suppressed fixture rule · version 7")).toBeVisible();
  await page.getByRole("dialog", { name: "Alert evidence" }).getByRole("tab", { name: /Issues & Insights/ }).click();
  await expect(page.getByRole("heading", { name: "Issues & Insights" })).toBeVisible();
  await expect(history.getByRole("button", { name: /delete|save|edit/i })).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath("suppressed-history-desktop.png"), fullPage: true });
  await page.getByText("Suppressed evidence history", { exact: true }).click();
  await page.route(`**${historyPath}?*`, route => route.fulfill({ json: { total: 0, page_size: 25, observations: [] } }), { times: 1 });
  await page.getByText("Suppressed evidence history", { exact: true }).click();
  await expect(history.getByText("No suppressed observations for this alert.")).toBeVisible();
});

test("GUI12 history uses 25-row pages without duplicated observations", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  const history = await openHistory(page);
  await expect(history.locator("details.suppressed-observation")).toHaveCount(25);
  const firstPage = await history.locator("details.suppressed-observation > summary").allTextContents();
  await expect(history.getByRole("button", { name: "Previous observations" })).toBeDisabled();
  const next = page.waitForRequest(request => request.url().endsWith(`${historyPath}?offset=25`));
  await history.getByRole("button", { name: "Next observations" }).click(); await next;
  await expect(history.locator("details.suppressed-observation")).toHaveCount(1);
  await expect(history.getByText("26–26 of 26 observations", { exact: true })).toBeVisible();
  expect(firstPage).not.toContain(await history.locator("details.suppressed-observation > summary").innerText());
  await expect(history.getByRole("button", { name: "Next observations" })).toBeDisabled();
  await history.getByRole("button", { name: "Previous observations" }).click();
  await expect(history.locator("details.suppressed-observation")).toHaveCount(25);
  await expect(history.getByText("1–25 of 26 observations", { exact: true })).toBeVisible();
});

test("GUI13 history displays Philippine time in a foreign browser timezone", async ({ browser }) => {
  const context = await browser.newContext({ timezoneId: "America/Los_Angeles", viewport: { width: 390, height: 844 } });
  try {
    const page = await context.newPage();
    await connect(page, "viewer", "/#alerts");
    const history = await openHistory(page);
    await expect(history.locator("details.suppressed-observation > summary").first()).toContainText("Nov 29, 2026, 2:30 AM PST");
    await expect(history.getByText(/Asia\/Manila/)).toBeVisible();
    await history.locator("details.suppressed-observation > summary").first().click();
    await page.screenshot({ path: test.info().outputPath("suppressed-history-mobile.png"), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  } finally { await context.close(); }
});

test("GUI14 tenant switch and logout isolate pending settings and history", async ({ page }) => {
  await connect(page, "platform", "/#alerts");
  const stale = gate(); const started = gate();
  await page.route(`**${historyPath}?*`, async route => {
    const response = await route.fetch(); started.release(); await stale.promise;
    await route.fulfill({ response }).catch(() => {});
  }, { times: 1 });
  await openHistory(page); await started.promise;
  const historyAborted = page.waitForEvent("requestfailed", request => request.url().includes(historyPath));
  await page.keyboard.press("Escape");
  await historyAborted;
  await page.getByLabel("Current tenant").selectOption(secondTenant);
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  await page.goto("/#alerts");

  await expect(page.locator(".suppression-summary")).toHaveCount(0);
  stale.release();
  await expect(page.getByRole("button", { name: "View evidence", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Suppressed observations", exact: true })).toHaveCount(0);
  await openSettings(page);
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("24");
  const patch = gate(); const patchStarted = gate(); let capturedTenant = "";
  await page.route(`**${settingsPath}`, async route => {
    if (route.request().method() !== "PATCH") return route.continue();
    capturedTenant = route.request().headers()["x-persistguard-tenant"];
    patchStarted.release(); await patch.promise;
    await route.fulfill({ json: { enabled: false, cooldown_hours: 12, revision: 2, can_manage: true } }).catch(() => {});
  });
  await modal(page).getByLabel("Cooldown (hours)").fill("12");
  await modal(page).getByRole("button", { name: "Save suppression settings" }).click(); await patchStarted.promise;
  const patchAborted = page.waitForEvent("requestfailed", request => request.url().endsWith(settingsPath) && request.method() === "PATCH");
  await page.keyboard.press("Escape");
  await patchAborted;
  await page.getByLabel("Current tenant").selectOption(homeTenant);
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();
  await page.goto("/#alerts");

  patch.release();
  await openSettings(page);
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("24");
  expect(capturedTenant).toBe(secondTenant);
  await page.keyboard.press("Escape");
  const logout = gate(); const loading = gate();
  await page.route(`**${settingsPath}`, async route => { loading.release(); await logout.promise; await route.fulfill({ json: { enabled: false, cooldown_hours: 72, revision: 9, can_manage: true } }).catch(() => {}); }, { times: 1 });
  await page.getByRole("button", { name: "Suppression settings", exact: true }).click(); await loading.promise;
  const settingsAborted = page.waitForEvent("requestfailed", request => request.url().endsWith(settingsPath));
  await page.keyboard.press("Escape");
  await settingsAborted;
  await page.getByRole("button", { name: "User menu", exact: true }).click();
  await page.getByRole("button", { name: "Log out", exact: true }).click();
  logout.release();
  await expect(page.getByRole("heading", { name: "Sign in to PersistGuard", exact: true })).toBeVisible();
  await expect(modal(page)).toHaveCount(0);
  await expect(page.locator(".suppression-summary")).toHaveCount(0);
});

test("GUI15 native settings dialog traps keyboard focus and restores its trigger", async ({ page }) => {
  await connect(page, "admin", "/#alerts");
  const trigger = page.getByRole("button", { name: "Suppression settings", exact: true });
  await trigger.focus(); await page.keyboard.press("Enter");
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("24");
  await modal(page).getByRole("button", { name: "Close suppression settings" }).focus();
  await page.keyboard.press("Shift+Tab");
  await expect(modal(page).getByRole("button", { name: "Save suppression settings" })).toBeFocused();
  for (let index = 0; index < 8; index++) {
    await page.keyboard.press("Tab");
    expect(await modal(page).evaluate(dialog => dialog.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press("Escape"); await expect(trigger).toBeFocused();
  await trigger.press("Enter");
  await expect(modal(page).getByLabel("Cooldown (hours)")).toHaveValue("24");
  await page.screenshot({ path: test.info().outputPath("settings-desktop.png"), fullPage: true });
  await modal(page).getByRole("button", { name: "Close suppression settings" }).click();
  await expect(trigger).toBeFocused();
});

test("GUI16 triage and source navigation retain original and observation scan identity", async ({ page }) => {
  const token = await connect(page, "analyst", "/#alerts");
  expect((await page.request.put("/pg-api/integrations/virustotal", {
    headers: { Authorization: `Bearer ${token.replace("-analyst-", "-admin-")}` },
    data: { revision: 0, enabled: true, api_key: "fixture-virustotal-key" },
  })).ok()).toBe(true);
  await page.getByLabel("Alert status for Regression fixture", { exact: true }).selectOption("in_progress");
  await expect(page.getByRole("status").filter({ hasText: "Alert status changed to In Progress." })).toBeVisible();
  const history = await openHistory(page);
  const observation = history.locator("details.suppressed-observation").first();
  await observation.locator("summary").first().click();
  const finding = observation.getByRole("article").filter({ hasText: "Fixture service finding" });
  await expect(finding.getByRole("link", { name: "Open source scan" })).toHaveAttribute("href", new RegExp(`scan=${suppressedScanID}`));
  const reputation = page.waitForRequest(request => request.url().includes(`/scan-jobs/${suppressedScanID}/virustotal?`));
  await finding.getByRole("button", { name: "VirusTotal report" }).click();
  expect((await reputation).url()).toContain("source=services&artifact_index=0");
  const report = page.getByRole("dialog", { name: "VirusTotal reputation report" });
  await expect(report).toBeVisible();
  const lookup = page.waitForRequest(request => request.url().endsWith(`/scan-jobs/${suppressedScanID}/virustotal`) && request.method() === "POST");
  await report.getByRole("button", { name: "Look up hash", exact: true }).click();
  expect((await lookup).postDataJSON()).toMatchObject({ source: "services", artifact_index: 0 });
  await expect(report.getByText("Cached VirusTotal report", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(finding.getByRole("button", { name: "VirusTotal report" })).toBeFocused();
  await finding.getByRole("link", { name: "Open source scan" }).click();
  await expect(page).toHaveURL(new RegExp(`scan=${suppressedScanID}`));
  await expect(page.getByRole("complementary", { name: "Scan details" }).getByText("Fixture service finding", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Back to Alert Detection" }).click();
  await page.getByRole("button", { name: "View evidence", exact: true }).click();
  await page.getByRole("dialog", { name: "Alert evidence" }).getByRole("tab", { name: /Issues & Insights/ }).click();
  await expect(page.getByRole("link", { name: "Open source scan" }).first()).toHaveAttribute("href", /scan=9d0be757-f8b9-4cbe-856e-dff4ba0c4e95/);
});

test("GUI17 resolving an alert requires a comment and records the signed-in analyst", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  const status = page.getByLabel("Alert status for Regression fixture", { exact: true });
  await status.selectOption("resolved");
  const dialog = page.getByRole("dialog", { name: "Resolve alert", exact: true });
  await expect(dialog.getByText("Resolved by: analyst@example.test · analyst", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Confirm resolution" })).toBeDisabled();
  await dialog.getByLabel("Resolution comment").fill("Persistence artifact removed and follow-up scan verified clean.");
  const request = page.waitForRequest(value => value.url().endsWith(`/pg-api/alerts/${alertID}`) && value.method() === "PATCH");
  await dialog.getByRole("button", { name: "Confirm resolution" }).click();
  expect((await request).postDataJSON()).toMatchObject({ status: "resolved", comment: "Persistence artifact removed and follow-up scan verified clean." });
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "Alert resolved. Resolution comment and analyst recorded." })).toBeVisible();
  await page.getByRole("button", { name: "View evidence", exact: true }).click();
  const evidence = page.getByRole("dialog", { name: "Alert evidence" });
  await expect(evidence.getByRole("region", { name: "Resolution details" })).toContainText("analyst@example.test");
  await expect(evidence.getByRole("region", { name: "Resolution details" })).toContainText("Persistence artifact removed");
});

test("GUI18 endpoint autocomplete matches partial IP and MAC addresses", async ({ page }) => {
  await connect(page, "viewer", "/#alerts");
  const search = page.getByLabel("Search alerts by Alert ID or endpoint");
  await search.fill("192.0.2");
  const suggestions = page.getByRole("listbox", { name: "Matching endpoints" });
  await expect(suggestions.getByRole("option")).toHaveCount(1);
  await expect(suggestions.getByRole("option")).toContainText("Regression fixture");
  await search.fill("AA:BB:CC");
  await expect(suggestions.getByRole("option")).toHaveCount(1);
  await suggestions.getByRole("option").click();
  await expect(search).toHaveValue("Regression fixture");
  await expect(page.getByRole("row").filter({ hasText: "Regression fixture" })).toBeVisible();
});

test("GUI19 global toast notifications auto-dismiss after five seconds", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  await page.getByLabel("Alert status for Regression fixture", { exact: true }).selectOption("in_progress");
  const toast = page.getByRole("status").filter({ hasText: "Alert status changed to In Progress." });
  await expect(toast).toBeVisible();
  await expect(toast).toHaveCount(0, { timeout: 6000 });
});
