import { randomUUID } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { connect } from "./fixtures/connect";

const sourceScan = "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95";
const scanURL = `/#scan-history?scan=${sourceScan}&source=startup_folders&artifact=0`;
const reference = { scan_job_id: sourceScan, source: "startup_folders", artifact_index: 0, fingerprint: "c".repeat(64) };
const auth = (token: string) => ({ Authorization: `Bearer ${token}` });

async function createCase(page: Page, title: string) {
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await page.getByLabel("Case title", { exact: true }).fill(title);
  const [response] = await Promise.all([
    page.waitForResponse(response => response.url().endsWith("/pg-api/workspace/cases") && response.request().method() === "POST"),
    page.getByRole("button", { name: "Create case", exact: true }).click(),
  ]);
  expect(response.status()).toBe(201);
  await expect(page.getByText("Case created.", { exact: true })).toBeVisible();
  return await response.json() as { id: string; title: string; status: string };
}

async function openShortcut(page: Page) {
  await page.getByRole("link", { name: "Findings", exact: true }).click();
  await page.getByRole("link", { name: "Open source scan #9d0be757 for New persistence entry" }).click();
  const details = page.getByRole("complementary", { name: "Scan details" });
  await expect(details.getByRole("region", { name: "Stored shortcut evidence" })).toBeVisible();
  await details.getByRole("button", { name: "Attach to case", exact: true }).click();
  return page.getByRole("dialog", { name: "Attach finding to case" });
}

for (const role of ["admin", "analyst"] as const) {
  test(`${role} is guided from an empty case picker to case creation and a valid attachment`, async ({ page }) => {
    if (role === "analyst") await page.setViewportSize({ width: 390, height: 844 });
    await connect(page, role);
    await page.getByRole("link", { name: "Findings", exact: true }).click();
    await page.getByRole("row").filter({ has: page.getByText("New persistence entry", { exact: true }) })
      .getByRole("button", { name: "Attach to case", exact: true }).click();
    const empty = page.getByRole("dialog", { name: "Attach finding to case" });
    await expect(empty.getByText("Search existing cases. This does not create a case.", { exact: true })).toBeVisible();
    await expect(empty.getByText("No cases are available yet. Create a case in Cases, then return to attach this finding.", { exact: true })).toBeVisible();
    await expect(empty.getByRole("button", { name: "Attach finding", exact: true })).toBeDisabled();
    await empty.screenshot({ path: test.info().outputPath(`case-picker-empty-${role}.png`) });
    await empty.getByRole("button", { name: "Go to Cases", exact: true }).press("Enter");
    await expect(empty).toHaveCount(0);
    const record = await createCase(page, `${role} guided investigation`);
    const dialog = await openShortcut(page);
    await dialog.getByLabel("Find a case", { exact: true }).fill("no matching fixture");
    await expect(dialog.getByText("No cases match your search. Clear the search or open Cases to create one.", { exact: true })).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Attach finding", exact: true })).toBeDisabled();
    await dialog.screenshot({ path: test.info().outputPath(`case-picker-no-match-${role}.png`) });
    await dialog.getByRole("button", { name: "Clear case search", exact: true }).click();
    await expect(dialog.getByLabel("Find a case", { exact: true })).toHaveValue("");
    await dialog.getByLabel("Case", { exact: true }).selectOption(record.id);
    await dialog.getByRole("button", { name: "Attach finding", exact: true }).click();
    await expect(page.getByText(`Finding attached to ${record.title}.`, { exact: true })).toBeVisible();
  });

  test(`${role} creates a case, attaches shortcut evidence and updates its status`, async ({ page }) => {
    if (role === "analyst") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role);
    const record = await createCase(page, `${role} shortcut investigation`);
    const dialog = await openShortcut(page);
    await dialog.getByLabel("Find a case", { exact: true }).fill(record.title);
    await dialog.getByLabel("Case", { exact: true }).selectOption(record.id);
    await dialog.getByRole("button", { name: "Attach finding", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByText(`Finding attached to ${record.title}.`, { exact: true })).toBeVisible();
    // Retrying the same reference must preserve the original saved snapshot.
    const retry = await page.request.post(`/pg-api/workspace/cases/${record.id}/findings`, { headers: auth(token), data: reference });
    expect(retry.status()).toBe(200);
    await page.getByRole("link", { name: "Cases", exact: true }).click();
    await page.getByRole("button", { name: `View evidence for ${record.title}` }).click();
    const evidence = page.getByRole("dialog", { name: "Case evidence" });
    await expect(evidence.getByRole("region", { name: "Stored shortcut evidence" })).toHaveCount(1);
    await expect(evidence.getByText("C:\\Fixture\\agent.exe", { exact: true })).toBeVisible();
    await expect(evidence.getByText("--fixture-only", { exact: true })).toBeVisible();
    await expect(evidence.getByText(/^Attached /)).toContainText(/SGT|GMT\+8|UTC\+8/);
    await page.screenshot({ path: test.info().outputPath(`case-evidence-${role}.png`), fullPage: true });
    await evidence.getByRole("button", { name: "Close", exact: true }).click();
    await page.getByLabel(`Status for ${record.title}`, { exact: true }).selectOption("resolved");
    await expect(page.getByText("Case status updated.", { exact: true })).toBeVisible();
    await expect(page.locator(".case-lane").filter({ has: page.getByRole("heading", { name: "Resolved", exact: true }) })
      .getByText(record.title, { exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "analyst" ? 390 : 1280);
  });
}

test("viewer reads the same fixture workspace but cannot change cases or attach evidence", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const token = await connect(page, "viewer", scanURL);
  const admin = token.replace("dashboard-viewer-", "dashboard-admin-");
  const created = await page.request.post("/pg-api/workspace/cases", { headers: auth(admin), data: { title: "Shared case fixture" } });
  expect(created.status()).toBe(201);
  const record = await created.json();
  const path = `/pg-api/workspace/cases/${record.id}`;
  expect((await page.request.post(`${path}/findings`, { headers: auth(admin), data: reference })).status()).toBe(201);
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await expect(page.getByRole("button", { name: "Create case", exact: true })).toHaveCount(0);
  await expect(page.getByLabel(`Status for ${record.title}`, { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: `View evidence for ${record.title}` }).click();
  const evidence = page.getByRole("dialog", { name: "Case evidence" });
  await expect(evidence.getByText("--fixture-only", { exact: true })).toBeVisible();
  expect((await page.request.post("/pg-api/workspace/cases", { headers: auth(token), data: { title: "Denied" } })).status()).toBe(403);
  expect((await page.request.patch(path, { headers: auth(token), data: { status: "resolved" } })).status()).toBe(403);
  expect((await page.request.post(`${path}/findings`, { headers: auth(token), data: reference })).status()).toBe(403);
  const other = `dashboard-admin-${randomUUID()}`;
  expect((await page.request.get(`${path}/findings`, { headers: auth(other) })).status()).toBe(404);
  expect((await page.request.post(`${path}/findings`, { headers: auth(other), data: reference })).status()).toBe(404);
  const isolated = await page.request.get("/pg-api/workspace?section=cases", { headers: auth(other) });
  expect((await isolated.json()).cases).toEqual([]);
});

test("case picker and saved evidence recover from temporary errors", async ({ page }) => {
  await connect(page, "analyst");
  const record = await createCase(page, "Retry evidence fixture");
  let failPicker = true;
  await page.route("**/pg-api/workspace?**", async route => {
    const url = new URL(route.request().url());
    if (failPicker && url.searchParams.has("case_query")) return route.fulfill({ status: 503 });
    await route.continue();
  });
  const dialog = await openShortcut(page);
  await expect(dialog.getByRole("alert")).toBeVisible();
  failPicker = false;
  await dialog.getByRole("button", { name: "Retry cases", exact: true }).click();
  await dialog.getByLabel("Case", { exact: true }).selectOption(record.id);
  let stale = true;
  await page.route(`**/pg-api/workspace/cases/${record.id}/findings*`, async route => {
    if (stale && route.request().method() === "POST") return route.fulfill({ status: 409, json: { detail: "This finding changed. Refresh the scan assessment before attaching it." } });
    await route.continue();
  });
  await dialog.getByRole("button", { name: "Attach finding", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText("This finding changed.");
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  // Re-open after refreshing the finding, then retry with the current reference.
  stale = false;
  await page.getByRole("button", { name: "Refresh scan", exact: true }).click();
  await page.getByRole("complementary", { name: "Scan details" }).getByRole("button", { name: "Attach to case", exact: true }).click();
  await dialog.getByLabel("Case", { exact: true }).selectOption(record.id);
  await dialog.getByRole("button", { name: "Attach finding", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  let failEvidence = true;
  await page.route(`**/pg-api/workspace/cases/${record.id}/findings*`, async route => {
    if (failEvidence) return route.fulfill({ status: 503 });
    await route.continue();
  });
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await page.getByRole("button", { name: `View evidence for ${record.title}` }).click();
  const evidence = page.getByRole("dialog", { name: "Case evidence" });
  await expect(evidence.getByRole("alert")).toBeVisible();
  failEvidence = false;
  await evidence.getByRole("button", { name: "Retry evidence", exact: true }).click();
  await expect(evidence.getByText("--fixture-only", { exact: true })).toBeVisible();
  await expect(evidence.getByRole("alert")).toHaveCount(0);
});

test("case fixtures reject stale references and client-supplied evidence", async ({ page }) => {
  const token = await connect(page, "admin");
  const created = await page.request.post("/pg-api/workspace/cases", { headers: auth(token), data: { title: "Evidence validation fixture" } });
  const record = await created.json();
  const path = `/pg-api/workspace/cases/${record.id}/findings`;
  expect((await page.request.post(path, { headers: auth(token), data: { ...reference, fingerprint: "d".repeat(64) } })).status()).toBe(409);
  expect((await page.request.post(path, { headers: auth(token), data: { ...reference, artifact_index: 90 } })).status()).toBe(404);
  const saved = await page.request.post(path, { headers: auth(token), data: { ...reference, evidence: { score: 100, path: "injected" } } });
  expect(saved.status()).toBe(201);
  const snapshot = (await saved.json()).evidence;
  expect(snapshot.score).toBe(10);
  expect(snapshot.path).not.toBe("injected");
  expect(snapshot.shortcut.arguments).toBe("--fixture-only");
  expect((await page.request.post(path, { headers: auth(token), data: { ...reference, fingerprint: "d".repeat(64) } })).status()).toBe(409);
  const records = await page.request.get(path, { headers: auth(token) });
  expect(await records.json()).toHaveLength(1);
});
