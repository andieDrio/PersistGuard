import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

const sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const job = "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95";
const lookup = `/pg-api/scan-jobs/${job}/virustotal`;
const config = "/pg-api/integrations/virustotal";
const reference = { source: "services", artifact_index: 0, sha256 };

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} has the correct connector permissions and reputation workflow`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const token = await connect(page, role, role === "admin" ? "/#api-integration" : "/#cases");
    const headers = { Authorization: `Bearer ${token.replace(`-${role}-`, "-admin-")}` };
    if (role === "admin") {
      await expect(page.getByText("Not configured", { exact: true })).toBeVisible();
      await expect(page.getByLabel("VirusTotal API key", { exact: true })).toHaveCount(1);
      await expect(page.getByRole("button", { name: "Save VirusTotal settings", exact: true })).toHaveCount(1);
      await page.getByLabel("VirusTotal API key", { exact: true }).fill("fixture-virustotal-key");
      await page.getByLabel("Enable manual VirusTotal lookups").check();
      await page.getByRole("button", { name: "Save VirusTotal settings", exact: true }).click();
      await expect(page.getByText("VirusTotal settings saved.", { exact: false })).toBeVisible();
      await expect(page.getByLabel("VirusTotal API key", { exact: true })).toHaveValue("");
      await page.getByRole("button", { name: "Test connection", exact: true }).click();
      await expect(page.getByText("Connection check: Verified", { exact: false })).toBeVisible();
      const integrationState = await page.request.get(config, { headers: { Authorization: `Bearer ${token}` } });
      expect((await integrationState.json()).enabled).toBe(true);
      expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain("fixture-virustotal-key");
    } else {
      expect((await page.request.put(config, { headers, data: { revision: 0, enabled: true, api_key: "fixture-virustotal-key" } })).ok()).toBe(true);
      const metadata = await page.request.get(config, { headers: { Authorization: `Bearer ${token}` } });
      expect(metadata.status()).toBe(200);
      expect((await metadata.json()).enabled).toBe(true);
    }
    await page.screenshot({ path: test.info().outputPath(`virustotal-settings-${role}.png`), fullPage: true });
    if (role === "viewer") expect((await page.request.post(lookup, { headers, data: reference })).ok()).toBe(true);
    if (role === "admin") await page.getByRole("link", { name: "Alert Detection", exact: true }).click();

    await page.getByRole("button", { name: "View evidence", exact: true }).click();
    await page.getByRole("dialog", { name: "Alert evidence" }).getByRole("tab", { name: /Issues & Insights/ }).click();
    await expect(page.getByRole("button", { name: "VirusTotal report", exact: true })).toHaveCount(1);
    await expect(page.getByRole("article").filter({ hasText: "New persistence entry" }).getByRole("button", { name: "VirusTotal report" })).toHaveCount(0);
    await page.getByRole("button", { name: "VirusTotal report", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "VirusTotal reputation report" });
    await expect(dialog.getByText(sha256, { exact: true })).toBeVisible();
    if (role !== "viewer") {
      await expect(dialog.getByText("No cached report.", { exact: false })).toBeVisible();
      await dialog.getByRole("button", { name: "Look up hash", exact: true }).click();
    }
    await expect(dialog.getByText("Cached VirusTotal report", { exact: true })).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Look up hash", exact: true })).toHaveCount(role === "viewer" ? 0 : 1);
    await expect(dialog.getByText("malicious", { exact: true })).toBeVisible();
    await expect(dialog.getByRole("link", { name: "Open this hash on VirusTotal" })).toHaveAttribute("href", `https://www.virustotal.com/gui/file/${sha256}`);
    await page.screenshot({ path: test.info().outputPath(`virustotal-report-${role}.png`), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(page.getByRole("dialog", { name: "Alert evidence", exact: true })).toBeVisible();
    await page.getByRole("link", { name: "Open source scan", exact: false }).first().click();
    await expect(page.getByRole("button", { name: "VirusTotal report", exact: true })).toBeVisible();
    if (role === "admin") {
      await page.getByRole("link", { name: "API Integrations", exact: true }).click();
      page.once("dialog", dialog => dialog.accept());
      await page.getByRole("button", { name: "Remove VirusTotal key", exact: true }).click();
      await expect(page.getByText("Not configured", { exact: true })).toBeVisible();
    }
  });
}

test("quota errors preserve stale context; missing reports and cache errors have clear guidance", async ({ page }) => {
  await connect(page, "analyst", "/#findings");
  let mode = "stale";
  await page.route(`**/pg-api/scan-jobs/${job}/virustotal*`, async route => {
    if (route.request().method() === "POST") return route.fulfill({ status: 429, json: { detail: "VirusTotal request cooldown. Retry in 16 seconds." } });
    if (mode === "error") return route.fulfill({ status: 503, json: { detail: "Cached reputation is unavailable. Retry later." } });
    await route.fulfill({ json: { sha256, status: mode === "missing" ? "not_found" : "found", enabled: true, can_lookup: true,
      checked_at: "2026-11-25T01:00:00Z", expires_at: "2026-11-26T01:00:00Z", stale: true,
      report: mode === "missing" ? null : { stats: { malicious: 2, suspicious: 0, harmless: 5, undetected: 50 }, last_analysis_date: null, reputation: null } } });
  });
  await page.getByRole("button", { name: "View evidence", exact: true }).click();
  await page.getByRole("dialog", { name: "Alert evidence" }).getByRole("tab", { name: /Issues & Insights/ }).click();
  await page.getByRole("button", { name: "VirusTotal report", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "VirusTotal reputation report" });
  await expect(dialog.getByText("Stale report:", { exact: false })).toBeVisible();
  await dialog.getByRole("button", { name: "Look up hash", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText("Retry in 16 seconds");
  await expect(dialog.getByText("malicious", { exact: true })).toBeVisible();
  mode = "missing";
  await dialog.getByRole("button", { name: "Reload cached report", exact: true }).click();
  await expect(dialog.getByText("VirusTotal has no report for this hash.", { exact: false })).toBeVisible();
  mode = "error";
  await dialog.getByRole("button", { name: "Reload cached report", exact: true }).click();
  await expect(dialog.getByRole("alert")).toContainText("Cached reputation is unavailable");
});

test("settings errors can be retried and unsaved keys clear on leaving the page", async ({ page }) => {
  await connect(page, "admin", "/#api-integration");
  await page.getByLabel("VirusTotal API key", { exact: true }).fill("fixture-virustotal-key");
  await page.getByRole("link", { name: "Alert Detection", exact: true }).click();

  await page.getByRole("link", { name: "API Integrations", exact: true }).click();
  await expect(page.getByLabel("VirusTotal API key", { exact: true })).toHaveValue("");
  await page.route("**/pg-api/integrations/virustotal", route => route.fulfill({ status: 503, json: { detail: "Integration storage unavailable. Retry later." } }));
  await page.getByRole("button", { name: "Refresh VirusTotal settings", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText("Integration storage unavailable");
  await page.unroute("**/pg-api/integrations/virustotal");
  await page.getByRole("button", { name: "Refresh VirusTotal settings", exact: true }).click();
  await expect(page.getByText("Not configured", { exact: true })).toBeVisible();
});
