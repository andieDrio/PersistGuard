import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

const scan = "/#scan-history?scan=9d0be757-f8b9-4cbe-856e-dff4ba0c4e95&source=startup_folders&artifact=0";

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} tolerates malformed collector coverage without losing valid evidence`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const errors: string[] = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/pg-api/scan-jobs/9d0be757-f8b9-4cbe-856e-dff4ba0c4e95/assessment", async route => {
      const response = await route.fetch();
      const assessment = await response.json();
      // Invalid collector reports preserve their raw coverage for diagnostics.
      assessment.collectors.startup_folders.status = "error";
      assessment.collectors.startup_folders.error = "invalid_collector_report";
      assessment.collectors.startup_folders.coverage = [null, "bad record", {
        scope: "common", status: "partial", folder_path: { invalid: true }, user_sid: 123,
        issues: [null, "bad issue", { code: 7, name: {} }, { code: "read_failed", name: "fixture.lnk" }],
      }, { status: false, error: {}, issues: "bad list" }];
      assessment.collectors.scheduled_tasks.coverage = null;
      await route.fulfill({ json: assessment });
    });
    await connect(page, role, scan);
    const details = page.getByRole("complementary", { name: "Scan details" });
    await expect(details.getByRole("region", { name: "Stored shortcut evidence" })).toBeVisible();
    await details.getByRole("button", { name: "Coverage", exact: true }).click();
    await expect(details.getByText("Some coverage details are malformed and could not be displayed.").first()).toBeVisible({ timeout: 3000 });
    await expect(details.getByText("invalid_collector_report", { exact: true })).toBeVisible();
    await expect(details.getByText("fixture.lnk · Read failed", { exact: true })).toBeVisible();
    await expect(details.getByText("FixtureService · Query configuration · Access denied", { exact: true })).toBeVisible();
    await details.getByText("fixture.lnk · Read failed", { exact: true }).scrollIntoViewIfNeeded();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    await page.screenshot({ path: test.info().outputPath(`malformed-coverage-${role}.png`), fullPage: true });
    await details.getByRole("button", { name: /^Findings/ }).click();
    await expect(details.getByRole("region", { name: "Stored shortcut evidence" })).toBeVisible();
    expect(errors).toEqual([]);
  });
}

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} can inspect Startup Folder evidence and its collection limits`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    await connect(page, role, scan);
    const details = page.getByRole("complementary", { name: "Scan details" });
    await expect(details.getByText("No baseline", { exact: true })).toBeVisible();
    await expect(details.getByText("New persistence entry", { exact: true })).toBeVisible();
    await expect(details.getByText("C:\\ProgramData\\Fixture\\Startup\\fixture.lnk", { exact: true })).toBeVisible();
    await expect(details.getByText("ATT&CK context · T1547.001")).toBeVisible();
    const shortcut = details.getByRole("region", { name: "Stored shortcut evidence" });
    await expect(shortcut.getByText("C:\\Fixture\\agent.exe", { exact: true })).toBeVisible();
    await expect(shortcut.getByText("--fixture-only", { exact: true })).toBeVisible();
    await expect(shortcut.getByText("C:\\Fixture", { exact: true })).toBeVisible();
    await expect(shortcut.getByText("Stored configuration only. The target was not resolved, opened, hashed, or executed.")).toBeVisible();
    await shortcut.scrollIntoViewIfNeeded();
    await page.screenshot({ path: test.info().outputPath(`shortcut-evidence-${role}.png`), fullPage: true });
    await expect(details.getByRole("button", { name: "Attach to case" })).toHaveCount(role === "viewer" ? 0 : 1);
    await details.getByRole("button", { name: "Coverage", exact: true }).press("Enter");
    await expect(details.getByText("Startup Folders", { exact: true })).toBeVisible();
    await expect(details.getByText("Current account and common Startup folders only. Supported shortcut fields are read from the file; targets are not resolved or accessed. Other user profiles are not collected.")).toBeVisible();
    await expect(details.getByText("linked · Reparse point skipped")).toBeVisible();
    await details.getByText("linked · Reparse point skipped").scrollIntoViewIfNeeded();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    await page.screenshot({ path: test.info().outputPath(`startup-folders-${role}.png`), fullPage: true });
    await page.getByRole("link", { name: "Rules and Detection", exact: true }).click();
    if (role === "admin") {
      await page.getByRole("button", { name: "New rule", exact: true }).click();
      const source = page.getByRole("combobox", { name: "Source", exact: true });
      await source.selectOption("startup_folders");
      await expect(source).toHaveValue("startup_folders");
    } else {
      await expect(page.getByLabel("Source", { exact: true })).toHaveCount(0);
    }
  });
}

for (const kind of ["environment", "network"] as const) {
 for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} sees unresolved ${kind} evidence in scans and saved cases`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    const storedText = kind === "network" ? "\\\\never-contact.invalid\\café\\<img src=https://never-contact.invalid/pixel>"
      : "%USERPROFILE%\\café\\<img src=https://never-contact.invalid/pixel>.exe";
    const shortcut = kind === "network"
      ? { status: "unsupported", network_share: storedText, network_device: "Z:", network_path_suffix: "Tools\\agent.exe",
        arguments: "-enc FIXTURE", error: "unresolved_network_target" }
      : { status: "unsupported", environment_target: storedText, arguments: "-enc FIXTURE", error: "unresolved_environment_target" };
    const external: string[] = [];
    page.on("request", request => { if (request.url().includes("never-contact.invalid")) external.push(request.url()); });
    await page.route("**/pg-api/scan-jobs/9d0be757-f8b9-4cbe-856e-dff4ba0c4e95/assessment", async route => {
      const response = await route.fetch();
      const assessment = await response.json();
      assessment.collectors.startup_folders.assessments[0].shortcut = shortcut;
      await route.fulfill({ json: assessment });
    });
    const token = await connect(page, role, scan);
    const details = page.getByRole("complementary", { name: "Scan details" });
    const evidence = details.getByRole("region", { name: "Stored shortcut evidence" });
    await expect(evidence.getByText(kind === "network" ? "Network share (stored)" : "Environment target (unresolved)", { exact: true })).toBeVisible();
    await expect(evidence.getByText(storedText, { exact: true })).toBeVisible();
    await expect(evidence.getByText("unsupported", { exact: true })).toBeVisible();
    await expect(evidence.getByText(kind === "network" ? "Shell Link CommonNetworkRelativeLink / LinkInfo" : "Shell Link EnvironmentVariableDataBlock", { exact: true })).toBeVisible();
    await expect(evidence.getByText(kind === "network" ? "No network connection or mapping lookup was made. These fields were not assessed as a command."
      : "Environment variables were not expanded. This value was not assessed as a command.", { exact: false })).toBeVisible();
    if (kind === "network") {
      await expect(evidence.getByText("Z:", { exact: true })).toBeVisible();
      await expect(evidence.getByText("Tools\\agent.exe", { exact: true })).toBeVisible();
      await expect(evidence.locator("a")).toHaveCount(0);
    }
    await expect(details.getByRole("button", { name: "Attach to case" })).toHaveCount(role === "viewer" ? 0 : 1);

    // Render stored evidence using the normal case-list/GET flow. Production
    // snapshot persistence and authorization are verified in PostgreSQL tests.
    const admin = token.replace(`dashboard-${role}-`, "dashboard-admin-");
    const created = await page.request.post("/pg-api/workspace/cases", {
      headers: { Authorization: `Bearer ${admin}` }, data: { title: `${kind} evidence` },
    });
    expect(created.status()).toBe(201);
    const record = await created.json();
    await page.route(`**/pg-api/workspace/cases/${record.id}/findings?*`, async route => {
      await route.fulfill({ json: [{ id: "environment-snapshot", scan_job_id: "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95",
        source: "startup_folders", attached_at: "2026-11-22T00:00:00Z", evidence: {
          severity: "info", score: 10, reasons: ["Fixture path rule"], path: "C:\\Fixture\\environment.lnk", shortcut,
        } }] });
    });
    await page.getByRole("link", { name: "Cases", exact: true }).click();
    await page.getByRole("button", { name: `View evidence for ${kind} evidence` }).click();
    const saved = page.getByRole("dialog", { name: "Case evidence" });
    await expect(saved.getByText(storedText, { exact: true })).toBeVisible();
    await expect(saved.locator("img")).toHaveCount(0);
    await saved.getByText(storedText, { exact: true }).scrollIntoViewIfNeeded();
    await page.screenshot({ path: test.info().outputPath(`${kind}-evidence-${role}.png`), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    expect(external).toEqual([]);
  });
 }
}

for (const status of ["unsupported", "error", "legacy"] as const) {
  test(`${status} shortcut evidence is honest and attacker-controlled text stays inert`, async ({ page }) => {
    const hostileText = '<img src="https://never-contact.invalid/pixel" onerror="alert(1)">';
    const external: string[] = [];
    page.on("request", request => { if (request.url().includes("never-contact.invalid")) external.push(request.url()); });
    await page.route("**/pg-api/scan-jobs/9d0be757-f8b9-4cbe-856e-dff4ba0c4e95/assessment", async route => {
      const response = await route.fetch();
      const assessment = await response.json();
      const finding = assessment.collectors.startup_folders.assessments[0];
      if (status === "legacy") delete finding.shortcut;
      else finding.shortcut = { status, target_path: status === "unsupported" ? "\\\\example.invalid\\share\\agent.exe" : undefined,
        arguments: hostileText, error: status === "error" ? "invalid_shortcut" : "unsupported_shortcut_target" };
      await route.fulfill({ json: assessment });
    });
    await connect(page, "viewer", scan);
    const details = page.getByRole("complementary", { name: "Scan details" });
    await expect(details.getByText("New persistence entry", { exact: true })).toBeVisible();
    const evidence = details.getByRole("region", { name: "Stored shortcut evidence" });
    if (status === "legacy") await expect(evidence).toHaveCount(0);
    else {
      await expect(evidence.getByText(status, { exact: true })).toBeVisible();
      await expect(evidence.getByText(hostileText, { exact: true })).toBeVisible();
      await expect(evidence.locator("img")).toHaveCount(0);
    }
    expect(external).toEqual([]);
  });
}
