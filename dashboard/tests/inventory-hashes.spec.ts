import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

const job = "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95";
const digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const sourceLink = `/#scan-history?scan=${job}&source=services&artifact=1`;
const assessmentURL = `**/pg-api/scan-jobs/${job}/assessment`;
const lookupURL = `/pg-api/scan-jobs/${job}/virustotal`;
const zero = { artifact_index: 1, path: "FixtureUnscoredService", score: 0, severity: "info", reasons: [], executable_hashes: [digest] };
const collector = (assessments: unknown[], status = "collected") => ({ status, assessments, coverage: [] });

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} can open an unscored artifact's reputation without adding a finding`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    await page.route(assessmentURL, route => route.fulfill({ json: { status: "completed", baseline_job_id: null,
      collectors: { services: collector([zero]) } } }));
    const token = await connect(page, role, sourceLink);
    const headers = { Authorization: `Bearer ${token.replace(`-${role}-`, "-admin-")}` };
    expect((await page.request.put("/pg-api/integrations/virustotal", { headers,
      data: { revision: 0, enabled: true, api_key: "fixture-virustotal-key" } })).ok()).toBe(true);

    if (role === "viewer") expect((await page.request.post(lookupURL, { headers,
      data: { source: "services", artifact_index: 1, sha256: digest } })).ok()).toBe(true);
    const posts: Record<string, unknown>[] = [];
    page.on("request", request => {
      if (request.url().includes(lookupURL) && request.method() === "POST") posts.push(request.postDataJSON());
    });
    const details = page.getByRole("complementary", { name: "Scan details" });
    await expect(details.getByRole("button", { name: /^Findings/ })).toHaveText("Findings 0");
    await expect(details.getByRole("button", { name: "Attach to case", exact: true })).toHaveCount(0);
    await details.getByRole("button", { name: "Browse executable hashes", exact: true }).press("Enter");
    await expect(details.getByRole("button", { name: /^Executable hashes/ })).toHaveAttribute("aria-pressed", "true");
    const artifact = details.getByRole("article", { name: "Windows Services · FixtureUnscoredService · artifact 1", exact: true });
    await expect(artifact.getByText("0 points · No scored signals · Collected", { exact: true })).toBeVisible();
    await expect(artifact.getByText(digest, { exact: true })).toBeVisible();
    expect(posts).toHaveLength(0);
    const trigger = artifact.getByRole("button", { name: "VirusTotal report", exact: true });
    await trigger.press("Enter");
    const dialog = page.getByRole("dialog", { name: "VirusTotal reputation report" });
    await expect(dialog.getByText(digest, { exact: true })).toBeVisible();
    // A dialog launched from an inventory card must keep normal report text,
    // rather than inheriting compact monospace card paragraph styles.
    expect(await dialog.locator("p").first().evaluate(element => parseFloat(getComputedStyle(element).fontSize))).toBeGreaterThanOrEqual(12);
    expect(posts).toHaveLength(0);
    if (role !== "viewer") {
      await dialog.getByRole("button", { name: "Look up hash", exact: true }).click();
      await expect(dialog.getByText("Cached VirusTotal report", { exact: true })).toBeVisible();
      expect(posts).toEqual([{ source: "services", artifact_index: 1, sha256: digest }]);
    } else {
      await expect(dialog.getByText("Cached VirusTotal report", { exact: true })).toBeVisible();
      await expect(dialog.getByRole("button", { name: "Look up hash", exact: true })).toHaveCount(0);
    }
    await page.screenshot({ path: test.info().outputPath(`unscored-report-${role}.png`), fullPage: true });
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(trigger).toBeFocused();
    await page.screenshot({ path: test.info().outputPath(`inventory-hashes-${role}.png`), fullPage: true });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(role === "viewer" ? 390 : 1280);
    await details.getByRole("button", { name: /^Findings/ }).click();
    await expect(details.getByRole("button", { name: /^Findings/ })).toHaveText("Findings 0");
  });
}

test("hash inventory validates values, keeps provenance, and filters/pages a large result", async ({ page }) => {
  const artifacts = Array.from({ length: 23 }, (_, index) => ({ ...zero, artifact_index: index + 1,
    path: `Unscored Artifact ${index + 1} item-${index + 1}`, executable_hashes: [digest, digest, "invalid", 123, "A".repeat(64)] }));
  await page.route(assessmentURL, route => route.fulfill({ json: { status: "partial", baseline_job_id: null, collectors: {
    services: collector(artifacts, "partial"), scheduled_tasks: collector([{ ...zero, path: "UnavailableCollector" }], "error"),
    registry: collector([{ ...zero, path: "MissingHash", executable_hashes: undefined }]),
    startup_folders: collector([{ ...zero, path: "UnresolvedShortcut", executable_hashes: [] }]),
  } } }));
  await connect(page, "analyst", sourceLink);
  const details = page.getByRole("complementary", { name: "Scan details" });
  await details.getByRole("button", { name: /^Executable hashes/ }).click();
  await expect(details.getByText("23 of 23 artifacts with hashes", { exact: true })).toBeVisible();
  await expect(details.getByRole("article")).toHaveCount(10);
  await expect(details.locator(".inventory-hash-value")).toHaveCount(10);
  await expect(details.getByRole("article").first().getByText("Partial collection", { exact: false })).toBeVisible();
  await details.getByRole("button", { name: "Next hash artifacts", exact: true }).click();
  await expect(details.getByRole("article").first()).toContainText("Unscored Artifact 11");
  await details.getByRole("textbox", { name: "Search executable hashes", exact: true }).fill("item-23");
  await expect(details.getByRole("article")).toHaveCount(1);
  await expect(details.getByRole("article")).toContainText("Unscored Artifact 23");
  await details.getByRole("button", { name: "Clear hash filters", exact: true }).click();
  await details.getByLabel("Filter executable hashes by source").selectOption("scheduled_tasks");
  await expect(details.getByText("No executable hashes match these filters.", { exact: true })).toBeVisible();
  await details.getByRole("button", { name: "Clear hash filters", exact: true }).click();
  await details.getByRole("textbox", { name: "Search executable hashes", exact: true }).fill(digest);
  await expect(details.getByText("23 of 23 artifacts with hashes", { exact: true })).toBeVisible();
  await expect(details.getByText("UnavailableCollector", { exact: true })).toHaveCount(0);
});

test("legacy or unresolved inventory without hashes has an actionable empty state", async ({ page }) => {
  await page.route(assessmentURL, route => route.fulfill({ json: { status: "completed", baseline_job_id: null,
    collectors: { startup_folders: collector([{ ...zero, executable_hashes: undefined, path: "UnresolvedShortcut" }]) } } }));
  await connect(page, "viewer", sourceLink);
  const details = page.getByRole("complementary", { name: "Scan details" });
  await details.getByRole("button", { name: /^Executable hashes/ }).click();
  await expect(details.getByText("No collected executable hashes are available.", { exact: false })).toBeVisible();
  await expect(details.getByRole("button", { name: "VirusTotal report", exact: true })).toHaveCount(0);
});
